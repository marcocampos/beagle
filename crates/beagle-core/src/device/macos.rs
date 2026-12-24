use super::macos_iokit;
use super::{
    BlockDevice, BusType, DeviceBackend, DeviceEvent, DeviceFilter, DeviceHandle,
    FileDeviceHandle, is_critical_mount, map_open_error,
};
use crate::progress::CancelToken;
use crate::{BeagleError, Result};
use plist::Value;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::Command;

/// macOS block device backend backed by `diskutil` plist queries and `/dev/rdiskN` raw I/O.
#[derive(Debug, Default, Clone)]
pub struct MacOsBackend;

impl MacOsBackend {
    pub fn new() -> Self {
        Self
    }

    fn run_diskutil_plist(args: &[&str]) -> Result<Value> {
        let output = Command::new("/usr/sbin/diskutil")
            .args(args)
            .output()
            .map_err(|e| BeagleError::PlatformError(format!("failed to invoke diskutil: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(BeagleError::PlatformError(format!(
                "diskutil {:?} failed: {}",
                args,
                stderr.trim()
            )));
        }

        plist::from_bytes(&output.stdout).map_err(|e| {
            BeagleError::PlatformError(format!("failed to parse diskutil plist output: {e}"))
        })
    }

    fn parse_bus_type(protocol: Option<&str>, is_virtual: bool) -> BusType {
        if is_virtual {
            return BusType::Virtual;
        }
        let Some(proto) = protocol else {
            return BusType::Unknown;
        };
        let lower = proto.to_ascii_lowercase();
        if lower.contains("usb") {
            BusType::Usb
        } else if lower.contains("secure digital") || lower.contains("sd") {
            BusType::Sd
        } else if lower.contains("thunderbolt") {
            BusType::Thunderbolt
        } else if lower.contains("sata") || lower.contains("ata") {
            BusType::Sata
        } else if lower.contains("nvme")
            || lower.contains("pci-express")
            || lower.contains("apple fabric")
        {
            BusType::Nvme
        } else if lower.contains("scsi") || lower.contains("sas") {
            BusType::Scsi
        } else if lower.contains("disk image") || lower.contains("virtual") {
            BusType::Virtual
        } else {
            BusType::Unknown
        }
    }

    fn collect_disk_mounts(list_plist: &Value) -> HashMap<String, Vec<PathBuf>> {
        let mut mounts: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let mut apfs_store_to_container: HashMap<String, Vec<String>> = HashMap::new();

        let Some(entries) = list_plist
            .as_dictionary()
            .and_then(|d| d.get("AllDisksAndPartitions"))
            .and_then(|v| v.as_array())
        else {
            return mounts;
        };

        for entry in entries {
            let Some(dict) = entry.as_dictionary() else {
                continue;
            };
            let Some(disk_id) = dict.get("DeviceIdentifier").and_then(|v| v.as_string()) else {
                continue;
            };

            let disk_mounts = mounts.entry(disk_id.to_string()).or_default();

            if let Some(mp) = dict.get("MountPoint").and_then(|v| v.as_string())
                && !mp.is_empty()
            {
                disk_mounts.push(PathBuf::from(mp));
            }

            // Standard partitions
            if let Some(parts) = dict.get("Partitions").and_then(|v| v.as_array()) {
                for p in parts {
                    if let Some(mp) = p
                        .as_dictionary()
                        .and_then(|pd| pd.get("MountPoint"))
                        .and_then(|v| v.as_string())
                        && !mp.is_empty()
                    {
                        disk_mounts.push(PathBuf::from(mp));
                    }
                }
            }

            // APFS volumes (for synthesized containers)
            if let Some(vols) = dict.get("APFSVolumes").and_then(|v| v.as_array()) {
                for vol in vols {
                    if let Some(mp) = vol
                        .as_dictionary()
                        .and_then(|vd| vd.get("MountPoint"))
                        .and_then(|v| v.as_string())
                        && !mp.is_empty()
                    {
                        disk_mounts.push(PathBuf::from(mp));
                    }
                }
            }

            // Map APFS physical stores (e.g. disk0s2 -> disk0) back to this synthesized container
            if let Some(stores) = dict.get("APFSPhysicalStores").and_then(|v| v.as_array()) {
                for store in stores {
                    if let Some(store_id) = store
                        .as_dictionary()
                        .and_then(|sd| sd.get("DeviceIdentifier"))
                        .and_then(|v| v.as_string())
                        && let Some(parent_disk) = parent_whole_disk(store_id)
                    {
                        apfs_store_to_container
                            .entry(parent_disk)
                            .or_default()
                            .push(disk_id.to_string());
                    }
                }
            }
        }

        // Propagate synthesized APFS container mounts to their backing physical disks
        // so physical system disks (e.g. disk0) carry `/` and `/System/Volumes/Data`.
        for (phys_disk, containers) in apfs_store_to_container {
            let mut extra = Vec::new();
            for container in containers {
                if let Some(container_mounts) = mounts.get(&container) {
                    extra.extend(container_mounts.iter().cloned());
                }
            }
            let entry = mounts.entry(phys_disk).or_default();
            let existing: HashSet<PathBuf> = entry.iter().cloned().collect();
            for mp in extra {
                if !existing.contains(&mp) {
                    entry.push(mp);
                }
            }
        }

        mounts
    }

    fn inspect_whole_disk(
        disk_id: &str,
        mount_points: Vec<PathBuf>,
    ) -> Result<BlockDevice> {
        let device_path = PathBuf::from(format!("/dev/{disk_id}"));
        let raw_path = PathBuf::from(format!("/dev/r{disk_id}"));
        let info = Self::run_diskutil_plist(&["info", "-plist", &device_path.to_string_lossy()])?;
        let dict = info.as_dictionary().ok_or_else(|| {
            BeagleError::PlatformError(format!("unexpected plist dict for {disk_id}"))
        })?;

        let get_bool = |key: &str| dict.get(key).and_then(|v| v.as_boolean());
        let get_u64 = |key: &str| dict.get(key).and_then(|v| v.as_unsigned_integer());
        let get_str = |key: &str| dict.get(key).and_then(|v| v.as_string());

        let is_internal = get_bool("Internal").unwrap_or(true);
        let virtual_or_phys = get_str("VirtualOrPhysical").unwrap_or("Physical");
        let is_virtual = virtual_or_phys.eq_ignore_ascii_case("virtual")
            || get_bool("APFSContainerReference").is_some()
            || get_str("Content")
                .map(|c| c.contains("APFS_Container"))
                .unwrap_or(false)
            || get_str("BusProtocol")
                .map(|p| p.eq_ignore_ascii_case("Disk Image"))
                .unwrap_or(false);

        let is_removable = get_bool("RemovableMediaOrExternalDevice")
            .or_else(|| get_bool("RemovableMedia"))
            .or_else(|| get_bool("Removable"))
            .unwrap_or(!is_internal);

        let writable = get_bool("WritableMedia")
            .or_else(|| get_bool("Writable"))
            .unwrap_or(true);

        let size_bytes = get_u64("TotalSize")
            .or_else(|| get_u64("Size"))
            .unwrap_or(0);
        let sector_size = get_u64("DeviceBlockSize").unwrap_or(512) as u32;

        let protocol = get_str("BusProtocol");
        let bus_type = Self::parse_bus_type(protocol, is_virtual);

        let name = get_str("MediaName")
            .or_else(|| get_str("IORegistryEntryName"))
            .or_else(|| get_str("VolumeName"))
            .unwrap_or("Unknown Disk")
            .trim()
            .to_string();

        let has_critical_mount = mount_points.iter().any(|p| is_critical_mount(p));
        let is_system = is_internal || has_critical_mount;

        Ok(BlockDevice {
            id: disk_id.to_string(),
            device_path,
            raw_path,
            name,
            size_bytes,
            sector_size: sector_size.max(512),
            bus_type,
            is_removable: is_removable && !is_internal && !is_virtual,
            is_system,
            is_read_only: !writable,
            is_virtual,
            mount_points,
        })
    }
}

pub(crate) fn parent_whole_disk(identifier: &str) -> Option<String> {
    // e.g. "disk0s2" -> "disk0", "disk12s1" -> "disk12"
    if !identifier.starts_with("disk") {
        return None;
    }
    let rest = &identifier[4..];
    let digits_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if digits_end == 0 {
        return None;
    }
    Some(format!("disk{}", &rest[..digits_end]))
}

fn enable_nocache(file: &std::fs::File) {
    // Best-effort F_NOCACHE on macOS for fast unbuffered raw disk writes & clean read-back verification.
    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor and `F_NOCACHE` takes a single `c_int`.
    unsafe {
        libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1);
    }
}

impl DeviceBackend for MacOsBackend {
    fn list_devices(&self, filter: &DeviceFilter) -> Result<Vec<BlockDevice>> {
        // Prefer direct native IOKit + DiskArbitration + getfsstat (zero subprocesses);
        // fall back cleanly to `diskutil -plist` if DiskArbitration is unavailable.
        if let Ok(devs) = macos_iokit::list_devices_native(filter) {
            return Ok(devs);
        }

        let list_plist = Self::run_diskutil_plist(&["list", "-plist"])?;
        let mounts_map = Self::collect_disk_mounts(&list_plist);

        let whole_disks = list_plist
            .as_dictionary()
            .and_then(|d| d.get("WholeDisks"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                BeagleError::PlatformError("diskutil list missing WholeDisks array".into())
            })?;

        let mut devices = Vec::new();
        for item in whole_disks {
            let Some(disk_id) = item.as_string() else {
                continue;
            };
            let mount_points = mounts_map.get(disk_id).cloned().unwrap_or_default();
            if let Ok(dev) = Self::inspect_whole_disk(disk_id, mount_points)
                && filter.matches(&dev)
            {
                devices.push(dev);
            }
        }

        Ok(devices)
    }

    fn unmount(&self, device: &BlockDevice) -> Result<()> {
        if macos_iokit::unmount_native(device).is_ok() {
            return Ok(());
        }
        let output = Command::new("/usr/sbin/diskutil")
            .args([
                "unmountDisk",
                "force",
                &device.device_path.to_string_lossy(),
            ])
            .output()
            .map_err(|e| BeagleError::UnmountFailed {
                device: device.device_path.display().to_string(),
                message: e.to_string(),
            })?;

        if !output.status.success() {
            let msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(BeagleError::UnmountFailed {
                device: device.device_path.display().to_string(),
                message: if msg.is_empty() {
                    String::from_utf8_lossy(&output.stdout).trim().to_string()
                } else {
                    msg
                },
            });
        }

        Ok(())
    }

    fn open_rw(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&device.raw_path)
            .map_err(|e| map_open_error(e, &device.raw_path))?;
        enable_nocache(&file);
        Ok(Box::new(FileDeviceHandle::new(
            file,
            device.size_bytes,
            device.sector_size,
        )))
    }

    fn open_ro(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>> {
        let file = OpenOptions::new()
            .read(true)
            .open(&device.raw_path)
            .map_err(|e| map_open_error(e, &device.raw_path))?;
        enable_nocache(&file);
        Ok(Box::new(FileDeviceHandle::new(
            file,
            device.size_bytes,
            device.sector_size,
        )))
    }

    fn reread_partitions(&self, _device: &BlockDevice) -> Result<()> {
        // macOS automatically probes partitions when the raw device handle closes.
        Ok(())
    }

    fn eject(&self, device: &BlockDevice) -> Result<()> {
        if macos_iokit::eject_native(device).is_ok() {
            return Ok(());
        }
        let output = Command::new("/usr/sbin/diskutil")
            .args(["eject", &device.device_path.to_string_lossy()])
            .output()
            .map_err(|e| BeagleError::EjectFailed {
                device: device.device_path.display().to_string(),
                message: e.to_string(),
            })?;

        if !output.status.success() {
            let msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(BeagleError::EjectFailed {
                device: device.device_path.display().to_string(),
                message: msg,
            });
        }
        Ok(())
    }

    fn watch_devices(
        &self,
        filter: &DeviceFilter,
        cancel: &CancelToken,
        on_event: &mut dyn FnMut(DeviceEvent),
    ) -> Result<()> {
        macos_iokit::watch_devices_native(filter, cancel, on_event)
    }
}
