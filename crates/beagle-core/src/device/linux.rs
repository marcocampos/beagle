use super::{
    BlockDevice, BusType, DeviceBackend, DeviceFilter, DeviceHandle, FileDeviceHandle,
    is_critical_mount, map_open_error,
};
use crate::{BeagleError, Result};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// Linux `BLKRRPART` ioctl number (re-read partition table).
const BLKRRPART: libc::Ioctl = 0x125f;

/// Linux `BLKFLSBUF` ioctl number (flush & invalidate block device buffer cache).
const BLKFLSBUF: libc::Ioctl = 0x1261;

/// Linux block device backend using `/sys/block`, `/proc/mounts`, and block ioctls.
#[derive(Debug, Default, Clone)]
pub struct LinuxBackend;

impl LinuxBackend {
    pub fn new() -> Self {
        Self
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }

    fn is_virtual_name(name: &str) -> bool {
        name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("zram")
            || name.starts_with("dm-")
            || name.starts_with("md")
            || name.starts_with("nbd")
    }

    fn detect_bus_type(sys_block_entry: &Path, name: &str) -> BusType {
        if Self::is_virtual_name(name) {
            return BusType::Virtual;
        }
        let canonical = fs::canonicalize(sys_block_entry)
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        if canonical.contains("/usb") {
            BusType::Usb
        } else if canonical.contains("/mmc") || name.starts_with("mmcblk") {
            BusType::Sd
        } else if canonical.contains("/thunderbolt") {
            BusType::Thunderbolt
        } else if canonical.contains("/nvme") || name.starts_with("nvme") {
            BusType::Nvme
        } else if canonical.contains("/ata") {
            BusType::Sata
        } else if canonical.contains("/scsi") {
            BusType::Scsi
        } else if canonical.contains("/virtual/") {
            BusType::Virtual
        } else {
            BusType::Unknown
        }
    }

    /// Parses `/proc/mounts` into a map of whole-device name (e.g., `sdb`) -> mounted paths.
    fn parse_proc_mounts() -> HashMap<String, Vec<PathBuf>> {
        let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let Ok(content) = fs::read_to_string("/proc/mounts") else {
            return map;
        };

        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let Some(dev) = parts.next() else { continue };
            let Some(mount_point) = parts.next() else {
                continue;
            };
            if let Some(dev_name) = dev.strip_prefix("/dev/") {
                let base = base_block_device_name(dev_name);
                // Decode octal space escapes (\040) in /proc/mounts
                let decoded_mp = mount_point.replace("\\040", " ");
                map.entry(base).or_default().push(PathBuf::from(decoded_mp));
            }
        }
        map
    }

    fn inspect_sys_block(
        name: &str,
        entry: &Path,
        mounts: Vec<PathBuf>,
    ) -> Result<BlockDevice> {
        let size_sectors: u64 = Self::read_trimmed(&entry.join("size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let size_bytes = size_sectors.saturating_mul(512);

        let sector_size: u32 = Self::read_trimmed(&entry.join("queue/logical_block_size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(512)
            .max(512);

        let removable_flag = Self::read_trimmed(&entry.join("removable")).as_deref() == Some("1");
        let is_read_only = Self::read_trimmed(&entry.join("ro")).as_deref() == Some("1");

        let vendor = Self::read_trimmed(&entry.join("device/vendor")).unwrap_or_default();
        let model = Self::read_trimmed(&entry.join("device/model")).unwrap_or_default();
        let combined = format!("{vendor} {model}").trim().to_string();
        let display_name = if combined.is_empty() {
            name.to_string()
        } else {
            combined
        };

        let bus_type = Self::detect_bus_type(entry, name);
        let is_virtual = bus_type == BusType::Virtual || Self::is_virtual_name(name);

        // USB/SD storage enclosures sometimes report removable=0 (e.g., USB-to-SATA bridges).
        let is_removable = !is_virtual
            && (removable_flag || matches!(bus_type, BusType::Usb | BusType::Sd));

        let has_critical_mount = mounts.iter().any(|p| is_critical_mount(p));
        let is_system = has_critical_mount
            || (!is_removable && !is_virtual && matches!(bus_type, BusType::Nvme | BusType::Sata));

        let device_path = PathBuf::from(format!("/dev/{name}"));

        Ok(BlockDevice {
            id: name.to_string(),
            device_path: device_path.clone(),
            raw_path: device_path,
            name: display_name,
            size_bytes,
            sector_size,
            bus_type,
            is_removable,
            is_system,
            is_read_only,
            is_virtual,
            mount_points: mounts,
        })
    }
}

fn base_block_device_name(dev_name: &str) -> String {
    // mmcblk0p1 -> mmcblk0, nvme0n1p2 -> nvme0n1, sdb1 -> sdb
    if (dev_name.starts_with("nvme") || dev_name.starts_with("mmcblk"))
        && let Some(idx) = dev_name.rfind('p')
        && dev_name[idx + 1..].chars().all(|c| c.is_ascii_digit())
    {
        return dev_name[..idx].to_string();
    }
    dev_name
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .to_string()
}

impl DeviceBackend for LinuxBackend {
    fn list_devices(&self, filter: &DeviceFilter) -> Result<Vec<BlockDevice>> {
        let mounts_map = Self::parse_proc_mounts();
        let mut devices = Vec::new();

        let entries = fs::read_dir("/sys/block").map_err(|e| {
            BeagleError::PlatformError(format!("failed to read /sys/block: {e}"))
        })?;

        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let mounts = mounts_map.get(&name).cloned().unwrap_or_default();
            if let Ok(dev) = Self::inspect_sys_block(&name, &entry.path(), mounts)
                && filter.matches(&dev)
            {
                devices.push(dev);
            }
        }

        devices.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(devices)
    }

    fn unmount(&self, device: &BlockDevice) -> Result<()> {
        // Re-read current mounts to catch anything mounted since discovery.
        let mounts = Self::parse_proc_mounts()
            .remove(&device.id)
            .unwrap_or_else(|| device.mount_points.clone());

        for mp in mounts {
            let c_path = CString::new(mp.to_string_lossy().as_bytes()).map_err(|e| {
                BeagleError::UnmountFailed {
                    device: device.device_path.display().to_string(),
                    message: format!("invalid mount point path: {e}"),
                }
            })?;
            // SAFETY: `c_path` is a valid NUL-terminated C string; `flags == 0` performs a normal unmount.
            let rc = unsafe { libc::umount2(c_path.as_ptr(), 0) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(BeagleError::UnmountFailed {
                    device: device.device_path.display().to_string(),
                    message: format!("failed to unmount {}: {err}", mp.display()),
                });
            }
        }
        Ok(())
    }

    fn open_rw(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&device.raw_path)
            .map_err(|e| map_open_error(e, &device.raw_path))?;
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
        // Invalidate the kernel block buffer cache so verification reads back from media.
        // Harmlessly returns ENOTTY on regular files (e.g., virtual disk images).
        // SAFETY: `file.as_raw_fd()` is an open descriptor and `BLKFLSBUF` takes no pointer arg.
        let _ = unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF) };
        Ok(Box::new(FileDeviceHandle::new(
            file,
            device.size_bytes,
            device.sector_size,
        )))
    }

    fn reread_partitions(&self, device: &BlockDevice) -> Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&device.raw_path)
            .map_err(|e| map_open_error(e, &device.raw_path))?;
        // SAFETY: `file.as_raw_fd()` is an open descriptor and `BLKRRPART` takes no pointer arg.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKRRPART) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(BeagleError::PlatformError(format!(
                "BLKRRPART ioctl failed on {}: {err}",
                device.device_path.display()
            )));
        }
        Ok(())
    }

    fn eject(&self, device: &BlockDevice) -> Result<()> {
        // Ensure buffers are flushed; USB sticks on Linux are safe to unplug once synced & unmounted.
        let _ = self.unmount(device);
        Ok(())
    }
}
