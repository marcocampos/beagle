use super::macos_iokit;
use super::{
    BlockDevice, BusType, DeviceBackend, DeviceEvent, DeviceFilter, DeviceHandle, FileDeviceHandle,
    is_critical_mount, map_open_error,
};
use crate::progress::CancelToken;
use crate::{BeagleError, Result};
use plist::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// macOS block device backend backed by native IOKit/DiskArbitration (with `diskutil` fallback)
/// and `/dev/rdiskN` raw I/O.
///
/// When constructed via [`MacOsBackend::with_authopen`], opening `/dev/rdiskN` transparently falls
/// back to Apple's built-in `/usr/libexec/authopen -stdoutpipe` (`SCM_RIGHTS`) if direct `open()`
/// returns `PermissionDenied`, and reuses the authorized descriptor across write + verify phases so
/// the user is prompted only once per operation.
#[derive(Debug, Default)]
pub struct MacOsBackend {
    use_authopen: bool,
    cached_rw: Mutex<Option<(PathBuf, File)>>,
}

impl MacOsBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a backend that uses macOS `/usr/libexec/authopen` to obtain an authorized raw disk
    /// file descriptor when running unprivileged (e.g. inside `beagle-gui`).
    #[must_use]
    pub fn with_authopen() -> Self {
        Self {
            use_authopen: true,
            cached_rw: Mutex::new(None),
        }
    }

    fn clear_cached_fd(&self) {
        if let Ok(mut guard) = self.cached_rw.lock() {
            *guard = None;
        }
    }

    fn take_cloned_cached_fd(&self, raw_path: &Path) -> Option<File> {
        let mut cloned = self.cached_rw.lock().ok().and_then(|guard| {
            let (cached_path, file) = guard.as_ref()?;
            (cached_path == raw_path).then(|| file.try_clone().ok())?
        })?;
        let _ = cloned.seek(SeekFrom::Start(0));
        Some(cloned)
    }

    fn store_cached_fd(&self, raw_path: &Path, file: &File) {
        if let Ok(cloned) = file.try_clone()
            && let Ok(mut guard) = self.cached_rw.lock()
        {
            *guard = Some((raw_path.to_path_buf(), cloned));
        }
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

    fn inspect_whole_disk(disk_id: &str, mount_points: Vec<PathBuf>) -> Result<BlockDevice> {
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
    let digits_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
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

#[repr(C)]
struct AlignedCmsgBuf {
    _align: [libc::cmsghdr; 0],
    bytes: [u8; 64],
}

fn recv_scm_rights_fd(sock: &UnixStream) -> io::Result<Option<File>> {
    let mut dummy = [0u8; 16];
    let mut iov = libc::iovec {
        iov_base: dummy.as_mut_ptr().cast(),
        iov_len: dummy.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf {
        _align: [],
        bytes: [0u8; 64],
    };

    // SAFETY: `msghdr` is a plain C struct whose zeroed representation is valid on macOS.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.bytes.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.bytes.len() as libc::socklen_t;

    loop {
        // SAFETY: `sock` is a valid connected Unix socket and `msg` points to valid stack buffers.
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
        if rc >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }

    // SAFETY: `CMSG_LEN` is a pure size calculation for a single `RawFd`.
    let min_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) } as usize;
    // SAFETY: `msg` was populated by `recvmsg` using our aligned `cmsg_buf`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is a valid control header returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
        let (level, ty, clen) =
            unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS && (clen as usize) >= min_len {
            // SAFETY: `clen >= CMSG_LEN(size_of::<RawFd>())`, so `CMSG_DATA` holds a `RawFd`.
            let fd = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>()) };
            if fd >= 0 {
                // SAFETY: `fd` is a newly received valid file descriptor; mark it close-on-exec.
                unsafe {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                // SAFETY: `fd` is exclusively owned by this process after `SCM_RIGHTS` receipt.
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                return Ok(Some(File::from(owned)));
            }
        }
        // SAFETY: `msg` and `cmsg` remain valid while walking the control buffer.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    Ok(None)
}

/// Opens `path` using Apple's built-in `/usr/libexec/authopen -stdoutpipe` (`SCM_RIGHTS`).
fn open_via_authopen(path: &Path, open_flags: libc::c_int) -> Result<File> {
    let (parent_sock, child_sock) = UnixStream::pair().map_err(|e| {
        BeagleError::PlatformError(format!("failed creating socketpair for authopen: {e}"))
    })?;

    let child_stdio = Stdio::from(OwnedFd::from(child_sock));
    let child = Command::new("/usr/libexec/authopen")
        .arg("-stdoutpipe")
        .arg("-o")
        .arg(open_flags.to_string())
        .arg(path)
        .stdin(Stdio::null())
        .stdout(child_stdio)
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            BeagleError::PlatformError(format!("failed to launch /usr/libexec/authopen: {e}"))
        })?;

    let received = recv_scm_rights_fd(&parent_sock);
    drop(parent_sock);

    let (status_ok, stderr_text) = match child.wait_with_output() {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ),
        Err(e) => (false, e.to_string()),
    };

    if let Ok(Some(file)) = received {
        return Ok(file);
    }

    let lower = stderr_text.to_ascii_lowercase();
    if lower.contains("operation not permitted") || lower.contains("permission denied") {
        return Err(BeagleError::PlatformError(format!(
            "Permission denied opening '{}' ({}). On macOS, open System Settings -> Privacy & Security -> Files & Folders (Removable Volumes) or Full Disk Access, enable Beagle, and restart the app.",
            path.display(),
            stderr_text
        )));
    }
    if lower.contains("cancel") || stderr_text.contains("-60006") {
        return Err(BeagleError::Cancelled);
    }
    if lower.contains("authorization") || (!status_ok && stderr_text.is_empty()) {
        return Err(BeagleError::PlatformError(format!(
            "Administrator authorization for '{}' was cancelled or denied{}.",
            path.display(),
            if stderr_text.is_empty() {
                String::new()
            } else {
                format!(" ({stderr_text})")
            }
        )));
    }

    Err(BeagleError::PlatformError(format!(
        "authopen failed for '{}': {}",
        path.display(),
        stderr_text
    )))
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
        if let Some(file) = self.take_cloned_cached_fd(&device.raw_path) {
            enable_nocache(&file);
            return Ok(Box::new(FileDeviceHandle::new(
                file,
                device.size_bytes,
                device.sector_size,
            )));
        }

        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .open(&device.raw_path)
        {
            Ok(f) => f,
            Err(e) if self.use_authopen && e.kind() == io::ErrorKind::PermissionDenied => {
                let f = open_via_authopen(&device.raw_path, libc::O_RDWR)?;
                self.store_cached_fd(&device.raw_path, &f);
                f
            }
            Err(e) => return Err(map_open_error(e, &device.raw_path)),
        };
        enable_nocache(&file);
        Ok(Box::new(FileDeviceHandle::new(
            file,
            device.size_bytes,
            device.sector_size,
        )))
    }

    fn open_ro(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>> {
        if let Some(file) = self.take_cloned_cached_fd(&device.raw_path) {
            enable_nocache(&file);
            return Ok(Box::new(FileDeviceHandle::new(
                file,
                device.size_bytes,
                device.sector_size,
            )));
        }

        let file = match OpenOptions::new().read(true).open(&device.raw_path) {
            Ok(f) => f,
            Err(e) if self.use_authopen && e.kind() == io::ErrorKind::PermissionDenied => {
                open_via_authopen(&device.raw_path, libc::O_RDONLY)?
            }
            Err(e) => return Err(map_open_error(e, &device.raw_path)),
        };
        enable_nocache(&file);
        Ok(Box::new(FileDeviceHandle::new(
            file,
            device.size_bytes,
            device.sector_size,
        )))
    }

    fn reread_partitions(&self, _device: &BlockDevice) -> Result<()> {
        // Release any cached authopen FD so macOS immediately probes the new partition table.
        self.clear_cached_fd();
        Ok(())
    }

    fn eject(&self, device: &BlockDevice) -> Result<()> {
        // Ensure no cached raw disk FD remains open before asking macOS to eject the device.
        self.clear_cached_fd();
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
