use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub mod macos_iokit;
pub mod mock;

pub use mock::{MockBackend, MockDevice};

/// Real-time hotplug event emitted by [`DeviceBackend::watch_devices`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DeviceEvent {
    Added { device: BlockDevice },
    Removed { id: String, device_path: PathBuf },
}

/// Hardware transport bus for a block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusType {
    Usb,
    Sd,
    Thunderbolt,
    Sata,
    Nvme,
    Scsi,
    Virtual,
    Unknown,
}

impl std::fmt::Display for BusType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Usb => "USB",
            Self::Sd => "SD",
            Self::Thunderbolt => "Thunderbolt",
            Self::Sata => "SATA",
            Self::Nvme => "NVMe",
            Self::Scsi => "SCSI",
            Self::Virtual => "Virtual",
            Self::Unknown => "Unknown",
        };
        f.write_str(s)
    }
}

/// Platform-independent representation of a whole block device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDevice {
    /// Short identifier (e.g., `disk4` on macOS, `sdb` on Linux).
    pub id: String,
    /// Block device path (e.g., `/dev/disk4`, `/dev/sdb`).
    pub device_path: PathBuf,
    /// Optimal raw device path for streaming I/O (e.g., `/dev/rdisk4` on macOS, `/dev/sdb` on Linux).
    pub raw_path: PathBuf,
    /// Human-readable vendor/model description.
    pub name: String,
    /// Total capacity in bytes.
    pub size_bytes: u64,
    /// Logical sector size in bytes (typically 512 or 4096).
    pub sector_size: u32,
    /// Underlying transport bus.
    pub bus_type: BusType,
    /// Whether the OS reports this device as removable or external.
    pub is_removable: bool,
    /// Whether this device backs the running operating system or critical mounts.
    pub is_system: bool,
    /// Whether the media is write-protected / read-only.
    pub is_read_only: bool,
    /// Whether the device is virtual (e.g., disk image, loop device, synthesized APFS container).
    pub is_virtual: bool,
    /// Currently mounted paths associated with partitions on this device.
    pub mount_points: Vec<PathBuf>,
}

impl BlockDevice {
    /// Returns true if this device appears safe for normal USB flashing.
    pub fn is_safe_removable(&self) -> bool {
        self.is_removable && !self.is_system && !self.is_virtual && !self.is_read_only
    }
}

/// Filter applied when listing block devices.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DeviceFilter {
    pub include_system: bool,
    pub include_non_removable: bool,
    pub include_virtual: bool,
}

impl DeviceFilter {
    /// Default safe filter: only physical, removable, non-system devices.
    pub fn removable_only() -> Self {
        Self::default()
    }

    /// Include every discovered whole disk (useful for `--all` inspection).
    pub fn all() -> Self {
        Self {
            include_system: true,
            include_non_removable: true,
            include_virtual: true,
        }
    }

    pub fn matches(&self, dev: &BlockDevice) -> bool {
        if !self.include_system && dev.is_system {
            return false;
        }
        if !self.include_non_removable && !dev.is_removable {
            return false;
        }
        if !self.include_virtual && dev.is_virtual {
            return false;
        }
        true
    }
}

/// Safety guardrail policy evaluated before any destructive disk write.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DeviceSafetyPolicy {
    /// If true, bypasses removable/system/virtual guards (still refuses read-only and root `/`).
    pub allow_unsafe_target: bool,
}

const CRITICAL_MOUNT_POINTS: &[&str] = &[
    "/",
    "/System",
    "/System/Volumes/Data",
    "/System/Volumes/VM",
    "/System/Volumes/Preboot",
    "/boot",
    "/boot/efi",
    "/usr",
    "/var",
    "/home",
    "/Users",
];

pub fn is_critical_mount(path: &Path) -> bool {
    CRITICAL_MOUNT_POINTS
        .iter()
        .any(|crit| path == Path::new(crit))
}

impl DeviceSafetyPolicy {
    pub fn strict() -> Self {
        Self {
            allow_unsafe_target: false,
        }
    }

    pub fn validate_target(&self, device: &BlockDevice) -> Result<()> {
        let label = device.device_path.display().to_string();

        if device.is_read_only {
            return Err(BeagleError::UnsafeTarget {
                device: label,
                reason: "target device is read-only / write-protected".into(),
            });
        }

        if let Some(crit) = device.mount_points.iter().find(|p| is_critical_mount(p)) {
            return Err(BeagleError::UnsafeTarget {
                device: label,
                reason: format!("target backs critical OS mount point '{}'", crit.display()),
            });
        }

        if !self.allow_unsafe_target {
            if device.is_system {
                return Err(BeagleError::UnsafeTarget {
                    device: label,
                    reason: "target is marked as an internal/system disk".into(),
                });
            }
            if device.is_virtual {
                return Err(BeagleError::UnsafeTarget {
                    device: label,
                    reason: "target is a virtual/synthesized disk".into(),
                });
            }
            if !device.is_removable {
                return Err(BeagleError::UnsafeTarget {
                    device: label,
                    reason: "target is not reported as removable/external media".into(),
                });
            }
        }

        if device.size_bytes == 0 {
            return Err(BeagleError::UnsafeTarget {
                device: label,
                reason: "target device reports zero capacity (no media inserted?)".into(),
            });
        }

        Ok(())
    }
}

/// Handle to an opened raw block device (real OS file or file-backed mock).
pub trait DeviceHandle: Read + Write + Seek + Send {
    fn size_bytes(&self) -> u64;
    fn sector_size(&self) -> u32;
    fn sync_all_data(&mut self) -> Result<()>;
}

/// Platform abstraction for block device enumeration and lifecycle management.
pub trait DeviceBackend: Send + Sync {
    fn list_devices(&self, filter: &DeviceFilter) -> Result<Vec<BlockDevice>>;

    /// Resolves a user-supplied target string (e.g., `/dev/disk4`, `/dev/rdisk4`, `disk4`, `/dev/sdb`).
    fn resolve_device(&self, target: &str) -> Result<BlockDevice> {
        let all = self.list_devices(&DeviceFilter::all())?;
        let trimmed = target.trim();
        let target_path = Path::new(trimmed);

        all.into_iter()
            .find(|d| d.id == trimmed || d.device_path == target_path || d.raw_path == target_path)
            .ok_or_else(|| BeagleError::DeviceNotFound {
                target: target.to_string(),
            })
    }

    fn unmount(&self, device: &BlockDevice) -> Result<()>;
    fn open_rw(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>>;
    fn open_ro(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>>;
    fn reread_partitions(&self, device: &BlockDevice) -> Result<()>;
    fn eject(&self, device: &BlockDevice) -> Result<()>;

    /// Watches for device plug/unplug events until `cancel` is triggered.
    ///
    /// Native backends (e.g., macOS DiskArbitration) override this with event-driven OS callbacks;
    /// the default implementation performs a lightweight diff-poll every 500 ms.
    fn watch_devices(
        &self,
        filter: &DeviceFilter,
        cancel: &crate::progress::CancelToken,
        on_event: &mut dyn FnMut(DeviceEvent),
    ) -> Result<()> {
        let mut known: std::collections::HashMap<String, BlockDevice> =
            std::collections::HashMap::new();
        while !cancel.is_cancelled() {
            let current = self.list_devices(filter)?;
            let mut next_ids = std::collections::HashSet::with_capacity(current.len());
            for dev in current {
                next_ids.insert(dev.id.clone());
                if !known.contains_key(&dev.id) {
                    on_event(DeviceEvent::Added {
                        device: dev.clone(),
                    });
                    known.insert(dev.id.clone(), dev);
                }
            }
            let removed: Vec<(String, PathBuf)> = known
                .iter()
                .filter(|(id, _)| !next_ids.contains(*id))
                .map(|(id, d)| (id.clone(), d.device_path.clone()))
                .collect();
            for (id, device_path) in removed {
                known.remove(&id);
                on_event(DeviceEvent::Removed { id, device_path });
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        Ok(())
    }
}

/// Returns the native platform `DeviceBackend` for the current OS.
pub fn default_backend() -> Box<dyn DeviceBackend> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsBackend::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxBackend::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        compile_error!("beagle-core currently supports macOS and Linux");
    }
}

/// Returns a `DeviceBackend` suited for interactive desktop GUI runs.
///
/// On macOS, enables Apple's built-in `/usr/libexec/authopen` (`SCM_RIGHTS`) fallback when
/// opening `/dev/rdiskN` requires elevation, running directly in-process without `osascript`.
pub fn default_interactive_backend() -> Box<dyn DeviceBackend> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsBackend::with_authopen())
    }
    #[cfg(not(target_os = "macos"))]
    {
        default_backend()
    }
}

/// Standard `std::fs::File`-backed `DeviceHandle`.
pub(crate) struct FileDeviceHandle {
    file: std::fs::File,
    size_bytes: u64,
    sector_size: u32,
}

impl FileDeviceHandle {
    pub fn new(file: std::fs::File, size_bytes: u64, sector_size: u32) -> Self {
        Self {
            file,
            size_bytes,
            sector_size: sector_size.max(512),
        }
    }
}

impl Read for FileDeviceHandle {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for FileDeviceHandle {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl Seek for FileDeviceHandle {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.file.seek(pos)
    }
}

impl DeviceHandle for FileDeviceHandle {
    fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn sync_all_data(&mut self) -> Result<()> {
        self.file.flush()?;

        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            // `_IO('d', 22)` from macOS `<sys/disk.h>`: flush device write cache on raw disks.
            const DKIOCSYNCHRONIZECACHE: libc::c_ulong = 0x2000_6416;

            if let Err(err) = self.file.sync_all() {
                let raw_err = err.raw_os_error();
                if matches!(
                    raw_err,
                    Some(libc::ENOTTY) | Some(libc::EINVAL) | Some(libc::ENOTSUP)
                ) {
                    // Raw character devices (`/dev/rdiskN`) reject `F_FULLFSYNC` with ENOTTY.
                    // Issue `DKIOCSYNCHRONIZECACHE` (best-effort) + `fsync` fallback.
                    let fd = self.file.as_raw_fd();
                    // SAFETY: `fd` is a valid open file descriptor; `DKIOCSYNCHRONIZECACHE` takes
                    // no pointer argument and `fsync` operates strictly on the descriptor.
                    let _ = unsafe { libc::ioctl(fd, DKIOCSYNCHRONIZECACHE) };
                    // SAFETY: `fd` is a valid open file descriptor.
                    let _ = unsafe { libc::fsync(fd) };
                } else {
                    return Err(BeagleError::Io(err));
                }
            }
            Ok(())
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.file.sync_all()?;
            Ok(())
        }
    }
}

/// Maps `std::io::ErrorKind::PermissionDenied` into a clearer `BeagleError::PermissionDenied`.
pub(crate) fn map_open_error(err: std::io::Error, path: &Path) -> BeagleError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        BeagleError::PermissionDenied {
            path: path.to_path_buf(),
        }
    } else {
        BeagleError::Io(err)
    }
}
