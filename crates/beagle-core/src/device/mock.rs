use super::{BlockDevice, BusType, DeviceBackend, DeviceFilter, DeviceHandle, FileDeviceHandle};
use crate::{BeagleError, Result};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// File-backed virtual block device for safe deterministic testing without touching real disks.
#[derive(Debug, Clone)]
pub struct MockDevice {
    pub info: BlockDevice,
    pub backing_file: PathBuf,
}

impl MockDevice {
    /// Creates a new removable USB mock device backed by `backing_file` of `size_bytes`.
    pub fn create(id: &str, backing_file: impl AsRef<Path>, size_bytes: u64) -> Result<Self> {
        let path = backing_file.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        file.set_len(size_bytes)?;

        let info = BlockDevice {
            id: id.to_string(),
            device_path: path.clone(),
            raw_path: path.clone(),
            name: format!("Mock USB Drive ({id})"),
            size_bytes,
            sector_size: 512,
            bus_type: BusType::Usb,
            is_removable: true,
            is_system: false,
            is_read_only: false,
            is_virtual: false,
            mount_points: Vec::new(),
        };

        Ok(Self {
            info,
            backing_file: path,
        })
    }

    /// Opens an existing file-backed virtual USB image without truncating it.
    pub fn open_existing(id: &str, backing_file: impl AsRef<Path>) -> Result<Self> {
        let path = backing_file.as_ref().to_path_buf();
        let meta = std::fs::metadata(&path)?;
        let info = BlockDevice {
            id: id.to_string(),
            device_path: path.clone(),
            raw_path: path.clone(),
            name: format!("Mock USB Drive ({id})"),
            size_bytes: meta.len(),
            sector_size: 512,
            bus_type: BusType::Usb,
            is_removable: true,
            is_system: false,
            is_read_only: false,
            is_virtual: false,
            mount_points: Vec::new(),
        };
        Ok(Self {
            info,
            backing_file: path,
        })
    }
}

/// In-memory `DeviceBackend` managing one or more `MockDevice`s.
#[derive(Debug, Default, Clone)]
pub struct MockBackend {
    devices: Arc<Mutex<Vec<MockDevice>>>,
    unmounted_ids: Arc<Mutex<Vec<String>>>,
    ejected_ids: Arc<Mutex<Vec<String>>>,
}

impl MockBackend {
    pub fn new(devices: Vec<MockDevice>) -> Self {
        Self {
            devices: Arc::new(Mutex::new(devices)),
            unmounted_ids: Arc::new(Mutex::new(Vec::new())),
            ejected_ids: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn unmounted_ids(&self) -> Vec<String> {
        self.unmounted_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn ejected_ids(&self) -> Vec<String> {
        self.ejected_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn find(&self, id: &str) -> Result<MockDevice> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|d| d.info.id == id)
            .cloned()
            .ok_or_else(|| BeagleError::DeviceNotFound {
                target: id.to_string(),
            })
    }
}

impl DeviceBackend for MockBackend {
    fn list_devices(&self, filter: &DeviceFilter) -> Result<Vec<BlockDevice>> {
        let guard = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .iter()
            .map(|m| m.info.clone())
            .filter(|d| filter.matches(d))
            .collect())
    }

    fn unmount(&self, device: &BlockDevice) -> Result<()> {
        self.unmounted_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(device.id.clone());
        Ok(())
    }

    fn open_rw(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>> {
        let mock = self.find(&device.id)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mock.backing_file)?;
        Ok(Box::new(FileDeviceHandle::new(
            file,
            mock.info.size_bytes,
            mock.info.sector_size,
        )))
    }

    fn open_ro(&self, device: &BlockDevice) -> Result<Box<dyn DeviceHandle>> {
        let mock = self.find(&device.id)?;
        let file = OpenOptions::new().read(true).open(&mock.backing_file)?;
        Ok(Box::new(FileDeviceHandle::new(
            file,
            mock.info.size_bytes,
            mock.info.sector_size,
        )))
    }

    fn reread_partitions(&self, _device: &BlockDevice) -> Result<()> {
        Ok(())
    }

    fn eject(&self, device: &BlockDevice) -> Result<()> {
        self.ejected_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(device.id.clone());
        Ok(())
    }
}
