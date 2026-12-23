pub mod iso;
pub mod raw;
pub mod verify;

use crate::device::{BlockDevice, DeviceBackend, DeviceSafetyPolicy};
use crate::image::{ImageInfo, RecommendedFlashMode, inspect_image};
use crate::partition::{BiosBootTarget, IsoFilesystem, PartitionScheme};
use crate::windows::WindowsUnattendOptions;
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// How an image should be written to the target USB device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashMode {
    /// Automatically choose raw/DD for hybrid/raw images and GPT+FAT32 extraction for Windows/standard ISOs.
    #[default]
    Auto,
    /// Raw sector-by-sector write (DD mode).
    Raw,
    /// Partition (GPT/MBR) + format FAT32 + extract ISO/UDF contents (splitting `install.wim` > 4 GiB).
    Iso,
}

/// Target firmware boot mode when creating partitioned USB drives in `Iso` mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSystem {
    /// Automatically choose UEFI (GPT) for Win7/10/11, Legacy BIOS (MBR) for WinXP,
    /// or BIOS+UEFI dual-boot when `PartitionScheme::Mbr` is explicitly chosen.
    #[default]
    Auto,
    /// Pure UEFI boot (GPT + FAT32).
    Uefi,
    /// Legacy BIOS + UEFI dual-boot (MBR with Stage-0 bootcode + FAT32 VBR for BOOTMGR/NTLDR).
    Bios,
}

/// Configuration for a flash operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashOptions {
    pub mode: FlashMode,
    /// Explicit partition scheme, or `None` to choose automatically based on image & `target_system`.
    pub partition_scheme: Option<PartitionScheme>,
    pub target_system: TargetSystem,
    pub volume_label: Option<String>,
    pub verify: bool,
    pub eject: bool,
    pub safety: DeviceSafetyPolicy,
    /// Max part size in bytes when splitting WIM files (defaults to 3,800 MiB, safely under FAT32's 4 GiB - 1 limit).
    pub wim_split_bytes: u64,
    /// Target filesystem in `Iso` mode (`Auto`, `Fat32`, or `Exfat` with trailing 2 MiB UEFI ESP).
    #[serde(default)]
    pub iso_filesystem: IsoFilesystem,
    /// Optional custom `BOOTX64.EFI` path to install onto the UEFI ESP in `Exfat` mode
    /// (defaults to Beagle's embedded pure-Rust UEFI exFAT chainloader).
    #[serde(default)]
    pub uefi_esp_efi_override: Option<PathBuf>,
    /// Optional Windows 10/11 unattended installation & bypass options (`autounattend.xml`).
    #[serde(default)]
    pub windows_unattend: WindowsUnattendOptions,
    /// Optional host directories/files containing Windows storage/Wi-Fi/NIC drivers to inject into
    /// `$WinPEDriver$` on the target USB volume (auto-loaded by Windows Setup).
    #[serde(default)]
    pub win_driver_dirs: Vec<PathBuf>,
    /// Optional Live Linux persistent ext4 partition size in MiB appended after raw hybrid ISO flashing
    /// (`Some(0)` uses all remaining free space on the USB drive; `None` disables persistence).
    #[serde(default)]
    pub persist_mib: Option<u64>,
    /// Optional ext4 volume label for the persistence partition (defaults to `"persistence"` for
    /// Debian/Kali ISOs with `/persistence.conf`, or `"writable"` for Ubuntu/others).
    #[serde(default)]
    pub persist_label: Option<String>,
}

impl Default for FlashOptions {
    fn default() -> Self {
        Self {
            mode: FlashMode::Auto,
            partition_scheme: None,
            target_system: TargetSystem::Auto,
            volume_label: None,
            verify: true,
            eject: false,
            safety: DeviceSafetyPolicy::strict(),
            wim_split_bytes: 3_800 * 1024 * 1024,
            iso_filesystem: IsoFilesystem::Auto,
            uefi_esp_efi_override: None,
            windows_unattend: WindowsUnattendOptions::default(),
            win_driver_dirs: Vec::new(),
            persist_mib: None,
            persist_label: None,
        }
    }
}

/// Summary returned after a successful flash operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashReport {
    pub device: BlockDevice,
    pub image: ImageInfo,
    pub effective_mode: FlashMode,
    pub partition_scheme: Option<PartitionScheme>,
    pub filesystem: Option<IsoFilesystem>,
    pub bios_boot_target: BiosBootTarget,
    pub bytes_written: u64,
    pub files_extracted: Option<usize>,
    pub wim_parts_created: Option<usize>,
    pub persistence_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub verified: bool,
    pub elapsed_ms: u64,
}

/// High-level orchestrator for inspecting, validating, flashing, and verifying USB drives.
pub struct FlashEngine<'a> {
    backend: &'a dyn DeviceBackend,
}

impl<'a> FlashEngine<'a> {
    pub fn new(backend: &'a dyn DeviceBackend) -> Self {
        Self { backend }
    }

    pub fn flash(
        &self,
        image_path: impl AsRef<Path>,
        target: &str,
        options: &FlashOptions,
        progress: &dyn ProgressReporter,
        cancel: &CancelToken,
    ) -> Result<FlashReport> {
        let start = Instant::now();
        cancel.check()?;

        // 1. Inspect image
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Inspecting,
            message: format!("Inspecting image {}", image_path.as_ref().display()),
        });
        let image_info = inspect_image(image_path.as_ref())?;

        // 2. Resolve & validate target device safety
        let device = self.backend.resolve_device(target)?;
        options.safety.validate_target(&device)?;

        if let Some(img_size) = image_info.uncompressed_size
            && img_size > device.size_bytes
        {
            return Err(BeagleError::ImageTooLarge {
                device: device.device_path.display().to_string(),
                image_bytes: img_size,
                device_bytes: device.size_bytes,
            });
        }

        // 3. Determine effective mode
        let effective_mode = match options.mode {
            FlashMode::Auto => match image_info.recommended_mode {
                RecommendedFlashMode::Raw => FlashMode::Raw,
                RecommendedFlashMode::WindowsUefi
                | RecommendedFlashMode::WindowsBios
                | RecommendedFlashMode::IsoExtract => FlashMode::Iso,
            },
            explicit => explicit,
        };

        cancel.check()?;

        // 4. Unmount any active partitions on the target drive
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Unmounting,
            message: format!("Unmounting {}", device.device_path.display()),
        });
        self.backend.unmount(&device)?;

        // 5. Execute selected mode
        let mut report = match effective_mode {
            FlashMode::Raw | FlashMode::Auto => raw::flash_raw(
                self.backend,
                &device,
                &image_info,
                options,
                progress,
                cancel,
            )?,
            FlashMode::Iso => iso::flash_iso(
                self.backend,
                &device,
                &image_info,
                options,
                progress,
                cancel,
            )?,
        };

        // 6. Ask kernel to refresh partition table (best-effort)
        if let Err(e) = self.backend.reread_partitions(&device) {
            progress.on_event(ProgressEvent::Warning {
                message: format!("partition table refresh warning: {e}"),
            });
        }

        // 7. Optional eject
        if options.eject {
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::Ejecting,
                message: format!("Ejecting {}", device.device_path.display()),
            });
            self.backend.eject(&device)?;
        }

        report.elapsed_ms = start.elapsed().as_millis() as u64;
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Completed,
            message: "Flash completed successfully".into(),
        });

        Ok(report)
    }
}
