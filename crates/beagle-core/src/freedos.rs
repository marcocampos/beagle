use crate::device::{BlockDevice, DeviceBackend, DeviceSafetyPolicy};
use crate::fd_broker::open_read;
use crate::flash::verify::{
    ExpectedFatFile, ExpectedFileCheck, format_sha256_hex, verify_fat32_files,
};
use crate::partition::fat32::{create_fat_file, ensure_dir_all, format_and_open_fat32};
use crate::partition::{
    BiosBootTarget, FREEDOS_STUB_KERNEL_BIN, PartitionScheme, create_single_partition,
    install_fat32_bios_vbr,
};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::{BeagleError, Result};
use fatfs::FileSystem;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Options for creating a Legacy BIOS FreeDOS-compatible bootable USB drive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreeDosOptions {
    pub volume_label: String,
    /// Optional directory containing upstream FreeDOS system files (`KERNEL.SYS`, `COMMAND.COM`, etc.).
    /// If `None`, Beagle installs its built-in pure-x86 FreeDOS-compatible minimal DOS shell (`KERNEL.SYS`).
    pub freedos_dir: Option<PathBuf>,
    /// Optional extra files or directories (e.g., motherboard BIOS update utilities) copied onto the USB root.
    pub extra_paths: Vec<PathBuf>,
    pub verify: bool,
    pub eject: bool,
    pub safety: DeviceSafetyPolicy,
}

impl Default for FreeDosOptions {
    fn default() -> Self {
        Self {
            volume_label: "BEAGLE_DOS".to_string(),
            freedos_dir: None,
            extra_paths: Vec::new(),
            verify: true,
            eject: false,
            safety: DeviceSafetyPolicy::strict(),
        }
    }
}

/// Summary returned after creating a FreeDOS bootable USB drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeDosReport {
    pub device: BlockDevice,
    pub volume_label: String,
    pub used_builtin_shell: bool,
    pub files_written: usize,
    pub bytes_written: u64,
    pub verified: bool,
    pub elapsed_ms: u64,
}

/// Creates a Legacy BIOS MBR + FAT32 FreeDOS-compatible bootable USB drive.
pub fn create_freedos_usb(
    backend: &dyn DeviceBackend,
    target: &str,
    options: &FreeDosOptions,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<FreeDosReport> {
    let start = Instant::now();
    cancel.check()?;

    let device = backend.resolve_device(target)?;
    options.safety.validate_target(&device)?;

    // Validate optional freedos_dir upfront before wiping the target disk
    if let Some(ref dir) = options.freedos_dir {
        if !dir.is_dir() {
            return Err(BeagleError::InvalidImage {
                path: dir.clone(),
                reason: "FreeDOS source path is not a directory".into(),
            });
        }
        let has_kernel = fs::read_dir(dir)?.flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("kernel.sys")
        });
        if !has_kernel {
            return Err(BeagleError::InvalidImage {
                path: dir.clone(),
                reason: "FreeDOS directory does not contain KERNEL.SYS".into(),
            });
        }
    }

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Unmounting,
        message: format!("Unmounting {}", device.device_path.display()),
    });
    backend.unmount(&device)?;

    let mut handle = backend.open_rw(&device)?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Partitioning,
        message: format!(
            "Creating MBR partition table on {}",
            device.device_path.display()
        ),
    });
    let layout =
        create_single_partition(&mut *handle, PartitionScheme::Mbr, &options.volume_label)?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Formatting,
        message: format!("Formatting FAT32 volume '{}'", options.volume_label),
    });
    let fs = format_and_open_fat32(&mut *handle, &layout, &options.volume_label)?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Extracting,
        message: "Writing FreeDOS boot files".into(),
    });

    let mut expected_files = Vec::new();
    let mut bytes_written = 0u64;
    let mut files_written = 0usize;
    let used_builtin_shell = options.freedos_dir.is_none();

    if let Some(ref src_dir) = options.freedos_dir {
        copy_host_dir_into_fat(
            src_dir,
            "",
            &fs,
            cancel,
            &mut bytes_written,
            &mut files_written,
            &mut expected_files,
        )?;
    } else {
        // Install built-in pure-x86 FreeDOS-compatible DOS utility shell as KERNEL.SYS
        write_bytes_to_fat(
            &fs,
            "KERNEL.SYS",
            FREEDOS_STUB_KERNEL_BIN,
            &mut bytes_written,
            &mut files_written,
            &mut expected_files,
        )?;
        let readme = b"Beagle FreeDOS-Compatible Bootable USB\r\n\
                       This FAT32 volume boots KERNEL.SYS at 0060:0000 (FreeDOS VBR contract).\r\n\
                       Copy BIOS/firmware utilities here, or replace KERNEL.SYS with upstream\r\n\
                       FreeDOS KERNEL.SYS + COMMAND.COM for full DOS compatibility.\r\n";
        write_bytes_to_fat(
            &fs,
            "README.TXT",
            readme,
            &mut bytes_written,
            &mut files_written,
            &mut expected_files,
        )?;
    }

    // Copy any extra user-supplied files or directories (e.g. BIOS update tools)
    for extra in &options.extra_paths {
        cancel.check()?;
        let name = extra
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| BeagleError::InvalidImage {
                path: extra.clone(),
                reason: "invalid extra file path".into(),
            })?;
        if extra.is_dir() {
            ensure_dir_all(&fs, &name)?;
            copy_host_dir_into_fat(
                extra,
                &name,
                &fs,
                cancel,
                &mut bytes_written,
                &mut files_written,
                &mut expected_files,
            )?;
        } else if extra.is_file() {
            copy_host_file_into_fat(
                extra,
                &name,
                &fs,
                cancel,
                &mut bytes_written,
                &mut files_written,
                &mut expected_files,
            )?;
        } else {
            return Err(BeagleError::InvalidImage {
                path: extra.clone(),
                reason: "extra path does not exist".into(),
            });
        }
    }

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Flushing,
        message: "Finalizing FAT32 volume".into(),
    });
    fs.unmount()
        .map_err(|e| BeagleError::FilesystemError(format!("FAT32 unmount failed: {e}")))?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::InstallingBootloader,
        message: "Installing FreeDOS Legacy BIOS FAT32 VBR (KERNEL.SYS @ 0060:0000)".into(),
    });
    install_fat32_bios_vbr(&mut *handle, &layout, BiosBootTarget::FreeDosKernel)?;

    handle.sync_all_data()?;
    drop(handle);

    let verified = if options.verify {
        verify_fat32_files(backend, &device, &layout, &expected_files, progress, cancel)?;
        true
    } else {
        false
    };

    let _ = backend.reread_partitions(&device);
    if options.eject {
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Ejecting,
            message: format!("Ejecting {}", device.device_path.display()),
        });
        backend.eject(&device)?;
    }

    let elapsed_ms = start.elapsed().as_millis() as u64;
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Completed,
        message: "FreeDOS bootable USB created successfully".into(),
    });

    Ok(FreeDosReport {
        device,
        volume_label: options.volume_label.clone(),
        used_builtin_shell,
        files_written,
        bytes_written,
        verified,
        elapsed_ms,
    })
}

fn write_bytes_to_fat<T: Read + Write + Seek>(
    fs: &FileSystem<T>,
    rel_path: &str,
    data: &[u8],
    bytes_written: &mut u64,
    files_written: &mut usize,
    expected: &mut Vec<ExpectedFatFile>,
) -> Result<()> {
    let mut out = create_fat_file(fs, rel_path)?;
    out.write_all(data)?;
    out.flush()?;
    *bytes_written += data.len() as u64;
    *files_written += 1;
    expected.push(ExpectedFatFile {
        path: rel_path.to_string(),
        size: data.len() as u64,
        check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(data))),
    });
    Ok(())
}

fn copy_host_file_into_fat<T: Read + Write + Seek>(
    host_path: &Path,
    rel_path: &str,
    fs: &FileSystem<T>,
    cancel: &CancelToken,
    bytes_written: &mut u64,
    files_written: &mut usize,
    expected: &mut Vec<ExpectedFatFile>,
) -> Result<()> {
    let mut src = open_read(host_path)?;
    let mut out = create_fat_file(fs, rel_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut size = 0u64;
    loop {
        cancel.check()?;
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        size += n as u64;
    }
    out.flush()?;
    *bytes_written += size;
    *files_written += 1;
    expected.push(ExpectedFatFile {
        path: rel_path.to_string(),
        size,
        check: ExpectedFileCheck::FullSha256(format_sha256_hex(&hasher.finalize())),
    });
    Ok(())
}

fn copy_host_dir_into_fat<T: Read + Write + Seek>(
    host_dir: &Path,
    fat_prefix: &str,
    fs: &FileSystem<T>,
    cancel: &CancelToken,
    bytes_written: &mut u64,
    files_written: &mut usize,
    expected: &mut Vec<ExpectedFatFile>,
) -> Result<()> {
    for entry in fs::read_dir(host_dir)? {
        cancel.check()?;
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if fat_prefix.is_empty() {
            name
        } else {
            format!("{fat_prefix}/{name}")
        };
        if path.is_dir() {
            ensure_dir_all(fs, &rel)?;
            copy_host_dir_into_fat(
                &path,
                &rel,
                fs,
                cancel,
                bytes_written,
                files_written,
                expected,
            )?;
        } else if path.is_file() {
            copy_host_file_into_fat(
                &path,
                &rel,
                fs,
                cancel,
                bytes_written,
                files_written,
                expected,
            )?;
        }
    }
    Ok(())
}
