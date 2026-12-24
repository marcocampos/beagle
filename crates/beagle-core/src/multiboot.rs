//! Pure-Rust Multi-Boot USB creator & manager (Ventoy-style UEFI Multi-ISO on exFAT).
//!
//! Formats a dual-partition GPT disk:
//! - Partition 1 (`BEAGLE_MB`): exFAT data partition with `/isos/` directory (no 4 GiB limit)
//! - Partition 2 (`BEAGLE_ESP`): 2 MiB FAT12 UEFI ESP carrying Beagle's pure-Rust x86_64 & aarch64
//!   UEFI Multi-Boot Menu + Virtual ISO/El-Torito EFI chainloader (`BOOTX64.EFI` & `BOOTAA64.EFI`).
//!
//! Supports initializing a drive (`init_multiboot_usb`), listing installed ISOs & free space
//! (`list_multiboot_usb`), and appending additional `.iso` files in-place without erasing existing
//! ISOs (`add_multiboot_iso`).

use crate::device::{BlockDevice, DeviceBackend, DeviceHandle, DeviceSafetyPolicy};
use crate::fd_broker::{file_metadata, open_read};
use crate::flash::verify::{
    ExpectedFatFile, ExpectedFileCheck, format_sha256_hex, verify_exfat_files,
};
use crate::io_util::{le_u32, le_u64};
use crate::partition::exfat::{ExFatBuilder, ExFatReader, exfat_append_file};
use crate::partition::fat32::format_and_populate_uefi_esp;
use crate::partition::{
    PartitionLayout, PartitionScheme, UEFI_MULTIBOOT_BOOTAA64_EFI, UEFI_MULTIBOOT_BOOTX64_EFI,
    create_dual_exfat_uefi_partitions,
};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufReader, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const COPY_BUF_SIZE: usize = 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(120);

/// Options for initializing a fresh Beagle Multi-Boot USB drive (DESTRUCTIVE).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiBootInitOptions {
    pub volume_label: String,
    pub initial_isos: Vec<PathBuf>,
    pub verify: bool,
    pub eject: bool,
    pub safety: DeviceSafetyPolicy,
}

impl Default for MultiBootInitOptions {
    fn default() -> Self {
        Self {
            volume_label: "BEAGLE_MB".into(),
            initial_isos: Vec::new(),
            verify: true,
            eject: false,
            safety: DeviceSafetyPolicy::strict(),
        }
    }
}

/// An ISO entry stored on a Beagle Multi-Boot USB drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiBootIsoEntry {
    pub filename: String,
    pub path: String,
    pub size_bytes: u64,
}

/// Summary of an existing Beagle Multi-Boot USB drive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiBootStatus {
    pub device: BlockDevice,
    pub volume_label: Option<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub isos: Vec<MultiBootIsoEntry>,
}

/// Report returned after initializing or adding an ISO to a Beagle Multi-Boot USB drive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiBootReport {
    pub device: BlockDevice,
    pub volume_label: String,
    pub isos_written: Vec<MultiBootIsoEntry>,
    pub bytes_written: u64,
    pub verified: bool,
    pub elapsed_ms: u64,
}

/// Formats `target` as a Beagle Multi-Boot UEFI USB drive (GPT exFAT data partition + 2 MiB
/// dual-arch UEFI ESP with Beagle's pure-Rust Multi-Boot Menu) and copies `initial_isos` into `/isos/`.
pub fn init_multiboot_usb(
    backend: &dyn DeviceBackend,
    target: &str,
    options: &MultiBootInitOptions,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<MultiBootReport> {
    let started = Instant::now();
    cancel.check()?;

    let device = backend.resolve_device(target)?;
    options.safety.validate_target(&device)?;

    // Validate all source ISOs upfront before erasing target
    let mut iso_sources: Vec<(String, PathBuf, u64)> =
        Vec::with_capacity(options.initial_isos.len());
    let mut total_iso_bytes: u64 = 0;
    for path in &options.initial_isos {
        let meta = file_metadata(path).map_err(|e| BeagleError::InvalidImage {
            path: path.clone(),
            reason: format!("cannot stat ISO: {e}"),
        })?;
        if !meta.is_file() {
            return Err(BeagleError::InvalidImage {
                path: path.clone(),
                reason: "path is not a regular file".into(),
            });
        }
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BeagleError::InvalidImage {
                path: path.clone(),
                reason: "invalid ISO filename".into(),
            })?
            .to_string();
        total_iso_bytes += meta.len();
        iso_sources.push((fname, path.clone(), meta.len()));
    }

    if total_iso_bytes + 8 * 1024 * 1024 > device.size_bytes {
        return Err(BeagleError::ImageTooLarge {
            device: device.device_path.display().to_string(),
            image_bytes: total_iso_bytes,
            device_bytes: device.size_bytes,
        });
    }

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Unmounting,
        message: format!("Unmounting {}", device.device_path.display()),
    });
    backend.unmount(&device)?;

    let mut handle = backend.open_rw(&device)?;

    let label = if options.volume_label.trim().is_empty() {
        "BEAGLE_MB"
    } else {
        options.volume_label.trim()
    };

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Partitioning,
        message: format!(
            "Creating GPT Multi-Boot partition layout (exFAT + 2 MiB UEFI ESP) on {}",
            device.device_path.display()
        ),
    });
    let dual = create_dual_exfat_uefi_partitions(&mut *handle, PartitionScheme::Gpt, label)?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Formatting,
        message: format!("Formatting exFAT Multi-Boot volume '{label}'"),
    });
    let mut exfat = ExFatBuilder::create(&mut *handle, &dual.data, label)?;
    exfat.ensure_dir_all("isos")?;

    let readme = b"Beagle Multi-Boot UEFI USB Drive\r\n\
Copy bootable .iso files into the 'isos' directory (or run `beagle multiboot add <device> <file.iso>`).\r\n";
    exfat.write_file_bytes("README.txt", readme)?;

    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
    let mut bytes_written: u64 = readme.len() as u64;
    let mut isos_written = Vec::with_capacity(iso_sources.len());
    let mut expected_files = Vec::with_capacity(iso_sources.len() + 1);
    if options.verify {
        expected_files.push(ExpectedFatFile {
            path: "README.txt".into(),
            size: readme.len() as u64,
            check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(readme))),
        });
    }

    let copy_start = Instant::now();
    let mut last_emit = Instant::now();
    let total_isos = iso_sources.len();

    for (idx, (fname, path, _sz)) in iso_sources.iter().enumerate() {
        cancel.check()?;
        let rel = format!("isos/{fname}");
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Writing,
            message: format!("Copying ISO {}/{}: {fname}", idx + 1, total_isos),
        });
        progress.on_event(ProgressEvent::FileProgress {
            path: rel.clone(),
            files_done: idx + 1,
            files_total: total_isos,
        });

        let mut src = BufReader::with_capacity(4 * 1024 * 1024, open_read(path)?);
        let mut hasher = options.verify.then(Sha256::new);
        let written = exfat.write_file_from_reader(&rel, &mut src, &mut copy_buf, |chunk| {
            cancel.check()?;
            if let Some(ref mut h) = hasher {
                h.update(chunk);
            }
            bytes_written += chunk.len() as u64;
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                let secs = copy_start.elapsed().as_secs_f64().max(0.001);
                progress.on_event(ProgressEvent::BytesProgress {
                    stage: FlashStage::Writing,
                    bytes_done: bytes_written,
                    bytes_total: Some(total_iso_bytes.max(bytes_written)),
                    bytes_per_sec: bytes_written as f64 / secs,
                });
                last_emit = Instant::now();
            }
            Ok(())
        })?;

        if let Some(h) = hasher {
            expected_files.push(ExpectedFatFile {
                path: rel.clone(),
                size: written,
                check: ExpectedFileCheck::FullSha256(format_sha256_hex(&h.finalize())),
            });
        }
        isos_written.push(MultiBootIsoEntry {
            filename: fname.clone(),
            path: rel,
            size_bytes: written,
        });
    }

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Flushing,
        message: "Finalizing Multi-Boot exFAT volume".into(),
    });
    exfat.finish()?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::InstallingBootloader,
        message: format!(
            "Installing pure-Rust UEFI Multi-Boot Menu (x64: {} B, aa64: {} B) onto EFI System Partition",
            UEFI_MULTIBOOT_BOOTX64_EFI.len(),
            UEFI_MULTIBOOT_BOOTAA64_EFI.len()
        ),
    });
    format_and_populate_uefi_esp(
        &mut *handle,
        &dual.esp,
        UEFI_MULTIBOOT_BOOTX64_EFI,
        Some(UEFI_MULTIBOOT_BOOTAA64_EFI),
        "BEAGLE_ESP",
    )?;

    handle.sync_all_data()?;
    drop(handle);

    let verified = if options.verify {
        verify_exfat_files(
            backend,
            &device,
            &dual.data,
            &expected_files,
            progress,
            cancel,
        )?;
        true
    } else {
        false
    };

    if options.eject {
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Ejecting,
            message: format!("Ejecting {}", device.device_path.display()),
        });
        backend.eject(&device)?;
    }

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Completed,
        message: format!(
            "Beagle Multi-Boot USB '{}' ready ({} ISO(s))",
            label,
            isos_written.len()
        ),
    });

    Ok(MultiBootReport {
        device,
        volume_label: label.to_string(),
        isos_written,
        bytes_written,
        verified,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Inspects an existing Beagle Multi-Boot USB drive (directly via raw block device or virtual image)
/// and lists all `.iso` files in `/isos/` and `/` along with free space.
pub fn list_multiboot_usb(backend: &dyn DeviceBackend, target: &str) -> Result<MultiBootStatus> {
    let device = backend.resolve_device(target)?;
    let mut handle = backend.open_ro(&device)?;
    let layout = locate_exfat_data_partition(&mut *handle)?;
    let mut reader = ExFatReader::open(&mut *handle, &layout)?;

    let (volume_label, total_bytes, free_bytes) = reader.volume_stats()?;
    let mut isos = Vec::new();

    if let Ok(entries) = reader.list_dir("isos") {
        for e in entries {
            if !e.is_dir && e.name.to_ascii_lowercase().ends_with(".iso") {
                isos.push(MultiBootIsoEntry {
                    path: format!("isos/{}", e.name),
                    filename: e.name,
                    size_bytes: e.data_length,
                });
            }
        }
    }
    if let Ok(root_entries) = reader.list_dir("") {
        for e in root_entries {
            if !e.is_dir && e.name.to_ascii_lowercase().ends_with(".iso") {
                isos.push(MultiBootIsoEntry {
                    path: e.name.clone(),
                    filename: e.name,
                    size_bytes: e.data_length,
                });
            }
        }
    }

    Ok(MultiBootStatus {
        device,
        volume_label,
        total_bytes,
        free_bytes,
        isos,
    })
}

/// Appends an additional `.iso` file into `/isos/` on an existing Beagle Multi-Boot USB drive
/// without wiping existing ISOs.
pub fn add_multiboot_iso(
    backend: &dyn DeviceBackend,
    target: &str,
    iso_path: &Path,
    safety: &DeviceSafetyPolicy,
    verify: bool,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<MultiBootReport> {
    let started = Instant::now();
    cancel.check()?;

    let meta = file_metadata(iso_path).map_err(|e| BeagleError::InvalidImage {
        path: iso_path.to_path_buf(),
        reason: format!("cannot stat ISO: {e}"),
    })?;
    if !meta.is_file() {
        return Err(BeagleError::InvalidImage {
            path: iso_path.to_path_buf(),
            reason: "path is not a regular file".into(),
        });
    }
    let iso_size = meta.len();
    let filename = iso_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BeagleError::InvalidImage {
            path: iso_path.to_path_buf(),
            reason: "invalid ISO filename".into(),
        })?
        .to_string();

    let device = backend.resolve_device(target)?;
    safety.validate_target(&device)?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Unmounting,
        message: format!("Unmounting {}", device.device_path.display()),
    });
    backend.unmount(&device)?;

    let mut handle = backend.open_rw(&device)?;
    let layout = locate_exfat_data_partition(&mut *handle)?;

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Writing,
        message: format!(
            "Appending {filename} into /isos/ on {}",
            device.device_path.display()
        ),
    });

    let mut src = BufReader::with_capacity(4 * 1024 * 1024, open_read(iso_path)?);
    let mut hasher = verify.then(Sha256::new);
    let mut done: u64 = 0;
    let write_start = Instant::now();
    let mut last_emit = Instant::now();

    let written = exfat_append_file(
        &mut *handle,
        &layout,
        "isos",
        &filename,
        iso_size,
        &mut src,
        |chunk| {
            cancel.check()?;
            if let Some(ref mut h) = hasher {
                h.update(chunk);
            }
            done += chunk.len() as u64;
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                let secs = write_start.elapsed().as_secs_f64().max(0.001);
                progress.on_event(ProgressEvent::BytesProgress {
                    stage: FlashStage::Writing,
                    bytes_done: done,
                    bytes_total: Some(iso_size),
                    bytes_per_sec: done as f64 / secs,
                });
                last_emit = Instant::now();
            }
            Ok(())
        },
    )?;

    handle.sync_all_data()?;
    drop(handle);

    let rel = format!("isos/{filename}");
    let verified = if let Some(h) = hasher {
        let expected = vec![ExpectedFatFile {
            path: rel.clone(),
            size: written,
            check: ExpectedFileCheck::FullSha256(format_sha256_hex(&h.finalize())),
        }];
        verify_exfat_files(backend, &device, &layout, &expected, progress, cancel)?;
        true
    } else {
        false
    };

    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Completed,
        message: format!("Added {filename} to Multi-Boot USB"),
    });

    Ok(MultiBootReport {
        device,
        volume_label: "BEAGLE_MB".into(),
        isos_written: vec![MultiBootIsoEntry {
            filename,
            path: rel,
            size_bytes: written,
        }],
        bytes_written: written,
        verified,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Locates the first exFAT data partition on a GPT or MBR disk.
fn locate_exfat_data_partition(handle: &mut dyn DeviceHandle) -> Result<PartitionLayout> {
    let sector_size = handle.sector_size().max(512);
    let sec_u64 = sector_size as u64;

    // Try GPT LBA 1 first
    let mut gpt_hdr = vec![0u8; sector_size as usize];
    handle.seek(SeekFrom::Start(sec_u64))?;
    handle.read_exact(&mut gpt_hdr)?;
    if &gpt_hdr[0..8] == b"EFI PART" {
        let entries_lba = le_u64(&gpt_hdr, 72);
        let num_entries = le_u32(&gpt_hdr, 80).min(32);
        let entry_sz = le_u32(&gpt_hdr, 84) as usize;
        if entry_sz >= 128 {
            let mut table = vec![0u8; num_entries as usize * entry_sz];
            handle.seek(SeekFrom::Start(entries_lba * sec_u64))?;
            handle.read_exact(&mut table)?;
            let mut probe = [0u8; 512];
            for i in 0..num_entries as usize {
                let ent = &table[i * entry_sz..(i + 1) * entry_sz];
                if ent[0..16].iter().all(|&b| b == 0) {
                    continue;
                }
                let first_lba = le_u64(ent, 32);
                let last_lba = le_u64(ent, 40);
                if last_lba <= first_lba {
                    continue;
                }
                let off = first_lba * sec_u64;
                handle.seek(SeekFrom::Start(off))?;
                if handle.read_exact(&mut probe).is_ok() && &probe[3..11] == b"EXFAT   " {
                    let count = last_lba - first_lba + 1;
                    return Ok(PartitionLayout {
                        scheme: PartitionScheme::Gpt,
                        sector_size,
                        start_lba: first_lba,
                        sector_count: count,
                        byte_offset: off,
                        byte_length: count * sec_u64,
                        mbr_disk_signature: None,
                    });
                }
            }
        }
    }

    // Fallback: MBR partition table at LBA 0
    let mut mbr = [0u8; 512];
    handle.seek(SeekFrom::Start(0))?;
    handle.read_exact(&mut mbr)?;
    if mbr[510] == 0x55 && mbr[511] == 0xAA {
        let mut probe = [0u8; 512];
        for i in 0..4 {
            let p = &mbr[446 + i * 16..446 + (i + 1) * 16];
            let start_lba = u32::from_le_bytes([p[8], p[9], p[10], p[11]]) as u64;
            let sectors = u32::from_le_bytes([p[12], p[13], p[14], p[15]]) as u64;
            if start_lba > 0 && sectors > 0 {
                let off = start_lba * sec_u64;
                handle.seek(SeekFrom::Start(off))?;
                if handle.read_exact(&mut probe).is_ok() && &probe[3..11] == b"EXFAT   " {
                    return Ok(PartitionLayout {
                        scheme: PartitionScheme::Mbr,
                        sector_size,
                        start_lba,
                        sector_count: sectors,
                        byte_offset: off,
                        byte_length: sectors * sec_u64,
                        mbr_disk_signature: Some([mbr[440], mbr[441], mbr[442], mbr[443]]),
                    });
                }
            }
        }
    }

    Err(BeagleError::FilesystemError(
        "no Beagle Multi-Boot exFAT partition found on target device (run `beagle multiboot init` first)".into(),
    ))
}
