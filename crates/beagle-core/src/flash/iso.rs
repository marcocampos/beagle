use super::{FlashMode, FlashOptions, FlashReport};
use crate::device::{BlockDevice, DeviceBackend};
use crate::image::inspect::FAT32_MAX_FILE_SIZE;
use crate::image::{ArchiveEntryKind, CompressionFormat, ImageInfo, IsoArchive};
use crate::partition::create_single_partition;
use crate::partition::fat32::{create_fat_file, ensure_dir_all, format_and_open_fat32};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::windows::split_wim;
use crate::{BeagleError, Result};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const COPY_BUF_SIZE: usize = 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Partitions the USB drive (GPT or MBR), formats FAT32 directly on the raw block device,
/// extracts all ISO9660/UDF files, and automatically splits any `.wim` exceeding the threshold into `.swm` parts.
pub fn flash_iso(
    backend: &dyn DeviceBackend,
    device: &BlockDevice,
    image: &ImageInfo,
    options: &FlashOptions,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<FlashReport> {
    if image.compression != CompressionFormat::None {
        return Err(BeagleError::InvalidImage {
            path: image.path.clone(),
            reason: "ISO extraction mode requires an uncompressed .iso file".into(),
        });
    }

    let archive = IsoArchive::open(&image.path)?;
    let entries = archive.list_entries()?;

    let volume_label = options
        .volume_label
        .as_deref()
        .or(image.volume_label.as_deref())
        .or(archive.volume_label())
        .unwrap_or("BEAGLE_USB")
        .to_string();

    let total_file_bytes: u64 = entries
        .iter()
        .filter(|e| e.kind == ArchiveEntryKind::File)
        .map(|e| e.size)
        .sum();
    let total_files = entries
        .iter()
        .filter(|e| e.kind == ArchiveEntryKind::File)
        .count();

    if total_file_bytes > device.size_bytes {
        return Err(BeagleError::ImageTooLarge {
            device: device.device_path.display().to_string(),
            image_bytes: total_file_bytes,
            device_bytes: device.size_bytes,
        });
    }

    let mut handle = backend.open_rw(device)?;

    // 1. Write partition table (GPT or MBR)
    cancel.check()?;
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Partitioning,
        message: format!(
            "Creating {:?} partition table on {}",
            options.partition_scheme,
            device.device_path.display()
        ),
    });
    let layout = create_single_partition(&mut *handle, options.partition_scheme, &volume_label)?;

    // 2. Format FAT32 directly onto the partition
    cancel.check()?;
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Formatting,
        message: format!("Formatting FAT32 volume '{volume_label}'"),
    });
    let fs = format_and_open_fat32(&mut *handle, &layout, &volume_label)?;

    // 3. Extract directories & files
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Extracting,
        message: format!("Extracting {total_files} files from ISO"),
    });

    for entry in entries.iter().filter(|e| e.kind == ArchiveEntryKind::Directory) {
        cancel.check()?;
        ensure_dir_all(&fs, &entry.path)?;
    }

    let split_limit = options.wim_split_bytes.min(FAT32_MAX_FILE_SIZE);
    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
    let mut bytes_written: u64 = 0;
    let mut files_done: usize = 0;
    let mut wim_parts_created: Option<usize> = None;

    let extract_start = Instant::now();
    let mut last_report = Instant::now();

    for entry in entries.iter().filter(|e| e.kind == ArchiveEntryKind::File) {
        cancel.check()?;

        files_done += 1;
        progress.on_event(ProgressEvent::FileProgress {
            path: entry.path.clone(),
            files_done,
            files_total: total_files,
        });

        let is_wim = entry.path.to_ascii_lowercase().ends_with(".wim");
        if entry.size > split_limit && is_wim {
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::SplittingWim,
                message: format!(
                    "Splitting {} ({} bytes) into .swm parts for FAT32",
                    entry.path, entry.size
                ),
            });

            let (parent_dir, file_name) = match entry.path.rsplit_once('/') {
                Some((dir, name)) => (dir, name),
                None => ("", entry.path.as_str()),
            };
            let stem = file_name
                .strip_suffix(".wim")
                .or_else(|| file_name.strip_suffix(".WIM"))
                .unwrap_or(file_name);

            let mut wim_reader = archive.open_entry_reader(&entry.path)?;
            let split_res = split_wim(
                &mut wim_reader,
                stem,
                split_limit,
                cancel,
                |_part_num, swm_filename| {
                    let rel_path = if parent_dir.is_empty() {
                        swm_filename.to_string()
                    } else {
                        format!("{parent_dir}/{swm_filename}")
                    };
                    create_fat_file(&fs, &rel_path)
                },
                |delta| {
                    bytes_written += delta;
                    if last_report.elapsed() >= PROGRESS_INTERVAL {
                        let secs = extract_start.elapsed().as_secs_f64().max(0.001);
                        progress.on_event(ProgressEvent::BytesProgress {
                            stage: FlashStage::SplittingWim,
                            bytes_done: bytes_written,
                            bytes_total: Some(total_file_bytes),
                            bytes_per_sec: bytes_written as f64 / secs,
                        });
                        last_report = Instant::now();
                    }
                },
            )?;

            wim_parts_created = Some(split_res.part_names.len());
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::Extracting,
                message: format!(
                    "Split {} into {} .swm parts; continuing extraction",
                    entry.path,
                    split_res.part_names.len()
                ),
            });
            continue;
        }

        if entry.size > FAT32_MAX_FILE_SIZE {
            return Err(BeagleError::FilesystemError(format!(
                "file '{}' ({} bytes) exceeds FAT32's 4 GiB limit and is not a splittable .wim",
                entry.path, entry.size
            )));
        }

        let mut reader = archive.open_entry_reader(&entry.path)?;
        let mut out_file = create_fat_file(&fs, &entry.path)?;

        loop {
            cancel.check()?;
            let n = reader.read(&mut copy_buf)?;
            if n == 0 {
                break;
            }
            out_file.write_all(&copy_buf[..n])?;
            bytes_written += n as u64;

            if last_report.elapsed() >= PROGRESS_INTERVAL {
                let secs = extract_start.elapsed().as_secs_f64().max(0.001);
                progress.on_event(ProgressEvent::BytesProgress {
                    stage: FlashStage::Extracting,
                    bytes_done: bytes_written,
                    bytes_total: Some(total_file_bytes),
                    bytes_per_sec: bytes_written as f64 / secs,
                });
                last_report = Instant::now();
            }
        }
        out_file.flush()?;
    }

    let secs = extract_start.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Extracting,
        bytes_done: bytes_written,
        bytes_total: Some(total_file_bytes.max(bytes_written)),
        bytes_per_sec: bytes_written as f64 / secs,
    });

    // Windows 7 x64 UEFI compatibility fix:
    // Official Windows 7 x64 ISOs include `bootmgr.efi` at the root but omit `efi/boot/bootx64.efi`.
    // Copying `bootmgr.efi` -> `efi/boot/bootx64.efi` enables UEFI firmware discovery on USB.
    let has_efi_bootx64 = entries
        .iter()
        .any(|e| e.path.eq_ignore_ascii_case("efi/boot/bootx64.efi"));
    let has_bootmgr_efi = entries
        .iter()
        .any(|e| e.path.eq_ignore_ascii_case("bootmgr.efi"));
    if !has_efi_bootx64
        && has_bootmgr_efi
        && let Ok(mut reader) = archive.open_entry_reader("bootmgr.efi")
    {
        let mut out_file = create_fat_file(&fs, "efi/boot/bootx64.efi")?;
        let copied = std::io::copy(&mut reader, &mut out_file)?;
        out_file.flush()?;
        bytes_written += copied;
        progress.on_event(ProgressEvent::Warning {
            message: "Synthesized efi/boot/bootx64.efi from bootmgr.efi for Windows 7 UEFI USB boot"
                .into(),
        });
    }

    // 4. Cleanly unmount FAT32 volume & flush all cached blocks to hardware
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Flushing,
        message: "Finalizing FAT32 volume and syncing device".into(),
    });
    fs.unmount()
        .map_err(|e| BeagleError::FilesystemError(format!("FAT32 unmount failed: {e}")))?;
    handle.sync_all_data()?;

    Ok(FlashReport {
        device: device.clone(),
        image: image.clone(),
        effective_mode: FlashMode::Iso,
        bytes_written,
        files_extracted: Some(files_done),
        wim_parts_created,
        sha256: None,
        verified: false,
        elapsed_ms: 0,
    })
}
