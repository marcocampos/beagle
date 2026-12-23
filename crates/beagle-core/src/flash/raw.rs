use super::verify::{format_sha256_hex, verify_raw_device};
use super::{FlashMode, FlashOptions, FlashReport};
use crate::device::{BlockDevice, DeviceBackend};
use crate::image::{ImageInfo, open_image_stream};
use crate::partition::ext4::append_linux_persistence_partition;
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::{BeagleError, Result};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

/// 4 MiB aligned I/O buffer for optimal USB write throughput.
pub(crate) const IO_CHUNK_SIZE: usize = 4 * 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

pub(crate) fn align_up(len: usize, sector_size: usize) -> usize {
    let rem = len % sector_size;
    if rem == 0 {
        len
    } else {
        len + (sector_size - rem)
    }
}

pub fn flash_raw(
    backend: &dyn DeviceBackend,
    device: &BlockDevice,
    image: &ImageInfo,
    options: &FlashOptions,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<FlashReport> {
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Writing,
        message: format!(
            "Writing {} to {} (raw mode)",
            image.path.display(),
            device.raw_path.display()
        ),
    });

    let mut reader = open_image_stream(&image.path, image.compression)?;
    let mut handle = backend.open_rw(device)?;
    handle.seek(SeekFrom::Start(0))?;

    let sector_size = (handle.sector_size().max(512)) as usize;
    let buf_len = align_up(IO_CHUNK_SIZE, sector_size);
    let mut buf = vec![0u8; buf_len];

    let mut hasher = Sha256::new();
    let mut bytes_written: u64 = 0;
    let write_start = Instant::now();
    let mut last_report = Instant::now();

    loop {
        cancel.check()?;

        let read_bytes = read_full_chunk(&mut *reader, &mut buf)?;
        if read_bytes == 0 {
            break;
        }

        let next_total = bytes_written.saturating_add(read_bytes as u64);
        if next_total > device.size_bytes {
            return Err(BeagleError::ImageTooLarge {
                device: device.device_path.display().to_string(),
                image_bytes: next_total,
                device_bytes: device.size_bytes,
            });
        }

        // Hash only exact source image bytes (before any sector-alignment zero padding).
        hasher.update(&buf[..read_bytes]);

        let write_len = align_up(read_bytes, sector_size);
        if write_len > read_bytes {
            buf[read_bytes..write_len].fill(0);
        }

        // Guard against padded write exceeding device size (only possible if device isn't sector-aligned).
        let final_write_len = if bytes_written + write_len as u64 > device.size_bytes {
            (device.size_bytes - bytes_written) as usize
        } else {
            write_len
        };

        handle.write_all(&buf[..final_write_len])?;
        bytes_written = next_total;

        if last_report.elapsed() >= PROGRESS_INTERVAL {
            let secs = write_start.elapsed().as_secs_f64().max(0.001);
            progress.on_event(ProgressEvent::BytesProgress {
                stage: FlashStage::Writing,
                bytes_done: bytes_written,
                bytes_total: image.uncompressed_size,
                bytes_per_sec: bytes_written as f64 / secs,
            });
            last_report = Instant::now();
        }
    }

    // Emit final write progress
    let secs = write_start.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Writing,
        bytes_done: bytes_written,
        bytes_total: Some(bytes_written),
        bytes_per_sec: bytes_written as f64 / secs,
    });

    // Flush & sync all blocks to physical media
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Flushing,
        message: "Flushing buffers to device".into(),
    });
    handle.sync_all_data()?;
    drop(handle);

    let expected_hash = format_sha256_hex(&hasher.finalize());

    let verified = if options.verify {
        verify_raw_device(
            backend,
            device,
            bytes_written,
            &expected_hash,
            progress,
            cancel,
        )?;
        true
    } else {
        false
    };

    // Optional Live Linux persistent ext4 partition appended after the hybrid ISO
    let persistence_bytes = if let Some(persist_mib) = options.persist_mib {
        cancel.check()?;
        let vol_lower = image
            .volume_label
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let file_lower = image
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_debian_like = vol_lower.contains("debian")
            || vol_lower.contains("kali")
            || file_lower.contains("debian")
            || file_lower.contains("kali");

        let label = options.persist_label.clone().unwrap_or_else(|| {
            if is_debian_like {
                "persistence".to_string()
            } else {
                "writable".to_string()
            }
        });
        let write_debian_conf = is_debian_like || label.eq_ignore_ascii_case("persistence");

        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Formatting,
            message: format!(
                "Creating ext4 persistence partition '{}' ({})",
                label,
                if persist_mib == 0 {
                    "remaining free space".to_string()
                } else {
                    format!("{persist_mib} MiB")
                }
            ),
        });

        let mut rw = backend.open_rw(device)?;
        let persist_layout = append_linux_persistence_partition(
            &mut *rw,
            bytes_written,
            persist_mib,
            &label,
            write_debian_conf,
        )?;
        rw.sync_all_data()?;
        Some(persist_layout.byte_length)
    } else {
        None
    };

    Ok(FlashReport {
        device: device.clone(),
        image: image.clone(),
        effective_mode: FlashMode::Raw,
        partition_scheme: None,
        filesystem: None,
        bios_boot_target: crate::partition::BiosBootTarget::None,
        bytes_written,
        files_extracted: None,
        wim_parts_created: None,
        persistence_bytes,
        sha256: Some(expected_hash),
        verified,
        elapsed_ms: 0,
    })
}

fn read_full_chunk(reader: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}
