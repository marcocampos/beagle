use super::raw::{IO_CHUNK_SIZE, align_up};
use crate::device::{BlockDevice, DeviceBackend};
use crate::partition::PartitionLayout;
use crate::partition::exfat::ExFatReader;
use crate::partition::fat32::AlignedPartitionIo;
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::{BeagleError, Result};
use fatfs::{FileSystem, FsOptions};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

pub(crate) fn format_sha256_hex(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Reads back `total_bytes` from `device` and compares its SHA-256 hash against `expected_sha256`.
pub fn verify_raw_device(
    backend: &dyn DeviceBackend,
    device: &BlockDevice,
    total_bytes: u64,
    expected_sha256: &str,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<()> {
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Verifying,
        message: format!("Verifying {total_bytes} bytes on {}", device.raw_path.display()),
    });

    let mut handle = backend.open_ro(device)?;
    handle.seek(SeekFrom::Start(0))?;

    let sector_size = (handle.sector_size().max(512)) as usize;
    let buf_len = align_up(IO_CHUNK_SIZE, sector_size);
    let mut buf = vec![0u8; buf_len];

    let mut hasher = Sha256::new();
    let mut remaining = total_bytes;
    let mut bytes_done: u64 = 0;
    let start = Instant::now();
    let mut last_report = Instant::now();

    while remaining > 0 {
        cancel.check()?;

        let want_logical = (remaining as usize).min(buf_len);
        // Align read length to sector_size for raw character devices (e.g., macOS /dev/rdiskN)
        let mut want_read = align_up(want_logical, sector_size);
        let max_left = (device.size_bytes.saturating_sub(bytes_done)) as usize;
        if want_read > max_left {
            want_read = max_left;
        }
        if want_read == 0 {
            break;
        }

        let n = read_exact_or_eof(&mut *handle, &mut buf[..want_read])?;
        if n < want_logical {
            return Err(BeagleError::VerificationFailed {
                expected: expected_sha256.to_string(),
                actual: format!("unexpected EOF after {} bytes", bytes_done + n as u64),
            });
        }

        hasher.update(&buf[..want_logical]);
        bytes_done += want_logical as u64;
        remaining -= want_logical as u64;

        if last_report.elapsed() >= PROGRESS_INTERVAL {
            let secs = start.elapsed().as_secs_f64().max(0.001);
            progress.on_event(ProgressEvent::BytesProgress {
                stage: FlashStage::Verifying,
                bytes_done,
                bytes_total: Some(total_bytes),
                bytes_per_sec: bytes_done as f64 / secs,
            });
            last_report = Instant::now();
        }
    }

    let secs = start.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Verifying,
        bytes_done,
        bytes_total: Some(total_bytes),
        bytes_per_sec: bytes_done as f64 / secs,
    });

    let actual = format_sha256_hex(&hasher.finalize());
    if actual != expected_sha256 {
        return Err(BeagleError::VerificationFailed {
            expected: expected_sha256.to_string(),
            actual,
        });
    }

    Ok(())
}

fn read_exact_or_eof(reader: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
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

/// Verification strategy for a file written to a FAT32 volume in `Iso` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedFileCheck {
    /// Full-file SHA-256 hex digest.
    FullSha256(String),
    /// Exact 208-byte finalized WIM header + SHA-256 hex digest of bytes `[208..]`.
    SplitWim {
        header: Box<[u8; 208]>,
        body_sha256: String,
    },
}

/// Recorded expectation for a file extracted onto a FAT32 partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedFatFile {
    pub path: String,
    pub size: u64,
    pub check: ExpectedFileCheck,
}

/// Re-opens `device` read-only (bypassing OS page cache on macOS via `F_NOCACHE`), mounts the
/// FAT32 partition at `layout`, and verifies every file's size and SHA-256 digest.
pub fn verify_fat32_files(
    backend: &dyn DeviceBackend,
    device: &BlockDevice,
    layout: &PartitionLayout,
    expected_files: &[ExpectedFatFile],
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<()> {
    let total_bytes: u64 = expected_files.iter().map(|f| f.size).sum();
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Verifying,
        message: format!(
            "Verifying {} files ({total_bytes} bytes) on {}",
            expected_files.len(),
            device.raw_path.display()
        ),
    });

    let mut handle = backend.open_ro(device)?;
    let mut io = AlignedPartitionIo::new(&mut *handle, layout);

    // Align cache blocks to FAT32 cluster boundary for optimal sequential read-back.
    io.seek(SeekFrom::Start(0))?;
    let mut bpb = [0u8; 64];
    if io.read_exact(&mut bpb).is_ok() {
        let bytes_per_sec = u16::from_le_bytes([bpb[11], bpb[12]]) as u64;
        let rsvd_secs = u16::from_le_bytes([bpb[14], bpb[15]]) as u64;
        let num_fats = bpb[16] as u64;
        let fat_sz32 = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]) as u64;
        if bytes_per_sec >= 512 && fat_sz32 > 0 {
            let data_start = (rsvd_secs + num_fats * fat_sz32) * bytes_per_sec;
            io.align_to_data_offset(data_start)?;
        }
    }
    io.seek(SeekFrom::Start(0))?;

    let fs = FileSystem::new(io, FsOptions::new())
        .map_err(|e| BeagleError::FilesystemError(format!("failed to remount FAT32 for verify: {e}")))?;
    let root = fs.root_dir();

    let mut buf = vec![0u8; 1024 * 1024];
    let mut bytes_done: u64 = 0;
    let start = Instant::now();
    let mut last_report = Instant::now();

    for expected in expected_files {
        cancel.check()?;
        let rel = expected.path.trim_start_matches('/');
        let mut file = root.open_file(rel).map_err(|e| BeagleError::VerificationFailed {
            expected: format!("{rel} ({} bytes)", expected.size),
            actual: format!("failed to open on target volume: {e}"),
        })?;

        let mut file_bytes: u64 = 0;
        match &expected.check {
            ExpectedFileCheck::FullSha256(expected_hash) => {
                let mut hasher = Sha256::new();
                loop {
                    cancel.check()?;
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    file_bytes += n as u64;
                    bytes_done += n as u64;

                    if last_report.elapsed() >= PROGRESS_INTERVAL {
                        let secs = start.elapsed().as_secs_f64().max(0.001);
                        progress.on_event(ProgressEvent::BytesProgress {
                            stage: FlashStage::Verifying,
                            bytes_done,
                            bytes_total: Some(total_bytes),
                            bytes_per_sec: bytes_done as f64 / secs,
                        });
                        last_report = Instant::now();
                    }
                }
                if file_bytes != expected.size {
                    return Err(BeagleError::VerificationFailed {
                        expected: format!("{rel}: {} bytes", expected.size),
                        actual: format!("{rel}: {file_bytes} bytes"),
                    });
                }
                let actual_hash = format_sha256_hex(&hasher.finalize());
                if &actual_hash != expected_hash {
                    return Err(BeagleError::VerificationFailed {
                        expected: format!("{rel}: {expected_hash}"),
                        actual: format!("{rel}: {actual_hash}"),
                    });
                }
            }
            ExpectedFileCheck::SplitWim {
                header: expected_hdr,
                body_sha256,
            } => {
                let mut hdr_buf = [0u8; 208];
                let hdr_n = read_exact_or_eof(&mut file, &mut hdr_buf)?;
                if hdr_n < 208 {
                    return Err(BeagleError::VerificationFailed {
                        expected: format!("{rel}: 208-byte WIM header"),
                        actual: format!("{rel}: truncated after {hdr_n} bytes"),
                    });
                }
                if &hdr_buf != expected_hdr.as_ref() {
                    return Err(BeagleError::VerificationFailed {
                        expected: format!("{rel}: matching 208-byte WIM header"),
                        actual: format!("{rel}: WIM header mismatch"),
                    });
                }
                file_bytes += 208;
                bytes_done += 208;

                let mut hasher = Sha256::new();
                loop {
                    cancel.check()?;
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    file_bytes += n as u64;
                    bytes_done += n as u64;

                    if last_report.elapsed() >= PROGRESS_INTERVAL {
                        let secs = start.elapsed().as_secs_f64().max(0.001);
                        progress.on_event(ProgressEvent::BytesProgress {
                            stage: FlashStage::Verifying,
                            bytes_done,
                            bytes_total: Some(total_bytes),
                            bytes_per_sec: bytes_done as f64 / secs,
                        });
                        last_report = Instant::now();
                    }
                }
                if file_bytes != expected.size {
                    return Err(BeagleError::VerificationFailed {
                        expected: format!("{rel}: {} bytes", expected.size),
                        actual: format!("{rel}: {file_bytes} bytes"),
                    });
                }
                let actual_hash = format_sha256_hex(&hasher.finalize());
                if &actual_hash != body_sha256 {
                    return Err(BeagleError::VerificationFailed {
                        expected: format!("{rel} body: {body_sha256}"),
                        actual: format!("{rel} body: {actual_hash}"),
                    });
                }
            }
        }
    }

    let secs = start.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Verifying,
        bytes_done,
        bytes_total: Some(total_bytes.max(bytes_done)),
        bytes_per_sec: bytes_done as f64 / secs,
    });

    Ok(())
}

/// Re-opens `device` read-only (bypassing OS page cache), opens the exFAT data partition at
/// `layout`, and verifies every file's size and SHA-256 digest.
pub fn verify_exfat_files(
    backend: &dyn DeviceBackend,
    device: &BlockDevice,
    layout: &PartitionLayout,
    expected_files: &[ExpectedFatFile],
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<()> {
    let total_bytes: u64 = expected_files.iter().map(|f| f.size).sum();
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Verifying,
        message: format!(
            "Verifying {} files ({total_bytes} bytes) on exFAT volume {}",
            expected_files.len(),
            device.raw_path.display()
        ),
    });

    let mut handle = backend.open_ro(device)?;
    let mut reader = ExFatReader::open(&mut *handle, layout)?;

    let mut bytes_done: u64 = 0;
    let start = Instant::now();
    let mut last_report = Instant::now();

    for expected in expected_files {
        cancel.check()?;
        let rel = expected.path.trim_start_matches('/');
        let entry = reader.lookup(rel).map_err(|e| BeagleError::VerificationFailed {
            expected: format!("{rel} ({} bytes)", expected.size),
            actual: format!("failed to locate on exFAT volume: {e}"),
        })?;

        if entry.data_length != expected.size {
            return Err(BeagleError::VerificationFailed {
                expected: format!("{rel}: {} bytes", expected.size),
                actual: format!("{rel}: {} bytes", entry.data_length),
            });
        }

        let expected_hash = match &expected.check {
            ExpectedFileCheck::FullSha256(h) => h,
            ExpectedFileCheck::SplitWim { .. } => {
                return Err(BeagleError::FilesystemError(
                    "unexpected SplitWim check on exFAT volume".into(),
                ));
            }
        };

        let mut hasher = Sha256::new();
        let file_bytes = reader.stream_file(&entry, |chunk| {
            cancel.check()?;
            hasher.update(chunk);
            bytes_done += chunk.len() as u64;
            if last_report.elapsed() >= PROGRESS_INTERVAL {
                let secs = start.elapsed().as_secs_f64().max(0.001);
                progress.on_event(ProgressEvent::BytesProgress {
                    stage: FlashStage::Verifying,
                    bytes_done,
                    bytes_total: Some(total_bytes),
                    bytes_per_sec: bytes_done as f64 / secs,
                });
                last_report = Instant::now();
            }
            Ok(())
        })?;

        if file_bytes != expected.size {
            return Err(BeagleError::VerificationFailed {
                expected: format!("{rel}: {} bytes", expected.size),
                actual: format!("{rel}: {file_bytes} bytes"),
            });
        }
        let actual_hash = format_sha256_hex(&hasher.finalize());
        if &actual_hash != expected_hash {
            return Err(BeagleError::VerificationFailed {
                expected: format!("{rel}: {expected_hash}"),
                actual: format!("{rel}: {actual_hash}"),
            });
        }
    }

    let secs = start.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Verifying,
        bytes_done,
        bytes_total: Some(total_bytes.max(bytes_done)),
        bytes_per_sec: bytes_done as f64 / secs,
    });

    Ok(())
}
