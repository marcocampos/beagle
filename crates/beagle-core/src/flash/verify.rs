use super::raw::{IO_CHUNK_SIZE, align_up};
use crate::device::{BlockDevice, DeviceBackend};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::{BeagleError, Result};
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
