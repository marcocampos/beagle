use crate::device::{BlockDevice, DeviceBackend, DeviceSafetyPolicy};
use crate::io_util::{le_u32, le_u64};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};
use uuid::Uuid;

const BLOCK_MAGIC: &[u8; 8] = b"BGLCHK01";
const PROBE_BLOCK_SIZE: usize = 4096;
const FULL_CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB streaming I/O chunks
const MAX_RECORDED_BAD_BLOCKS: usize = 256;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Disk health and counterfeit-capacity verification mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DiskCheckMode {
    /// Fast probe across power-of-2 boundaries and linear checkpoints (~1–5 s) to detect
    /// counterfeit/fake-capacity (wrap-around or silent-drop) USB drives.
    #[default]
    QuickFakeCapacity,
    /// Full surface read/write pattern scan across 100% of reported capacity (`passes` in `1..=4`).
    FullBadBlocks { passes: u8 },
}

/// Configuration for [`DiskChecker::check`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskCheckOptions {
    pub mode: DiskCheckMode,
    pub safety: DeviceSafetyPolicy,
}

impl Default for DiskCheckOptions {
    fn default() -> Self {
        Self {
            mode: DiskCheckMode::QuickFakeCapacity,
            safety: DeviceSafetyPolicy::strict(),
        }
    }
}

/// Classification of a detected bad or counterfeit block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadBlockKind {
    /// Block read back valid Beagle tag from a DIFFERENT offset (classic counterfeit wrap-around).
    WrapAround { aliased_from_offset: u64 },
    /// Block did not retain the written tag (silent write drop / unbacked fake flash).
    WriteDropped,
    /// Block header matched offset, but payload CRC32 failed (bit flip / failing NAND cell).
    BitCorruption,
    /// I/O error occurred while writing or reading this block.
    IoError,
}

/// Individual failure record captured during a disk check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadBlockRecord {
    pub offset_bytes: u64,
    pub pass: u8,
    pub kind: BadBlockKind,
}

/// Structured result of a USB fake-capacity / bad-block diagnostic run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskCheckReport {
    pub device: BlockDevice,
    pub mode: DiskCheckMode,
    pub bytes_tested: u64,
    pub blocks_tested: u64,
    pub bad_block_count: u64,
    pub bad_blocks: Vec<BadBlockRecord>,
    pub fake_capacity_detected: bool,
    pub wrap_around_detected: bool,
    pub estimated_real_bytes: Option<u64>,
    pub write_mb_per_sec: f64,
    pub read_mb_per_sec: f64,
    pub passed: bool,
    pub elapsed_ms: u64,
}

/// Runs fake-capacity and bad-block diagnostics on a target block device.
pub struct DiskChecker<'a> {
    backend: &'a dyn DeviceBackend,
}

impl<'a> DiskChecker<'a> {
    pub fn new(backend: &'a dyn DeviceBackend) -> Self {
        Self { backend }
    }

    pub fn check(
        &self,
        target: &str,
        options: &DiskCheckOptions,
        progress: &dyn ProgressReporter,
        cancel: &CancelToken,
    ) -> Result<DiskCheckReport> {
        let start = Instant::now();
        cancel.check()?;

        let device = self.backend.resolve_device(target)?;
        options.safety.validate_target(&device)?;

        let sector_size = (device.sector_size.max(512)) as u64;
        let block_size = (PROBE_BLOCK_SIZE as u64).max(sector_size) as usize;
        let usable_bytes = (device.size_bytes / block_size as u64) * block_size as u64;
        if usable_bytes < block_size as u64 {
            return Err(BeagleError::UnsafeTarget {
                device: device.device_path.display().to_string(),
                reason: "target device is smaller than a single 4 KiB check block".into(),
            });
        }

        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Unmounting,
            message: format!("Unmounting {}", device.device_path.display()),
        });
        self.backend.unmount(&device)?;

        let nonce = le_u64(Uuid::new_v4().as_bytes(), 0);

        let mut report = match options.mode {
            DiskCheckMode::QuickFakeCapacity => {
                self.run_quick_probe(&device, usable_bytes, block_size, nonce, progress, cancel)?
            }
            DiskCheckMode::FullBadBlocks { passes } => self.run_full_scan(
                &device,
                usable_bytes,
                block_size,
                passes.clamp(1, 4),
                nonce,
                progress,
                cancel,
            )?,
        };

        report.elapsed_ms = start.elapsed().as_millis() as u64;
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Completed,
            message: if report.passed {
                "Disk check passed (no bad blocks or fake capacity detected)".into()
            } else if report.fake_capacity_detected {
                "Disk check FAILED: fake/counterfeit capacity detected".into()
            } else {
                format!(
                    "Disk check FAILED: {} bad block(s) detected",
                    report.bad_block_count
                )
            },
        });
        Ok(report)
    }

    fn run_quick_probe(
        &self,
        device: &BlockDevice,
        usable_bytes: u64,
        block_size: usize,
        nonce: u64,
        progress: &dyn ProgressReporter,
        cancel: &CancelToken,
    ) -> Result<DiskCheckReport> {
        let offsets = build_quick_probe_offsets(usable_bytes, block_size as u64);
        let total_bytes = offsets.len() as u64 * block_size as u64;

        // 1. Write unique tagged blocks to every probe offset
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Writing,
            message: format!(
                "Writing {} fake-capacity probe blocks across {}",
                offsets.len(),
                device.raw_path.display()
            ),
        });

        let mut handle = self.backend.open_rw(device)?;
        let mut buf = vec![0u8; block_size];
        let mut bad_blocks = Vec::new();
        let mut bad_block_count = 0u64;

        let write_start = Instant::now();
        let mut bytes_written = 0u64;
        for &off in &offsets {
            cancel.check()?;
            fill_tagged_block(&mut buf, nonce, off, 0);
            if handle
                .seek(SeekFrom::Start(off))
                .and_then(|_| handle.write_all(&buf))
                .is_err()
            {
                bad_block_count += 1;
                if bad_blocks.len() < MAX_RECORDED_BAD_BLOCKS {
                    bad_blocks.push(BadBlockRecord {
                        offset_bytes: off,
                        pass: 1,
                        kind: BadBlockKind::IoError,
                    });
                }
            }
            bytes_written += block_size as u64;
        }
        let write_secs = write_start.elapsed().as_secs_f64().max(0.0001);

        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Flushing,
            message: "Syncing probe blocks to physical media".into(),
        });
        handle.sync_all_data()?;
        drop(handle);

        // 2. Re-open read-only (bypassing OS cache) and verify every probe offset
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Verifying,
            message: format!(
                "Reading back {} probe blocks from {}",
                offsets.len(),
                device.raw_path.display()
            ),
        });

        let mut ro = self.backend.open_ro(device)?;
        let read_start = Instant::now();
        let mut wrap_around_detected = false;
        let mut lowest_wrap_delta: Option<u64> = None;
        let mut highest_good_end: Option<u64> = None;
        let mut first_drop_offset: Option<u64> = None;

        for &off in &offsets {
            cancel.check()?;
            let rd = ro
                .seek(SeekFrom::Start(off))
                .and_then(|_| read_exact_buf(&mut *ro, &mut buf));
            match rd {
                Err(_) => {
                    bad_block_count += 1;
                    if bad_blocks.len() < MAX_RECORDED_BAD_BLOCKS {
                        bad_blocks.push(BadBlockRecord {
                            offset_bytes: off,
                            pass: 1,
                            kind: BadBlockKind::IoError,
                        });
                    }
                }
                Ok(()) => match verify_tagged_block(&buf, nonce, off, 0) {
                    Ok(()) => {
                        highest_good_end = Some(off + block_size as u64);
                    }
                    Err(kind) => {
                        if let BadBlockKind::WrapAround {
                            aliased_from_offset,
                        } = kind
                        {
                            wrap_around_detected = true;
                            if aliased_from_offset > off {
                                let delta = aliased_from_offset - off;
                                lowest_wrap_delta = Some(match lowest_wrap_delta {
                                    Some(prev) => prev.min(delta),
                                    None => delta,
                                });
                            }
                        } else if matches!(kind, BadBlockKind::WriteDropped)
                            && first_drop_offset.is_none()
                        {
                            first_drop_offset = Some(off);
                        }
                        bad_block_count += 1;
                        if bad_blocks.len() < MAX_RECORDED_BAD_BLOCKS {
                            bad_blocks.push(BadBlockRecord {
                                offset_bytes: off,
                                pass: 1,
                                kind,
                            });
                        }
                    }
                },
            }
        }
        let read_secs = read_start.elapsed().as_secs_f64().max(0.0001);

        let fake_capacity_detected = wrap_around_detected || first_drop_offset.is_some();
        let estimated_real_bytes = if wrap_around_detected {
            lowest_wrap_delta
        } else if first_drop_offset.is_some() {
            highest_good_end.or(Some(0))
        } else {
            None
        };

        let passed = bad_block_count == 0;
        Ok(DiskCheckReport {
            device: device.clone(),
            mode: DiskCheckMode::QuickFakeCapacity,
            bytes_tested: total_bytes,
            blocks_tested: offsets.len() as u64,
            bad_block_count,
            bad_blocks,
            fake_capacity_detected,
            wrap_around_detected,
            estimated_real_bytes,
            write_mb_per_sec: (bytes_written as f64 / (1024.0 * 1024.0)) / write_secs,
            read_mb_per_sec: (total_bytes as f64 / (1024.0 * 1024.0)) / read_secs,
            passed,
            elapsed_ms: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_full_scan(
        &self,
        device: &BlockDevice,
        usable_bytes: u64,
        block_size: usize,
        passes: u8,
        nonce: u64,
        progress: &dyn ProgressReporter,
        cancel: &CancelToken,
    ) -> Result<DiskCheckReport> {
        let chunk_size = (FULL_CHUNK_SIZE / block_size) * block_size;
        let mut chunk = vec![0u8; chunk_size];

        let mut bad_blocks = Vec::new();
        let mut bad_block_count = 0u64;
        let mut wrap_around_detected = false;
        let mut lowest_wrap_delta: Option<u64> = None;
        let mut highest_good_end: Option<u64> = None;
        let mut first_drop_offset: Option<u64> = None;

        let mut total_write_bytes = 0u64;
        let mut total_write_secs = 0.0f64;
        let mut total_read_bytes = 0u64;
        let mut total_read_secs = 0.0f64;

        for pass_idx in 0..passes {
            let pass_num = pass_idx + 1;
            cancel.check()?;

            // Write pass
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::Writing,
                message: format!(
                    "Bad-block pass {pass_num}/{passes}: writing {} bytes to {}",
                    usable_bytes,
                    device.raw_path.display()
                ),
            });

            let mut handle = self.backend.open_rw(device)?;
            handle.seek(SeekFrom::Start(0))?;
            let w_start = Instant::now();
            let mut last_report = Instant::now();
            let mut off = 0u64;

            while off < usable_bytes {
                cancel.check()?;
                let to_write = ((usable_bytes - off) as usize).min(chunk_size);
                for sub in (0..to_write).step_by(block_size) {
                    fill_tagged_block(
                        &mut chunk[sub..sub + block_size],
                        nonce,
                        off + sub as u64,
                        pass_idx as u32,
                    );
                }
                if handle.write_all(&chunk[..to_write]).is_err() {
                    bad_block_count += 1;
                    if bad_blocks.len() < MAX_RECORDED_BAD_BLOCKS {
                        bad_blocks.push(BadBlockRecord {
                            offset_bytes: off,
                            pass: pass_num,
                            kind: BadBlockKind::IoError,
                        });
                    }
                    let _ = handle.seek(SeekFrom::Start(off + to_write as u64));
                }
                off += to_write as u64;
                if last_report.elapsed() >= PROGRESS_INTERVAL {
                    let secs = w_start.elapsed().as_secs_f64().max(0.001);
                    progress.on_event(ProgressEvent::BytesProgress {
                        stage: FlashStage::Writing,
                        bytes_done: off,
                        bytes_total: Some(usable_bytes),
                        bytes_per_sec: off as f64 / secs,
                    });
                    last_report = Instant::now();
                }
            }
            total_write_bytes += usable_bytes;
            total_write_secs += w_start.elapsed().as_secs_f64().max(0.0001);

            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::Flushing,
                message: format!("Pass {pass_num}/{passes}: syncing device"),
            });
            handle.sync_all_data()?;
            drop(handle);

            // Read & verify pass
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::Verifying,
                message: format!(
                    "Bad-block pass {pass_num}/{passes}: verifying {} bytes on {}",
                    usable_bytes,
                    device.raw_path.display()
                ),
            });

            let mut ro = self.backend.open_ro(device)?;
            ro.seek(SeekFrom::Start(0))?;
            let r_start = Instant::now();
            last_report = Instant::now();
            off = 0;

            while off < usable_bytes {
                cancel.check()?;
                let to_read = ((usable_bytes - off) as usize).min(chunk_size);
                if read_exact_buf(&mut *ro, &mut chunk[..to_read]).is_err() {
                    bad_block_count += 1;
                    if bad_blocks.len() < MAX_RECORDED_BAD_BLOCKS {
                        bad_blocks.push(BadBlockRecord {
                            offset_bytes: off,
                            pass: pass_num,
                            kind: BadBlockKind::IoError,
                        });
                    }
                    let _ = ro.seek(SeekFrom::Start(off + to_read as u64));
                } else {
                    for sub in (0..to_read).step_by(block_size) {
                        let blk_off = off + sub as u64;
                        match verify_tagged_block(
                            &chunk[sub..sub + block_size],
                            nonce,
                            blk_off,
                            pass_idx as u32,
                        ) {
                            Ok(()) => {
                                if pass_idx == 0 {
                                    highest_good_end = Some(blk_off + block_size as u64);
                                }
                            }
                            Err(kind) => {
                                if let BadBlockKind::WrapAround {
                                    aliased_from_offset,
                                } = kind
                                {
                                    wrap_around_detected = true;
                                    if aliased_from_offset > blk_off {
                                        let delta = aliased_from_offset - blk_off;
                                        lowest_wrap_delta = Some(match lowest_wrap_delta {
                                            Some(prev) => prev.min(delta),
                                            None => delta,
                                        });
                                    }
                                } else if matches!(kind, BadBlockKind::WriteDropped)
                                    && first_drop_offset.is_none()
                                {
                                    first_drop_offset = Some(blk_off);
                                }
                                bad_block_count += 1;
                                if bad_blocks.len() < MAX_RECORDED_BAD_BLOCKS {
                                    bad_blocks.push(BadBlockRecord {
                                        offset_bytes: blk_off,
                                        pass: pass_num,
                                        kind,
                                    });
                                }
                            }
                        }
                    }
                }
                off += to_read as u64;
                if last_report.elapsed() >= PROGRESS_INTERVAL {
                    let secs = r_start.elapsed().as_secs_f64().max(0.001);
                    progress.on_event(ProgressEvent::BytesProgress {
                        stage: FlashStage::Verifying,
                        bytes_done: off,
                        bytes_total: Some(usable_bytes),
                        bytes_per_sec: off as f64 / secs,
                    });
                    last_report = Instant::now();
                }
            }
            total_read_bytes += usable_bytes;
            total_read_secs += r_start.elapsed().as_secs_f64().max(0.0001);
        }

        let fake_capacity_detected = wrap_around_detected || first_drop_offset.is_some();
        let estimated_real_bytes = if wrap_around_detected {
            lowest_wrap_delta
        } else if first_drop_offset.is_some() {
            highest_good_end.or(Some(0))
        } else {
            None
        };

        let blocks_per_pass = usable_bytes / block_size as u64;
        Ok(DiskCheckReport {
            device: device.clone(),
            mode: DiskCheckMode::FullBadBlocks { passes },
            bytes_tested: usable_bytes * passes as u64,
            blocks_tested: blocks_per_pass * passes as u64,
            bad_block_count,
            bad_blocks,
            fake_capacity_detected,
            wrap_around_detected,
            estimated_real_bytes,
            write_mb_per_sec: (total_write_bytes as f64 / (1024.0 * 1024.0))
                / total_write_secs.max(0.0001),
            read_mb_per_sec: (total_read_bytes as f64 / (1024.0 * 1024.0))
                / total_read_secs.max(0.0001),
            passed: bad_block_count == 0,
            elapsed_ms: 0,
        })
    }
}

/// Computes sorted, deduplicated probe offsets covering power-of-2 boundaries, linear checkpoints,
/// and the start/end of the disk.
pub fn build_quick_probe_offsets(usable_bytes: u64, block_size: u64) -> Vec<u64> {
    let last_block = usable_bytes.saturating_sub(block_size);
    let mut offsets = Vec::with_capacity(128);
    offsets.push(0);
    offsets.push(last_block);

    // Power-of-2 boundaries starting at 1 MiB (catches counterfeit 2/4/8/16/32/64/128 GiB wrap-around)
    let mut p = 1024 * 1024u64;
    while p < usable_bytes {
        let aligned = (p / block_size) * block_size;
        if aligned >= block_size {
            offsets.push(aligned - block_size);
        }
        if aligned <= last_block {
            offsets.push(aligned);
        }
        match p.checked_mul(2) {
            Some(next) => p = next,
            None => break,
        }
    }

    // 64 evenly-spaced linear checkpoints
    const LINEAR_POINTS: u64 = 64;
    if usable_bytes > block_size * 2 {
        for i in 1..LINEAR_POINTS {
            let raw = (usable_bytes / LINEAR_POINTS) * i;
            let aligned = ((raw / block_size) * block_size).min(last_block);
            offsets.push(aligned);
        }
    }

    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

/// Generates a uniquely tagged, CRC32-protected diagnostic block for `(nonce, offset, pass)`.
pub fn fill_tagged_block(buf: &mut [u8], nonce: u64, offset: u64, pass: u32) {
    debug_assert!(buf.len() >= 64);
    buf[0..8].copy_from_slice(BLOCK_MAGIC);
    buf[8..16].copy_from_slice(&nonce.to_le_bytes());
    buf[16..24].copy_from_slice(&offset.to_le_bytes());
    buf[24..28].copy_from_slice(&pass.to_le_bytes());

    let body = &mut buf[32..];
    match pass {
        0 => {
            // SplitMix64 high-entropy stream unique to `(nonce, offset)`
            let mut state = nonce ^ offset.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for chunk in body.as_chunks_mut::<8>().0 {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                chunk.copy_from_slice(&z.to_le_bytes());
            }
        }
        1 => body.fill(0x55),
        2 => body.fill(0xAA),
        _ => body.fill(0xFF),
    }

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf[0..28]);
    hasher.update(&buf[32..]);
    let crc = hasher.finalize();
    buf[28..32].copy_from_slice(&crc.to_le_bytes());
}

/// Validates a read-back diagnostic block, distinguishing wrap-around aliasing from write drops and bit flips.
pub fn verify_tagged_block(
    buf: &[u8],
    expected_nonce: u64,
    expected_offset: u64,
    expected_pass: u32,
) -> std::result::Result<(), BadBlockKind> {
    if buf.len() < 64 {
        return Err(BadBlockKind::WriteDropped);
    }
    if &buf[0..8] != BLOCK_MAGIC {
        return Err(BadBlockKind::WriteDropped);
    }
    let got_nonce = le_u64(buf, 8);
    if got_nonce != expected_nonce {
        return Err(BadBlockKind::WriteDropped);
    }
    let got_offset = le_u64(buf, 16);
    let got_pass = le_u32(buf, 24);
    if got_offset != expected_offset {
        return Err(BadBlockKind::WrapAround {
            aliased_from_offset: got_offset,
        });
    }
    if got_pass != expected_pass {
        return Err(BadBlockKind::BitCorruption);
    }

    let stored_crc = le_u32(buf, 28);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf[0..28]);
    hasher.update(&buf[32..]);
    if hasher.finalize() != stored_crc {
        return Err(BadBlockKind::BitCorruption);
    }

    Ok(())
}

fn read_exact_buf(reader: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading block device",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
