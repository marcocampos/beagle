//! Single-pass multi-algorithm checksum calculator and verifier (MD5, SHA-1, SHA-256, SHA-512).
//!
//! Uses `sha2` for SHA-256/SHA-512 and self-contained pure-Rust RFC 1321 MD5 + FIPS 180-4 SHA-1
//! implementations so zero additional crate dependencies are required.

use crate::error::{BeagleError, Result};
use crate::io_util::{be_u32, le_u32, read_exact_or_eof};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const HASH_CHUNK_SIZE: usize = 2 * 1024 * 1024;
/// Minimum file size to fan out the 4 hashers across worker threads (avoids thread overhead on tiny files).
const PARALLEL_HASH_THRESHOLD: u64 = 512 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(120);

/// Supported cryptographic checksum algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ChecksumAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl ChecksumAlgorithm {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
        }
    }

    /// Infers the checksum algorithm from the length of a normalized hexadecimal digest.
    #[must_use]
    pub const fn from_hex_len(len: usize) -> Option<Self> {
        match len {
            32 => Some(Self::Md5),
            40 => Some(Self::Sha1),
            64 => Some(Self::Sha256),
            128 => Some(Self::Sha512),
            _ => None,
        }
    }
}

impl std::fmt::Display for ChecksumAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete set of checksums computed for a single file in one streaming pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChecksums {
    pub path: PathBuf,
    pub file_size: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub elapsed_ms: u64,
}

impl FileChecksums {
    #[must_use]
    pub fn digest_for(&self, algo: ChecksumAlgorithm) -> &str {
        match algo {
            ChecksumAlgorithm::Md5 => &self.md5,
            ChecksumAlgorithm::Sha1 => &self.sha1,
            ChecksumAlgorithm::Sha256 => &self.sha256,
            ChecksumAlgorithm::Sha512 => &self.sha512,
        }
    }

    /// Compares a user-pasted hex string (optionally prefixed with `sha256:`, `md5:`, etc.)
    /// against all four computed digests.
    #[must_use]
    pub fn compare_pasted(&self, raw_input: &str) -> Option<(ChecksumAlgorithm, bool)> {
        let normalized = normalize_checksum_input(raw_input)?;
        let algo = ChecksumAlgorithm::from_hex_len(normalized.len())?;
        let actual = self.digest_for(algo);
        Some((algo, actual.eq_ignore_ascii_case(&normalized)))
    }
}

/// Result of verifying a file against an expected digest or checksum file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksumVerification {
    pub checksums: FileChecksums,
    pub algorithm: ChecksumAlgorithm,
    pub expected: String,
    pub actual: String,
    pub matched: bool,
    pub source: Option<String>,
}

/// Strips optional `md5:`/`sha1:`/`sha256:`/`sha512:` prefixes and whitespace, returning lowercase
/// hexadecimal if valid (32, 40, 64, or 128 hex characters).
///
/// # Examples
/// ```
/// use beagle_core::{ChecksumAlgorithm, normalize_checksum_input};
///
/// let hex = normalize_checksum_input("sha256: E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855  empty.iso")
///     .expect("valid sha256");
/// assert_eq!(ChecksumAlgorithm::from_hex_len(hex.len()), Some(ChecksumAlgorithm::Sha256));
/// assert!(hex.starts_with("e3b0c442"));
/// ```
#[must_use]
pub fn normalize_checksum_input(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    for prefix in [
        "sha256:", "sha-256:", "sha512:", "sha-512:", "sha1:", "sha-1:", "md5:",
    ] {
        if s.len() > prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
            s = s[prefix.len()..].trim();
            break;
        }
    }
    // Also tolerate pasted GNU lines like `<hex>  filename.iso`
    if let Some(first_token) = s.split_whitespace().next() {
        s = first_token;
    }
    if matches!(s.len(), 32 | 40 | 64 | 128) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s.to_ascii_lowercase())
    } else {
        None
    }
}

/// Parses GNU (`<hex>  <filename>` / `<hex> *<filename>`) and BSD (`SHA256 (<filename>) = <hex>`)
/// checksum files into `(filename, algorithm, lowercase_hex)`.
///
/// # Examples
/// ```
/// use beagle_core::{ChecksumAlgorithm, parse_checksum_file};
///
/// let text = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 *ubuntu.iso\n";
/// let entries = parse_checksum_file(text);
/// assert_eq!(entries.len(), 1);
/// assert_eq!(entries[0].0, "ubuntu.iso");
/// assert_eq!(entries[0].1, ChecksumAlgorithm::Sha256);
/// ```
#[must_use]
pub fn parse_checksum_file(text: &str) -> Vec<(String, ChecksumAlgorithm, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // BSD style: `SHA256 (ubuntu.iso) = <hex>`
        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && let Some(open) = lhs.find('(')
            && let Some(close) = lhs.rfind(')')
            && close > open + 1
        {
            let fname = lhs[open + 1..close].trim().trim_start_matches("./");
            if let Some(hex) = normalize_checksum_input(rhs)
                && let Some(algo) = ChecksumAlgorithm::from_hex_len(hex.len())
            {
                out.push((fname.to_string(), algo, hex));
                continue;
            }
        }

        // GNU style: `<hex>  <filename>` or `<hex> *<filename>`
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        if let (Some(hash), Some(rest)) = (parts.next(), parts.next())
            && let Some(hex) = normalize_checksum_input(hash)
            && let Some(algo) = ChecksumAlgorithm::from_hex_len(hex.len())
        {
            let fname = rest.trim().trim_start_matches('*').trim_start_matches("./");
            if !fname.is_empty() {
                out.push((fname.to_string(), algo, hex));
            }
        }
    }
    out
}

/// Computes MD5, SHA-1, SHA-256, and SHA-512 of `path` in a single sequential read pass.
pub fn compute_file_checksums(
    path: impl AsRef<Path>,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<FileChecksums> {
    cancel.check()?;
    let path = path.as_ref();
    let meta = fs::metadata(path).map_err(|e| BeagleError::InvalidImage {
        path: path.to_path_buf(),
        reason: format!("cannot stat file: {e}"),
    })?;
    if !meta.is_file() {
        return Err(BeagleError::InvalidImage {
            path: path.to_path_buf(),
            reason: "path is not a regular file".into(),
        });
    }
    let total = meta.len();

    let started = Instant::now();
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Verifying,
        message: format!(
            "Computing MD5 / SHA-1 / SHA-256 / SHA-512 for {}",
            path.display()
        ),
    });

    let mut file = File::open(path)?;
    let mut done: u64 = 0;
    let mut last_emit = Instant::now();

    let (md5_hex, sha1_hex, sha256_hex, sha512_hex) = if total < PARALLEL_HASH_THRESHOLD {
        let mut md5 = Md5::new();
        let mut sha1 = Sha1::new();
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        let mut buf = vec![0u8; HASH_CHUNK_SIZE.min(total.max(4096) as usize)];

        loop {
            cancel.check()?;
            let n = read_exact_or_eof(&mut file, &mut buf)?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            md5.update(chunk);
            sha1.update(chunk);
            sha256.update(chunk);
            sha512.update(chunk);
            done += n as u64;

            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                let secs = started.elapsed().as_secs_f64().max(0.001);
                progress.on_event(ProgressEvent::BytesProgress {
                    stage: FlashStage::Verifying,
                    bytes_done: done,
                    bytes_total: Some(total),
                    bytes_per_sec: done as f64 / secs,
                });
                last_emit = Instant::now();
            }
        }
        (
            to_hex(&md5.finalize()),
            to_hex(&sha1.finalize()),
            to_hex(&sha256.finalize()),
            to_hex(&sha512.finalize()),
        )
    } else {
        // Fan out MD5, SHA-1, and SHA-512 onto 3 scoped worker threads while the reader thread
        // computes SHA-256 concurrently, sharing each 2 MiB chunk via zero-copy `Arc<[u8]>`.
        std::thread::scope(|scope| -> Result<(String, String, String, String)> {
            let (tx_md5, rx_md5) = mpsc::sync_channel::<Arc<[u8]>>(2);
            let (tx_sha1, rx_sha1) = mpsc::sync_channel::<Arc<[u8]>>(2);
            let (tx_sha512, rx_sha512) = mpsc::sync_channel::<Arc<[u8]>>(2);

            let h_md5 = scope.spawn(move || {
                let mut h = Md5::new();
                while let Ok(chunk) = rx_md5.recv() {
                    h.update(&chunk);
                }
                to_hex(&h.finalize())
            });
            let h_sha1 = scope.spawn(move || {
                let mut h = Sha1::new();
                while let Ok(chunk) = rx_sha1.recv() {
                    h.update(&chunk);
                }
                to_hex(&h.finalize())
            });
            let h_sha512 = scope.spawn(move || {
                let mut h = Sha512::new();
                while let Ok(chunk) = rx_sha512.recv() {
                    h.update(&chunk);
                }
                to_hex(&h.finalize())
            });

            let mut sha256 = Sha256::new();
            let mut raw = vec![0u8; HASH_CHUNK_SIZE];
            let read_res: Result<()> = loop {
                if let Err(e) = cancel.check() {
                    break Err(e);
                }
                let n = match read_exact_or_eof(&mut file, &mut raw) {
                    Ok(n) => n,
                    Err(e) => break Err(BeagleError::Io(e)),
                };
                if n == 0 {
                    break Ok(());
                }
                let chunk: Arc<[u8]> = Arc::from(&raw[..n]);
                let _ = tx_md5.send(Arc::clone(&chunk));
                let _ = tx_sha1.send(Arc::clone(&chunk));
                let _ = tx_sha512.send(Arc::clone(&chunk));
                sha256.update(&chunk);

                done += n as u64;
                if last_emit.elapsed() >= PROGRESS_INTERVAL {
                    let secs = started.elapsed().as_secs_f64().max(0.001);
                    progress.on_event(ProgressEvent::BytesProgress {
                        stage: FlashStage::Verifying,
                        bytes_done: done,
                        bytes_total: Some(total),
                        bytes_per_sec: done as f64 / secs,
                    });
                    last_emit = Instant::now();
                }
            };

            // Close channels so worker threads exit cleanly even on cancellation or I/O error.
            drop(tx_md5);
            drop(tx_sha1);
            drop(tx_sha512);

            let md5_hex = h_md5
                .join()
                .map_err(|_| BeagleError::PlatformError("MD5 worker thread panicked".into()))?;
            let sha1_hex = h_sha1
                .join()
                .map_err(|_| BeagleError::PlatformError("SHA-1 worker thread panicked".into()))?;
            let sha512_hex = h_sha512
                .join()
                .map_err(|_| BeagleError::PlatformError("SHA-512 worker thread panicked".into()))?;

            read_res?;
            Ok((md5_hex, sha1_hex, to_hex(&sha256.finalize()), sha512_hex))
        })?
    };

    let secs = started.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Verifying,
        bytes_done: done,
        bytes_total: Some(total),
        bytes_per_sec: done as f64 / secs,
    });

    Ok(FileChecksums {
        path: path.to_path_buf(),
        file_size: total,
        md5: md5_hex,
        sha1: sha1_hex,
        sha256: sha256_hex,
        sha512: sha512_hex,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Computes checksums for `path` and verifies against `expected_hex` (auto-detecting MD5, SHA-1,
/// SHA-256, or SHA-512 from the digest length).
pub fn verify_file_checksum(
    path: impl AsRef<Path>,
    expected_hex: &str,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<ChecksumVerification> {
    let normalized = normalize_checksum_input(expected_hex).ok_or_else(|| {
        BeagleError::PlatformError(format!(
            "invalid checksum '{expected_hex}' (expected 32/40/64/128 hex chars for MD5/SHA-1/SHA-256/SHA-512)"
        ))
    })?;
    let algorithm = ChecksumAlgorithm::from_hex_len(normalized.len()).ok_or_else(|| {
        BeagleError::PlatformError(format!("unsupported checksum length {}", normalized.len()))
    })?;
    let checksums = compute_file_checksums(path, progress, cancel)?;
    let actual = checksums.digest_for(algorithm).to_string();
    let matched = actual.eq_ignore_ascii_case(&normalized);
    Ok(ChecksumVerification {
        checksums,
        algorithm,
        expected: normalized,
        actual,
        matched,
        source: None,
    })
}

/// Verifies `path` against a GNU or BSD checksum file (e.g., `SHA256SUMS`, `MD5SUMS`).
pub fn verify_against_checksum_file(
    path: impl AsRef<Path>,
    checksum_file: impl AsRef<Path>,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<ChecksumVerification> {
    let path = path.as_ref();
    let checksum_file = checksum_file.as_ref();
    let target_name =
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| BeagleError::InvalidImage {
                path: path.to_path_buf(),
                reason: "cannot determine filename for checksum lookup".into(),
            })?;

    let text = fs::read_to_string(checksum_file)?;
    let entries = parse_checksum_file(&text);
    // Prefer strongest algorithm (SHA-512 > SHA-256 > SHA-1 > MD5) when multiple lines match
    let mut matches: Vec<(ChecksumAlgorithm, String)> = entries
        .into_iter()
        .filter(|(fname, _, _)| {
            let base = Path::new(fname)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(fname);
            base.eq_ignore_ascii_case(target_name)
        })
        .map(|(_, algo, hex)| (algo, hex))
        .collect();

    if matches.is_empty() {
        return Err(BeagleError::PlatformError(format!(
            "filename '{target_name}' not found in checksum file '{}'",
            checksum_file.display()
        )));
    }
    matches.sort_by_key(|(algo, _)| match algo {
        ChecksumAlgorithm::Sha512 => 0,
        ChecksumAlgorithm::Sha256 => 1,
        ChecksumAlgorithm::Sha1 => 2,
        ChecksumAlgorithm::Md5 => 3,
    });

    let (algorithm, expected) = matches.remove(0);
    let checksums = compute_file_checksums(path, progress, cancel)?;
    let actual = checksums.digest_for(algorithm).to_string();
    let matched = actual.eq_ignore_ascii_case(&expected);
    Ok(ChecksumVerification {
        checksums,
        algorithm,
        expected,
        actual,
        matched,
        source: Some(checksum_file.display().to_string()),
    })
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// ============================================================================
// Pure-Rust RFC 1321 MD5
// ============================================================================

struct Md5 {
    state: [u32; 4],
    total_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Md5 {
    fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476],
            total_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        let (blocks, tail) = data.as_chunks::<64>();
        for block in blocks {
            self.compress(block);
        }
        if !tail.is_empty() {
            self.buf[..tail.len()].copy_from_slice(tail);
            self.buf_len = tail.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 16];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];

        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            *slot = le_u32(block, i * 4);
        }

        let [mut a, mut b, mut c, mut d] = self.state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-1
// ============================================================================

struct Sha1 {
    state: [u32; 5],
    total_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            total_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        let (blocks, tail) = data.as_chunks::<64>();
        for block in blocks {
            self.compress(block);
        }
        if !tail.is_empty() {
            self.buf[..tail.len()].copy_from_slice(tail);
            self.buf_len = tail.len();
        }
    }

    fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 20];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = be_u32(block, i * 4);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::NoopProgress;

    #[test]
    fn parallel_hash_pipeline_matches_sequential_reference() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("payload.bin");
        // Exceeds PARALLEL_HASH_THRESHOLD (512 KiB) so the 4-way scoped pipeline executes.
        let payload: Vec<u8> = (0..(1024 * 1024 + 137)).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &payload).unwrap();

        let got = compute_file_checksums(&path, &NoopProgress, &CancelToken::new()).unwrap();

        let mut md5 = Md5::new();
        md5.update(&payload);
        let mut sha1 = Sha1::new();
        sha1.update(&payload);
        let mut sha256 = Sha256::new();
        sha256.update(&payload);
        let mut sha512 = Sha512::new();
        sha512.update(&payload);

        assert_eq!(got.file_size, payload.len() as u64);
        assert_eq!(got.md5, to_hex(&md5.finalize()));
        assert_eq!(got.sha1, to_hex(&sha1.finalize()));
        assert_eq!(got.sha256, to_hex(&sha256.finalize()));
        assert_eq!(got.sha512, to_hex(&sha512.finalize()));
    }
}
