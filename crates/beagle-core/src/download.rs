//! Built-in official ISO catalog, upstream resolver, and resumable SHA-256-verified downloader.
//!
//! Supports Ubuntu, Debian, Fedora, Alpine Linux, Arch Linux, FreeDOS, Windows 10/11 (Fido-style
//! Microsoft Software Download flow), and direct custom HTTPS URLs.

use crate::error::{BeagleError, Result};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};
use uuid::Uuid;

const DOWNLOAD_CHUNK_SIZE: usize = 256 * 1024;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(120);
const USER_AGENT: &str = concat!("Beagle/", env!("CARGO_PKG_VERSION"));

/// Supported operating system families in the built-in official ISO catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DistroId {
    Ubuntu,
    Debian,
    Fedora,
    Alpine,
    Arch,
    #[serde(rename = "freedos")]
    FreeDos,
    Windows11,
    Windows10,
}

impl DistroId {
    pub const ALL: &'static [DistroId] = &[
        DistroId::Ubuntu,
        DistroId::Debian,
        DistroId::Fedora,
        DistroId::Alpine,
        DistroId::Arch,
        DistroId::FreeDos,
        DistroId::Windows11,
        DistroId::Windows10,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ubuntu => "ubuntu",
            Self::Debian => "debian",
            Self::Fedora => "fedora",
            Self::Alpine => "alpine",
            Self::Arch => "arch",
            Self::FreeDos => "freedos",
            Self::Windows11 => "windows11",
            Self::Windows10 => "windows10",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Ubuntu => "Ubuntu",
            Self::Debian => "Debian",
            Self::Fedora => "Fedora",
            Self::Alpine => "Alpine Linux",
            Self::Arch => "Arch Linux",
            Self::FreeDos => "FreeDOS",
            Self::Windows11 => "Windows 11",
            Self::Windows10 => "Windows 10",
        }
    }
}

impl std::fmt::Display for DistroId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DistroId {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ubuntu" => Ok(Self::Ubuntu),
            "debian" => Ok(Self::Debian),
            "fedora" => Ok(Self::Fedora),
            "alpine" => Ok(Self::Alpine),
            "arch" | "archlinux" => Ok(Self::Arch),
            "freedos" | "free-dos" | "dos" => Ok(Self::FreeDos),
            "windows11" | "win11" | "windows-11" => Ok(Self::Windows11),
            "windows10" | "win10" | "windows-10" => Ok(Self::Windows10),
            other => Err(format!(
                "unknown distro '{other}' (expected: ubuntu, debian, fedora, alpine, arch, freedos, windows11, windows10)"
            )),
        }
    }
}

/// CPU architecture for official ISO images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsoArch {
    #[default]
    X86_64,
    Aarch64,
}

impl IsoArch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    pub fn debian_arch(self) -> &'static str {
        match self {
            Self::X86_64 => "amd64",
            Self::Aarch64 => "arm64",
        }
    }
}

impl std::fmt::Display for IsoArch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IsoArch {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86_64" | "amd64" | "x64" => Ok(Self::X86_64),
            "aarch64" | "arm64" => Ok(Self::Aarch64),
            other => Err(format!(
                "unsupported architecture '{other}' (expected x86_64/amd64 or aarch64/arm64)"
            )),
        }
    }
}

/// Static catalog entry describing a supported official OS download option.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub distro: DistroId,
    pub variant: String,
    pub version: String,
    pub arch: IsoArch,
    pub name: String,
    pub description: String,
    pub default_language: Option<String>,
}

/// Parameters selecting which official release to resolve.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadQuery {
    pub distro: DistroId,
    pub variant: Option<String>,
    pub version: Option<String>,
    pub arch: IsoArch,
    pub language: Option<String>,
}

impl DownloadQuery {
    pub fn new(distro: DistroId) -> Self {
        Self {
            distro,
            variant: None,
            version: None,
            arch: IsoArch::X86_64,
            language: None,
        }
    }
}

/// Fully resolved official ISO download URL and optional upstream SHA-256 digest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedRelease {
    pub distro: Option<DistroId>,
    pub name: String,
    pub variant: String,
    pub version: String,
    pub arch: IsoArch,
    pub filename: String,
    pub url: String,
    pub sha256: Option<String>,
    pub expected_size: Option<u64>,
    pub checksum_source: Option<String>,
}

/// Options controlling how an ISO is saved, resumed, and verified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadOptions {
    pub output_dir: PathBuf,
    pub output_path: Option<PathBuf>,
    pub resume: bool,
    pub verify_sha256: bool,
    pub overwrite: bool,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            output_dir: default_downloads_dir(),
            output_path: None,
            resume: true,
            verify_sha256: true,
            overwrite: false,
        }
    }
}

/// Summary returned after an ISO download and verification completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadReport {
    pub release: ResolvedRelease,
    pub output_path: PathBuf,
    pub bytes_downloaded: u64,
    pub total_bytes: u64,
    pub resumed_from_bytes: u64,
    pub sha256: String,
    pub verified: bool,
    pub skipped_existing: bool,
    pub elapsed_ms: u64,
    pub avg_mb_per_sec: f64,
}

/// Returns the user's default Downloads folder (falling back to current working directory).
pub fn default_downloads_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        let dl = PathBuf::from(home).join("Downloads");
        if dl.is_dir() {
            return dl;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Built-in official ISO catalog and downloader engine.
pub struct IsoDownloader {
    agent: ureq::Agent,
}

impl Default for IsoDownloader {
    fn default() -> Self {
        Self::new()
    }
}

impl IsoDownloader {
    pub fn new() -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(20))
            .timeout_read(Duration::from_secs(60))
            .user_agent(USER_AGENT)
            .build();
        Self { agent }
    }

    /// Returns the curated catalog of official OS downloads supported by Beagle.
    pub fn catalog() -> Vec<CatalogEntry> {
        vec![
            CatalogEntry {
                distro: DistroId::Ubuntu,
                variant: "desktop".into(),
                version: "24.04".into(),
                arch: IsoArch::X86_64,
                name: "Ubuntu 24.04 LTS Desktop".into(),
                description:
                    "Latest 24.04.x LTS Desktop ISO (official releases.ubuntu.com + SHA256SUMS)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Ubuntu,
                variant: "server".into(),
                version: "24.04".into(),
                arch: IsoArch::X86_64,
                name: "Ubuntu 24.04 LTS Server".into(),
                description:
                    "Latest 24.04.x LTS Live Server ISO (official releases.ubuntu.com + SHA256SUMS)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Ubuntu,
                variant: "desktop".into(),
                version: "22.04".into(),
                arch: IsoArch::X86_64,
                name: "Ubuntu 22.04 LTS Desktop".into(),
                description:
                    "Latest 22.04.x LTS Desktop ISO (official releases.ubuntu.com + SHA256SUMS)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Debian,
                variant: "netinst".into(),
                version: "current".into(),
                arch: IsoArch::X86_64,
                name: "Debian Stable Netinst".into(),
                description:
                    "Current Debian network installer ISO (cdimage.debian.org + SHA256SUMS)".into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Debian,
                variant: "live-xfce".into(),
                version: "current".into(),
                arch: IsoArch::X86_64,
                name: "Debian Stable Live (XFCE)".into(),
                description:
                    "Current Debian Live hybrid ISO with XFCE desktop (supports --persist-mib)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Debian,
                variant: "live-gnome".into(),
                version: "current".into(),
                arch: IsoArch::X86_64,
                name: "Debian Stable Live (GNOME)".into(),
                description:
                    "Current Debian Live hybrid ISO with GNOME desktop (supports --persist-mib)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Debian,
                variant: "live-kde".into(),
                version: "current".into(),
                arch: IsoArch::X86_64,
                name: "Debian Stable Live (KDE)".into(),
                description: "Current Debian Live hybrid ISO with KDE Plasma desktop".into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Fedora,
                variant: "workstation".into(),
                version: "latest".into(),
                arch: IsoArch::X86_64,
                name: "Fedora Workstation".into(),
                description:
                    "Latest official Fedora Workstation Live ISO (fedoraproject.org/releases.json)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Fedora,
                variant: "kde".into(),
                version: "latest".into(),
                arch: IsoArch::X86_64,
                name: "Fedora KDE Plasma Desktop".into(),
                description:
                    "Latest official Fedora KDE Plasma Live ISO (fedoraproject.org/releases.json)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Fedora,
                variant: "server".into(),
                version: "latest".into(),
                arch: IsoArch::X86_64,
                name: "Fedora Server".into(),
                description:
                    "Latest official Fedora Server DVD ISO (fedoraproject.org/releases.json)".into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Alpine,
                variant: "standard".into(),
                version: "latest-stable".into(),
                arch: IsoArch::X86_64,
                name: "Alpine Linux Standard".into(),
                description:
                    "Latest stable Alpine ISO (dl-cdn.alpinelinux.org + latest-releases.yaml)"
                        .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Alpine,
                variant: "extended".into(),
                version: "latest-stable".into(),
                arch: IsoArch::X86_64,
                name: "Alpine Linux Extended".into(),
                description:
                    "Latest stable Alpine Extended ISO with extra networking/router packages".into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Arch,
                variant: "standard".into(),
                version: "latest".into(),
                arch: IsoArch::X86_64,
                name: "Arch Linux".into(),
                description: "Latest monthly Arch Linux ISO (official mirror + sha256sums.txt)"
                    .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::FreeDos,
                variant: "livecd".into(),
                version: "1.4".into(),
                arch: IsoArch::X86_64,
                name: "FreeDOS 1.4 LiveCD".into(),
                description: "Official FreeDOS 1.4 LiveCD archive from ibiblio.org (+ verify.txt)"
                    .into(),
                default_language: None,
            },
            CatalogEntry {
                distro: DistroId::Windows11,
                variant: "retail".into(),
                version: "latest".into(),
                arch: IsoArch::X86_64,
                name: "Windows 11 (Official Microsoft)".into(),
                description:
                    "Official Windows 11 x64 ISO (opens Microsoft's official download page in browser)"
                        .into(),
                default_language: Some("English (United States)".into()),
            },
            CatalogEntry {
                distro: DistroId::Windows10,
                variant: "retail".into(),
                version: "22H2".into(),
                arch: IsoArch::X86_64,
                name: "Windows 10 (Official Microsoft)".into(),
                description:
                    "Official Windows 10 x64 ISO (opens Microsoft's official download page in browser)"
                        .into(),
                default_language: Some("English (United States)".into()),
            },
        ]
    }

    /// Resolves `query` against the upstream official release index to obtain the exact ISO URL
    /// and upstream SHA-256 digest (when published).
    pub fn resolve(&self, query: &DownloadQuery) -> Result<ResolvedRelease> {
        match query.distro {
            DistroId::Ubuntu => self.resolve_ubuntu(query),
            DistroId::Debian => self.resolve_debian(query),
            DistroId::Fedora => self.resolve_fedora(query),
            DistroId::Alpine => self.resolve_alpine(query),
            DistroId::Arch => self.resolve_arch(query),
            DistroId::FreeDos => self.resolve_freedos(query),
            DistroId::Windows11 => self.resolve_windows(query, false),
            DistroId::Windows10 => self.resolve_windows(query, true),
        }
    }

    /// Downloads `release` to disk with optional HTTP Range resume and automatic SHA-256 verification.
    pub fn download(
        &self,
        release: &ResolvedRelease,
        options: &DownloadOptions,
        progress: &dyn ProgressReporter,
        cancel: &CancelToken,
    ) -> Result<DownloadReport> {
        cancel.check()?;
        let started = Instant::now();

        let safe_name = sanitize_filename(&release.filename)?;
        let final_path = match &options.output_path {
            Some(p) => p.clone(),
            None => options.output_dir.join(&safe_name),
        };
        if let Some(parent) = final_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        // Fast path: if the final file already exists and matches expected SHA-256, reuse it!
        if final_path.exists() {
            if options.verify_sha256
                && let Some(expected) = &release.sha256
            {
                progress.on_event(ProgressEvent::StageChanged {
                    stage: FlashStage::Verifying,
                    message: format!("Checking existing file {}", final_path.display()),
                });
                let existing_hash = hash_file_with_progress(&final_path, progress, cancel)?;
                if existing_hash.eq_ignore_ascii_case(expected) {
                    let size = fs::metadata(&final_path)?.len();
                    progress.on_event(ProgressEvent::StageChanged {
                        stage: FlashStage::Completed,
                        message: format!(
                            "Existing file already matches upstream SHA-256 ({})",
                            final_path.display()
                        ),
                    });
                    return Ok(DownloadReport {
                        release: release.clone(),
                        output_path: final_path,
                        bytes_downloaded: 0,
                        total_bytes: size,
                        resumed_from_bytes: size,
                        sha256: existing_hash,
                        verified: true,
                        skipped_existing: true,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        avg_mb_per_sec: 0.0,
                    });
                }
            }

            if !options.overwrite {
                return Err(BeagleError::DownloadError(format!(
                    "destination '{}' already exists (use --force / overwrite to replace it)",
                    final_path.display()
                )));
            }
        }

        let part_path = part_path_for(&final_path);
        let mut resumed_from: u64 = if options.resume && part_path.exists() {
            fs::metadata(&part_path)?.len()
        } else {
            0
        };

        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Downloading,
            message: if resumed_from > 0 {
                format!("Resuming {} from {} bytes", release.filename, resumed_from)
            } else {
                format!("Downloading {} from {}", release.filename, release.url)
            },
        });

        let mut req = self.agent.get(&release.url);
        if resumed_from > 0 {
            req = req.set("Range", &format!("bytes={resumed_from}-"));
        }

        let response = match req.call() {
            Ok(resp) => Some(resp),
            Err(ureq::Error::Status(416, _)) if resumed_from > 0 => {
                // Range Not Satisfiable — often means the .part file is already complete!
                // If expected_size is known and matches, jump directly to verification;
                // otherwise restart cleanly from byte 0.
                if release.expected_size == Some(resumed_from) {
                    None
                } else {
                    resumed_from = 0;
                    Some(self.agent.get(&release.url).call().map_err(map_ureq_err)?)
                }
            }
            Err(err) => return Err(map_ureq_err(err)),
        };

        let mut bytes_downloaded: u64 = 0;
        let mut total_bytes: u64 = resumed_from;
        let mut inline_hasher: Option<Sha256> = None;

        if let Some(resp) = response {
            let status = resp.status();
            let content_len = resp
                .header("Content-Length")
                .and_then(|v| v.parse::<u64>().ok());

            let (mut file, expected_total) = if status == 206 && resumed_from > 0 {
                let total_from_range = resp
                    .header("Content-Range")
                    .and_then(parse_content_range_total);
                let expected = total_from_range
                    .or_else(|| content_len.map(|n| resumed_from + n))
                    .or(release.expected_size);
                let f = OpenOptions::new().append(true).open(&part_path)?;
                (f, expected)
            } else {
                // Server returned 200 OK (ignored Range) or fresh download
                if resumed_from > 0 {
                    progress.on_event(ProgressEvent::Warning {
                        message: "Server did not honor HTTP Range resume; restarting from byte 0"
                            .into(),
                    });
                    resumed_from = 0;
                }
                inline_hasher = Some(Sha256::new());
                let f = File::create(&part_path)?;
                (f, content_len.or(release.expected_size))
            };

            let mut reader = resp.into_reader();
            let mut buf = vec![0u8; DOWNLOAD_CHUNK_SIZE];
            let mut written_total = resumed_from;
            let mut last_emit = Instant::now();
            let dl_started = Instant::now();

            loop {
                cancel.check()?;
                let n = reader.read(&mut buf).map_err(BeagleError::Io)?;
                if n == 0 {
                    break;
                }
                file.write_all(&buf[..n])?;
                if let Some(h) = inline_hasher.as_mut() {
                    h.update(&buf[..n]);
                }
                bytes_downloaded += n as u64;
                written_total += n as u64;

                if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
                    let secs = dl_started.elapsed().as_secs_f64().max(0.001);
                    progress.on_event(ProgressEvent::BytesProgress {
                        stage: FlashStage::Downloading,
                        bytes_done: written_total,
                        bytes_total: expected_total,
                        bytes_per_sec: bytes_downloaded as f64 / secs,
                    });
                    last_emit = Instant::now();
                }
            }
            file.flush()?;
            total_bytes = written_total;

            let secs = dl_started.elapsed().as_secs_f64().max(0.001);
            progress.on_event(ProgressEvent::BytesProgress {
                stage: FlashStage::Downloading,
                bytes_done: total_bytes,
                bytes_total: expected_total.or(Some(total_bytes)),
                bytes_per_sec: bytes_downloaded as f64 / secs,
            });
        }

        // Compute full-file SHA-256 (either finalized inline if fresh, or read-back if resumed)
        let actual_sha256 = if let Some(hasher) = inline_hasher {
            hex_lower(&hasher.finalize())
        } else {
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::Verifying,
                message: format!("Verifying SHA-256 of {}", release.filename),
            });
            hash_file_with_progress(&part_path, progress, cancel)?
        };

        let verified = if options.verify_sha256 {
            if let Some(expected) = &release.sha256 {
                if !actual_sha256.eq_ignore_ascii_case(expected) {
                    let _ = fs::remove_file(&part_path);
                    return Err(BeagleError::VerificationFailed {
                        expected: expected.to_ascii_lowercase(),
                        actual: actual_sha256,
                    });
                }
                true
            } else {
                progress.on_event(ProgressEvent::Warning {
                    message: format!(
                        "No upstream SHA-256 published for {}; computed SHA-256: {}",
                        release.filename, actual_sha256
                    ),
                });
                false
            }
        } else {
            false
        };

        if final_path.exists() {
            fs::remove_file(&final_path)?;
        }
        fs::rename(&part_path, &final_path)?;

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let avg_mb_per_sec = if elapsed_ms > 0 && bytes_downloaded > 0 {
            (bytes_downloaded as f64 / (1024.0 * 1024.0)) / (elapsed_ms as f64 / 1000.0)
        } else {
            0.0
        };

        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::Completed,
            message: format!(
                "Downloaded {} ({})",
                final_path.display(),
                if verified {
                    "SHA-256 verified"
                } else {
                    "checksum recorded"
                }
            ),
        });

        Ok(DownloadReport {
            release: release.clone(),
            output_path: final_path,
            bytes_downloaded,
            total_bytes,
            resumed_from_bytes: resumed_from,
            sha256: actual_sha256,
            verified,
            skipped_existing: false,
            elapsed_ms,
            avg_mb_per_sec,
        })
    }

    /// Convenience helper for downloading an arbitrary direct HTTPS/HTTP URL with optional SHA-256.
    pub fn download_url(
        &self,
        url: &str,
        expected_sha256: Option<String>,
        options: &DownloadOptions,
        progress: &dyn ProgressReporter,
        cancel: &CancelToken,
    ) -> Result<DownloadReport> {
        let filename = filename_from_url(url).unwrap_or_else(|| "download.iso".into());
        let release = ResolvedRelease {
            distro: None,
            name: filename.clone(),
            variant: "custom".into(),
            version: "custom".into(),
            arch: IsoArch::X86_64,
            filename,
            url: url.to_string(),
            sha256: expected_sha256,
            expected_size: None,
            checksum_source: None,
        };
        self.download(&release, options, progress, cancel)
    }

    fn fetch_text(&self, url: &str) -> Result<String> {
        let resp = self.agent.get(url).call().map_err(map_ureq_err)?;
        resp.into_string()
            .map_err(|e| BeagleError::DownloadError(format!("failed reading {url}: {e}")))
    }

    fn resolve_ubuntu(&self, query: &DownloadQuery) -> Result<ResolvedRelease> {
        let version = query.version.as_deref().unwrap_or("24.04");
        let variant = query
            .variant
            .as_deref()
            .unwrap_or("desktop")
            .to_ascii_lowercase();
        let deb_arch = query.arch.debian_arch();

        let base_url = if query.arch == IsoArch::Aarch64 {
            format!("https://cdimage.ubuntu.com/releases/{version}/release")
        } else {
            format!("https://releases.ubuntu.com/{version}")
        };
        let sums_url = format!("{base_url}/SHA256SUMS");
        let body = self.fetch_text(&sums_url)?;
        let entries = parse_sha256sums(&body);

        let needle = match variant.as_str() {
            "desktop" => format!("-desktop-{deb_arch}.iso"),
            "server" | "live-server" => format!("-live-server-{deb_arch}.iso"),
            other => {
                return Err(BeagleError::DownloadError(format!(
                    "unsupported Ubuntu variant '{other}' (expected desktop or server)"
                )));
            }
        };

        let mut candidates: Vec<(String, String)> = entries
            .into_iter()
            .filter(|(name, _)| name.ends_with(&needle) && name.starts_with("ubuntu-"))
            .collect();
        if candidates.is_empty() {
            return Err(BeagleError::DownloadError(format!(
                "could not find Ubuntu {version} {variant} ({deb_arch}) ISO in {sums_url}"
            )));
        }

        // Canonical keeps retired point releases (which return HTTP 403 Forbidden) earlier in
        // SHA256SUMS and appends newer point releases (e.g. 24.04.4, 24.04.5, 24.04.5.1) below.
        // Sort newest semantic version first and probe with HEAD to pick the latest readable ISO.
        candidates = sort_entries_newest_first(candidates);

        let mut chosen: Option<(String, String, Option<u64>)> = None;
        for (fname, hash) in &candidates {
            let probe_url = format!("{base_url}/{fname}");
            match self.agent.head(&probe_url).call() {
                Ok(resp) if (200..300).contains(&resp.status()) => {
                    let size = resp
                        .header("Content-Length")
                        .and_then(|v| v.parse::<u64>().ok());
                    chosen = Some((fname.clone(), hash.clone(), size));
                    break;
                }
                _ => continue,
            }
        }
        let (filename, sha256, expected_size) = if let Some(found) = chosen {
            found
        } else {
            let (f, h) = candidates.into_iter().next().ok_or_else(|| {
                BeagleError::DownloadError(format!(
                    "no Ubuntu {version} {variant} ({deb_arch}) candidate found"
                ))
            })?;
            (f, h, None)
        };

        let detected_ver = filename
            .trim_start_matches("ubuntu-")
            .split('-')
            .next()
            .unwrap_or(version)
            .to_string();

        Ok(ResolvedRelease {
            distro: Some(DistroId::Ubuntu),
            name: format!("Ubuntu {detected_ver} ({variant}, {deb_arch})"),
            variant,
            version: detected_ver,
            arch: query.arch,
            url: format!("{base_url}/{filename}"),
            filename,
            sha256: Some(sha256),
            expected_size,
            checksum_source: Some(sums_url),
        })
    }

    fn resolve_debian(&self, query: &DownloadQuery) -> Result<ResolvedRelease> {
        let variant = query
            .variant
            .as_deref()
            .unwrap_or("netinst")
            .to_ascii_lowercase();
        let deb_arch = query.arch.debian_arch();

        let is_live = matches!(
            variant.as_str(),
            "live-xfce"
                | "xfce"
                | "live-gnome"
                | "gnome"
                | "live-kde"
                | "kde"
                | "live-standard"
                | "live"
        );
        if is_live && query.arch != IsoArch::X86_64 {
            return Err(BeagleError::DownloadError(
                "official Debian Live ISOs only support x86_64 (use --variant netinst for aarch64/arm64)".into(),
            ));
        }

        let (base_url, suffix) = match variant.as_str() {
            "netinst" | "standard" => (
                format!("https://cdimage.debian.org/debian-cd/current/{deb_arch}/iso-cd"),
                format!("-{deb_arch}-netinst.iso"),
            ),
            "live-xfce" | "xfce" => (
                format!("https://cdimage.debian.org/debian-cd/current-live/{deb_arch}/iso-hybrid"),
                format!("-{deb_arch}-xfce.iso"),
            ),
            "live-gnome" | "gnome" => (
                format!("https://cdimage.debian.org/debian-cd/current-live/{deb_arch}/iso-hybrid"),
                format!("-{deb_arch}-gnome.iso"),
            ),
            "live-kde" | "kde" => (
                format!("https://cdimage.debian.org/debian-cd/current-live/{deb_arch}/iso-hybrid"),
                format!("-{deb_arch}-kde.iso"),
            ),
            "live-standard" | "live" => (
                format!("https://cdimage.debian.org/debian-cd/current-live/{deb_arch}/iso-hybrid"),
                format!("-{deb_arch}-standard.iso"),
            ),
            other => {
                return Err(BeagleError::DownloadError(format!(
                    "unsupported Debian variant '{other}' (expected netinst, live-xfce, live-gnome, live-kde, or live-standard)"
                )));
            }
        };

        let sums_url = format!("{base_url}/SHA256SUMS");
        let body = self.fetch_text(&sums_url)?;
        let entries = parse_sha256sums(&body);

        let (filename, sha256) = select_debian_iso(entries, &suffix).ok_or_else(|| {
            BeagleError::DownloadError(format!(
                "could not find Debian {variant} ({deb_arch}) ISO in {sums_url}"
            ))
        })?;

        let detected_ver = filename
            .trim_start_matches("debian-live-")
            .trim_start_matches("debian-")
            .split('-')
            .next()
            .unwrap_or("current")
            .to_string();

        Ok(ResolvedRelease {
            distro: Some(DistroId::Debian),
            name: format!("Debian {detected_ver} ({variant}, {deb_arch})"),
            variant,
            version: detected_ver,
            arch: query.arch,
            url: format!("{base_url}/{filename}"),
            filename,
            sha256: Some(sha256),
            expected_size: None,
            checksum_source: Some(sums_url),
        })
    }

    fn resolve_fedora(&self, query: &DownloadQuery) -> Result<ResolvedRelease> {
        let variant = query
            .variant
            .as_deref()
            .unwrap_or("workstation")
            .to_ascii_lowercase();
        let meta_url = "https://fedoraproject.org/releases.json";
        let body = self.fetch_text(meta_url)?;
        parse_fedora_releases_json(
            &body,
            &variant,
            query.version.as_deref(),
            query.arch,
            meta_url,
        )
    }

    fn resolve_alpine(&self, query: &DownloadQuery) -> Result<ResolvedRelease> {
        let variant = query
            .variant
            .as_deref()
            .unwrap_or("standard")
            .to_ascii_lowercase();
        if variant == "extended" && query.arch != IsoArch::X86_64 {
            return Err(BeagleError::DownloadError(
                "Alpine Linux 'extended' ISOs are only published for x86_64 (use --variant standard for aarch64)".into(),
            ));
        }
        let arch_str = query.arch.as_str();
        let base_url =
            format!("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/{arch_str}");
        let yaml_url = format!("{base_url}/latest-releases.yaml");
        let body = self.fetch_text(&yaml_url)?;
        parse_alpine_releases_yaml(&body, &variant, query.arch, &base_url, &yaml_url)
    }

    fn resolve_arch(&self, query: &DownloadQuery) -> Result<ResolvedRelease> {
        if query.arch != IsoArch::X86_64 {
            return Err(BeagleError::DownloadError(
                "official Arch Linux ISOs only support x86_64".into(),
            ));
        }
        let mirrors = [
            "https://geo.mirror.pkgbuild.com/iso/latest",
            "https://mirror.rackspace.com/archlinux/iso/latest",
        ];

        let mut last_err = None;
        for base in mirrors {
            let sums_url = format!("{base}/sha256sums.txt");
            match self.fetch_text(&sums_url) {
                Ok(body) => {
                    let entries = parse_sha256sums(&body);
                    if let Some((filename, sha256)) = entries.into_iter().find(|(name, _)| {
                        name.starts_with("archlinux-")
                            && name.ends_with("-x86_64.iso")
                            && !name.contains("bootstrap")
                    }) {
                        let ver = filename
                            .trim_start_matches("archlinux-")
                            .trim_end_matches("-x86_64.iso")
                            .to_string();
                        return Ok(ResolvedRelease {
                            distro: Some(DistroId::Arch),
                            name: format!("Arch Linux {ver} (x86_64)"),
                            variant: "standard".into(),
                            version: ver,
                            arch: IsoArch::X86_64,
                            url: format!("{base}/{filename}"),
                            filename,
                            sha256: Some(sha256),
                            expected_size: None,
                            checksum_source: Some(sums_url),
                        });
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            BeagleError::DownloadError(
                "failed to resolve Arch Linux ISO from official mirrors".into(),
            )
        }))
    }

    fn resolve_freedos(&self, query: &DownloadQuery) -> Result<ResolvedRelease> {
        let version = query.version.as_deref().unwrap_or("1.4");
        let variant = query
            .variant
            .as_deref()
            .unwrap_or("livecd")
            .to_ascii_lowercase();
        let candidates = [
            format!(
                "https://www.ibiblio.org/pub/micro/pc-stuff/freedos/files/distributions/{version}"
            ),
            format!(
                "https://www.ibiblio.org/pub/micro/pc-stuff/freedos/files/distributions/{version}/official"
            ),
        ];

        let mut last_err = None;
        let mut resolved_base = None;
        let mut body = String::new();
        for base in &candidates {
            let url = format!("{base}/verify.txt");
            match self.fetch_text(&url) {
                Ok(text) => {
                    body = text;
                    resolved_base = Some((base.clone(), url));
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let (base_url, verify_url) = resolved_base.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                BeagleError::DownloadError(format!(
                    "could not fetch FreeDOS {version} verify.txt from ibiblio.org"
                ))
            })
        })?;
        let entries = parse_freedos_verify_txt(&body);

        let token = match variant.as_str() {
            "livecd" | "live" => "LiveCD",
            "bonuscd" | "bonus" => "BonusCD",
            "fullusb" | "usb" => "FullUSB",
            "liteusb" | "lite" => "LiteUSB",
            other => {
                return Err(BeagleError::DownloadError(format!(
                    "unsupported FreeDOS variant '{other}' (expected livecd, bonuscd, fullusb, or liteusb)"
                )));
            }
        };

        let (filename, sha256) = entries
            .into_iter()
            .find(|(name, _)| {
                name.contains(token) && (name.ends_with(".zip") || name.ends_with(".iso"))
            })
            .ok_or_else(|| {
                BeagleError::DownloadError(format!(
                    "could not find FreeDOS {version} {variant} archive in {verify_url}"
                ))
            })?;

        Ok(ResolvedRelease {
            distro: Some(DistroId::FreeDos),
            name: format!("FreeDOS {version} ({variant})"),
            variant,
            version: version.to_string(),
            arch: IsoArch::X86_64,
            url: format!("{base_url}/{filename}"),
            filename,
            sha256: Some(sha256),
            expected_size: None,
            checksum_source: Some(verify_url),
        })
    }

    /// Resolves an official Windows 10 or Windows 11 x64 ISO download link via Microsoft's
    /// public Software Download API (Fido-style). If Microsoft's endpoint enforces a web
    /// challenge or blocks automated requests, returns an actionable error pointing the user
    /// to download directly from Microsoft's website.
    fn resolve_windows(&self, query: &DownloadQuery, is_win10: bool) -> Result<ResolvedRelease> {
        if query.arch != IsoArch::X86_64 {
            return Err(BeagleError::DownloadError(
                "Microsoft direct ISO download via Beagle currently supports x86_64 (x64)".into(),
            ));
        }

        let (page_url, distro, label, fallback_product_id) = if is_win10 {
            (
                "https://www.microsoft.com/en-us/software-download/windows10ISO",
                DistroId::Windows10,
                "Windows 10",
                "2618",
            )
        } else {
            (
                "https://www.microsoft.com/en-us/software-download/windows11",
                DistroId::Windows11,
                "Windows 11",
                "3813",
            )
        };

        let lang_query = query
            .language
            .as_deref()
            .unwrap_or("English (United States)");

        // Step 1: Fetch official download page to extract current productEditionId (if present)
        let product_id = self
            .fetch_text(page_url)
            .ok()
            .and_then(|html| extract_ms_product_edition_id(&html))
            .unwrap_or_else(|| fallback_product_id.to_string());

        let session_id = Uuid::new_v4().to_string();
        let org_id = "y6jn8c31";
        let profile_id = "606624d44113";

        // Step 2: Query SKUs (languages) for this productEditionId
        let sku_url = format!(
            "https://www.microsoft.com/software-download-connector/api/getskuinformationbyproductedition\
             ?profile={profile_id}&ProductEditionId={product_id}&SKU=undefined&friendlyFileName=undefined\
             &Locale=en-US&sessionID={session_id}"
        );
        let sku_resp = self
            .agent
            .get(&sku_url)
            .set("Accept", "application/json")
            .set("Referer", page_url)
            .call()
            .map_err(|e| windows_api_error(label, page_url, &format!("SKU query failed: {e}")))?;
        let sku_body = sku_resp
            .into_string()
            .map_err(|e| windows_api_error(label, page_url, &e.to_string()))?;
        let sku_json = parse_ms_api_json(&sku_body)
            .map_err(|e| windows_api_error(label, page_url, &format!("invalid SKU JSON: {e}")))?;

        let (sku_id, matched_lang) = find_ms_sku(&sku_json, lang_query).ok_or_else(|| {
            windows_api_error(
                label,
                page_url,
                &format!("could not match language '{lang_query}' in Microsoft SKU list"),
            )
        })?;

        // Step 3: Request temporary official download link for the chosen SKU
        let link_url = format!(
            "https://www.microsoft.com/software-download-connector/api/GetProductDownloadLinksBySku\
             ?profile={profile_id}&productEditionId=undefined&SKU={sku_id}&friendlyFileName=undefined\
             &Locale=en-US&sessionID={session_id}&orgId={org_id}"
        );
        let link_resp = self
            .agent
            .get(&link_url)
            .set("Accept", "application/json")
            .set("Referer", page_url)
            .call()
            .map_err(|e| {
                windows_api_error(label, page_url, &format!("download link query failed: {e}"))
            })?;
        let link_body = link_resp
            .into_string()
            .map_err(|e| windows_api_error(label, page_url, &e.to_string()))?;
        let link_json = parse_ms_api_json(&link_body)
            .map_err(|e| windows_api_error(label, page_url, &format!("invalid link JSON: {e}")))?;

        let iso_url = find_ms_x64_download_url(&link_json).ok_or_else(|| {
            let err_key = link_json
                .pointer("/Errors/0/Key")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let err_hint = if err_key.contains("SentinelReject") {
                "Microsoft requires browser verification (SentinelReject) and blocks automated CLI downloads"
            } else {
                link_json
                    .pointer("/Errors/0/Value")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Microsoft declined automated link generation")
            };
            windows_api_error(label, page_url, err_hint)
        })?;

        let filename =
            filename_from_url(&iso_url).unwrap_or_else(|| format!("{}_x64.iso", distro.as_str()));

        Ok(ResolvedRelease {
            distro: Some(distro),
            name: format!("{label} ({matched_lang}, x64)"),
            variant: matched_lang,
            version: query.version.clone().unwrap_or_else(|| "latest".into()),
            arch: IsoArch::X86_64,
            filename,
            url: iso_url,
            sha256: None,
            expected_size: None,
            checksum_source: None,
        })
    }
}

fn windows_api_error(label: &str, page_url: &str, detail: &str) -> BeagleError {
    BeagleError::DownloadError(format!(
        "{label} automated download resolution unavailable ({detail}). \
         Please download the official ISO in your browser from {page_url} and flash it with `beagle flash`."
    ))
}

/// Selects the newest standard Debian ISO matching `suffix`, skipping specialized `debian-mac-`
/// and `debian-edu-` builds.
pub fn select_debian_iso(entries: Vec<(String, String)>, suffix: &str) -> Option<(String, String)> {
    let candidates: Vec<(String, String)> = entries
        .into_iter()
        .filter(|(name, _)| {
            name.starts_with("debian-")
                && !name.starts_with("debian-mac-")
                && !name.starts_with("debian-edu-")
                && name.ends_with(suffix)
        })
        .collect();
    sort_entries_newest_first(candidates).into_iter().next()
}

/// Sorts `(filename, sha256)` entries by descending numeric version tuples parsed from the
/// filename (e.g., `ubuntu-24.04.5.1-desktop-amd64.iso` before `ubuntu-24.04.4-desktop-amd64.iso`).
pub fn sort_entries_newest_first(mut entries: Vec<(String, String)>) -> Vec<(String, String)> {
    entries.sort_by(|a, b| {
        extract_version_tuple(&b.0)
            .cmp(&extract_version_tuple(&a.0))
            .then_with(|| b.0.cmp(&a.0))
    });
    entries
}

fn extract_version_tuple(filename: &str) -> Vec<u32> {
    let mut best: Vec<u32> = Vec::new();
    for token in filename.split(['-', '_', '/']) {
        if token.chars().next().is_some_and(|c| c.is_ascii_digit())
            && token.chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            let nums: Vec<u32> = token
                .split('.')
                .filter_map(|part| part.parse::<u32>().ok())
                .collect();
            if nums.len() >= best.len() && !nums.is_empty() {
                best = nums;
            }
        }
    }
    best
}

/// Parses standard GNU `SHA256SUMS` / `sha256sums.txt` text into `(filename, lowercase_sha256)`.
pub fn parse_sha256sums(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Standard format: `<64-hex>  <filename>` or `<64-hex> *<filename>`
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next() else { continue };
        let Some(rest) = parts.next() else { continue };
        if is_valid_sha256_hex(hash) {
            let fname = rest.trim().trim_start_matches('*').trim_start_matches("./");
            if !fname.is_empty() {
                out.push((fname.to_string(), hash.to_ascii_lowercase()));
            }
        }
    }
    out
}

/// Parses FreeDOS `verify.txt` (which contains multiple sections: SHA256, SHA512, MD5).
pub fn parse_freedos_verify_txt(text: &str) -> Vec<(String, String)> {
    // Only extract 64-char SHA-256 hashes (ignoring 32-char MD5 and 128-char SHA-512)
    parse_sha256sums(text)
}

/// Parses Fedora's official `https://fedoraproject.org/releases.json` payload.
pub fn parse_fedora_releases_json(
    json_text: &str,
    variant: &str,
    requested_version: Option<&str>,
    arch: IsoArch,
    meta_url: &str,
) -> Result<ResolvedRelease> {
    #[derive(Deserialize)]
    struct FedoraItem {
        version: String,
        arch: String,
        link: String,
        variant: String,
        #[serde(default)]
        subvariant: String,
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        size: Option<String>,
    }

    let items: Vec<FedoraItem> = serde_json::from_str(json_text).map_err(|e| {
        BeagleError::DownloadError(format!("failed parsing Fedora releases.json: {e}"))
    })?;

    let target_arch = arch.as_str();
    let var_lc = variant.to_ascii_lowercase();

    let mut candidates: Vec<(u32, FedoraItem)> = items
        .into_iter()
        .filter(|it| {
            if !it.arch.eq_ignore_ascii_case(target_arch) || !it.link.ends_with(".iso") {
                return false;
            }
            if let Some(req_ver) = requested_version
                && req_ver != "latest"
                && it.version != req_ver
            {
                return false;
            }
            let v_lc = it.variant.to_ascii_lowercase();
            let sub_lc = it.subvariant.to_ascii_lowercase();
            match var_lc.as_str() {
                "workstation" => {
                    v_lc == "workstation" && (sub_lc.is_empty() || sub_lc == "workstation")
                }
                "server" => {
                    v_lc == "server"
                        && (sub_lc == "server" || it.link.contains("-dvd-"))
                        && !it.link.contains("netinst")
                }
                "kde" => {
                    (v_lc == "kde" || sub_lc == "kde" || v_lc == "spins")
                        && it.link.to_ascii_lowercase().contains("kde")
                }
                other => v_lc == other || sub_lc == other,
            }
        })
        .filter_map(|it| {
            // Skip Beta/Rawhide unless explicitly requested
            let num: u32 = it.version.parse().ok()?;
            Some((num, it))
        })
        .collect();

    // Sort highest stable version first, preferring Live/DVD over netinst
    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.link.contains("Live").cmp(&a.1.link.contains("Live")))
    });

    let (_, best) = candidates.into_iter().next().ok_or_else(|| {
        BeagleError::DownloadError(format!(
            "could not find Fedora {variant} ({target_arch}) ISO in {meta_url}"
        ))
    })?;

    let filename = filename_from_url(&best.link).unwrap_or_else(|| "fedora.iso".into());
    let expected_size = best.size.as_deref().and_then(|s| s.parse::<u64>().ok());

    Ok(ResolvedRelease {
        distro: Some(DistroId::Fedora),
        name: format!("Fedora {} {} ({target_arch})", best.version, best.variant),
        variant: variant.to_string(),
        version: best.version,
        arch,
        filename,
        url: best.link,
        sha256: best.sha256.filter(|h| is_valid_sha256_hex(h)),
        expected_size,
        checksum_source: Some(meta_url.to_string()),
    })
}

/// Parses Alpine Linux's `latest-releases.yaml` into a `ResolvedRelease`.
pub fn parse_alpine_releases_yaml(
    yaml_text: &str,
    variant: &str,
    arch: IsoArch,
    base_url: &str,
    yaml_url: &str,
) -> Result<ResolvedRelease> {
    let target_flavor = match variant {
        "standard" => "alpine-standard",
        "extended" => "alpine-extended",
        "virt" => "alpine-virt",
        other => {
            return Err(BeagleError::DownloadError(format!(
                "unsupported Alpine variant '{other}' (expected standard, extended, or virt)"
            )));
        }
    };

    #[derive(Default)]
    struct Entry {
        flavor: String,
        version: String,
        iso: String,
        sha256: String,
        size: Option<u64>,
    }

    let mut entries = Vec::new();
    let mut cur: Option<Entry> = None;

    for raw_line in yaml_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line == "---" {
            continue;
        }
        let kv_line = if line == "-" {
            if let Some(prev) = cur.take() {
                entries.push(prev);
            }
            cur = Some(Entry::default());
            continue;
        } else if let Some(rest) = line.strip_prefix("- ") {
            if let Some(prev) = cur.take() {
                entries.push(prev);
            }
            cur = Some(Entry::default());
            rest.trim()
        } else {
            line
        };

        if let Some((k, v)) = kv_line.split_once(':')
            && let Some(entry) = cur.as_mut()
        {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match key {
                "flavor" => entry.flavor = val.to_string(),
                "version" => entry.version = val.to_string(),
                "iso" => entry.iso = val.to_string(),
                "sha256" => entry.sha256 = val.to_ascii_lowercase(),
                "size" => entry.size = val.parse::<u64>().ok(),
                _ => {}
            }
        }
    }
    if let Some(prev) = cur.take() {
        entries.push(prev);
    }

    let found = entries
        .into_iter()
        .find(|e| e.flavor == target_flavor && !e.iso.is_empty())
        .ok_or_else(|| {
            BeagleError::DownloadError(format!(
                "could not find Alpine flavor '{target_flavor}' in {yaml_url}"
            ))
        })?;

    Ok(ResolvedRelease {
        distro: Some(DistroId::Alpine),
        name: format!(
            "Alpine Linux {} ({variant}, {})",
            found.version,
            arch.as_str()
        ),
        variant: variant.to_string(),
        version: found.version,
        arch,
        url: format!("{base_url}/{}", found.iso),
        filename: found.iso,
        sha256: if is_valid_sha256_hex(&found.sha256) {
            Some(found.sha256)
        } else {
            None
        },
        expected_size: found.size,
        checksum_source: Some(yaml_url.to_string()),
    })
}

fn extract_ms_product_edition_id(html: &str) -> Option<String> {
    // Look for `<option value="3113">Windows 11` inside the product-edition `<select>`
    let marker = "id=\"product-edition\"";
    let start = html.find(marker)?;
    let slice = &html[start..html.len().min(start + 4096)];
    let mut rest = slice;
    while let Some(pos) = rest.find("value=\"") {
        let after = &rest[pos + 7..];
        let end = after.find('"')?;
        let candidate = &after[..end];
        if !candidate.is_empty() && candidate.chars().all(|c| c.is_ascii_digit()) {
            return Some(candidate.to_string());
        }
        rest = &after[end + 1..];
    }
    None
}

/// Parses Microsoft's Software Download API responses, which may be double-encoded as a JSON
/// string containing the JSON payload object.
fn parse_ms_api_json(raw: &str) -> std::result::Result<serde_json::Value, serde_json::Error> {
    let parsed: serde_json::Value = serde_json::from_str(raw)?;
    if let serde_json::Value::String(inner) = parsed {
        serde_json::from_str(&inner)
    } else {
        Ok(parsed)
    }
}

fn find_ms_sku(json: &serde_json::Value, lang_query: &str) -> Option<(String, String)> {
    let skus = json.get("Skus")?.as_array()?;
    let q = lang_query.trim().to_ascii_lowercase();
    let alias = match q.as_str() {
        "en-us" | "en" | "english" => "english (united states)",
        "en-gb" => "english international",
        "es" | "es-es" => "spanish",
        "fr" | "fr-fr" => "french",
        "de" | "de-de" => "german",
        "pt-br" => "portuguese (brazil)",
        "pt" | "pt-pt" => "portuguese",
        "ja" | "ja-jp" => "japanese",
        _ => q.as_str(),
    };

    for sku in skus {
        let id = sku.get("Id").and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })?;
        let lang = sku
            .get("Language")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let loc_lang = sku
            .get("LocalizedLanguage")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if lang.to_ascii_lowercase() == alias
            || loc_lang.to_ascii_lowercase() == alias
            || lang.to_ascii_lowercase().contains(alias)
        {
            return Some((id, lang.to_string()));
        }
    }
    None
}

fn find_ms_x64_download_url(json: &serde_json::Value) -> Option<String> {
    let options = json.get("ProductDownloadOptions")?.as_array()?;
    for opt in options {
        let dl_type = opt
            .get("DownloadType")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let uri = opt.get("Uri").and_then(|v| v.as_str()).unwrap_or_default();
        if uri.starts_with("https://") && (dl_type == 1 || uri.to_ascii_lowercase().contains("x64"))
        {
            return Some(uri.to_string());
        }
    }
    options
        .first()
        .and_then(|opt| opt.get("Uri"))
        .and_then(|v| v.as_str())
        .filter(|u| u.starts_with("https://"))
        .map(str::to_string)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sanitize_filename(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(BeagleError::DownloadError(format!(
            "unsafe filename '{name}' from remote source"
        )));
    }
    Ok(trimmed.to_string())
}

fn filename_from_url(url: &str) -> Option<String> {
    let without_query = url.split('?').next().unwrap_or(url);
    let without_frag = without_query.split('#').next().unwrap_or(without_query);
    let seg = without_frag.rsplit('/').next()?;
    if seg.is_empty() {
        None
    } else {
        Some(seg.to_string())
    }
}

fn part_path_for(final_path: &Path) -> PathBuf {
    let mut os = final_path.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

fn parse_content_range_total(header: &str) -> Option<u64> {
    // e.g., `bytes 1024-4095/4096`
    let (_, total) = header.rsplit_once('/')?;
    if total == "*" {
        None
    } else {
        total.trim().parse::<u64>().ok()
    }
}

fn hash_file_with_progress(
    path: &Path,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<String> {
    let total = fs::metadata(path)?.len();
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DOWNLOAD_CHUNK_SIZE];
    let mut done: u64 = 0;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    loop {
        cancel.check()?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        done += n as u64;
        if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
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
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn map_ureq_err(err: ureq::Error) -> BeagleError {
    match err {
        ureq::Error::Status(code, resp) => BeagleError::DownloadError(format!(
            "HTTP {code} {} from {}",
            resp.status_text(),
            resp.get_url()
        )),
        ureq::Error::Transport(t) => BeagleError::DownloadError(format!("network error: {t}")),
    }
}

// Keep `io` referenced cleanly even if unused directly
#[allow(dead_code)]
fn _assert_io_read<R: io::Read>() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distro_id_json_serialization_and_from_str_round_trip() {
        for &distro in DistroId::ALL {
            let json = serde_json::to_string(&distro).unwrap();
            let raw = json.trim_matches('"');
            assert_eq!(raw, distro.as_str(), "JSON name must match as_str()");
            let parsed: DistroId = raw.parse().unwrap();
            assert_eq!(parsed, distro);
        }
        // Backwards-compatible alias
        assert_eq!("free-dos".parse::<DistroId>().unwrap(), DistroId::FreeDos);
    }

    #[test]
    fn debian_iso_selector_skips_mac_and_edu_variants() {
        let entries = vec![
            (
                "debian-mac-13.8.0-amd64-netinst.iso".to_string(),
                "a".repeat(64),
            ),
            (
                "debian-edu-13.8.0-amd64-netinst.iso".to_string(),
                "b".repeat(64),
            ),
            (
                "debian-13.8.0-amd64-netinst.iso".to_string(),
                "c".repeat(64),
            ),
        ];
        let (fname, sha) = select_debian_iso(entries, "-amd64-netinst.iso").unwrap();
        assert_eq!(fname, "debian-13.8.0-amd64-netinst.iso");
        assert_eq!(sha, "c".repeat(64));
    }

    #[test]
    fn ubuntu_version_sorting_prefers_newest_point_release() {
        let entries = vec![
            (
                "ubuntu-24.04.3-desktop-amd64.iso".to_string(),
                "a".repeat(64),
            ),
            (
                "ubuntu-24.04.5.1-desktop-amd64.iso".to_string(),
                "b".repeat(64),
            ),
            (
                "ubuntu-24.04.5-desktop-amd64.iso".to_string(),
                "c".repeat(64),
            ),
        ];
        let sorted = sort_entries_newest_first(entries);
        assert_eq!(sorted[0].0, "ubuntu-24.04.5.1-desktop-amd64.iso");
        assert_eq!(sorted[1].0, "ubuntu-24.04.5-desktop-amd64.iso");
        assert_eq!(sorted[2].0, "ubuntu-24.04.3-desktop-amd64.iso");
    }

    #[test]
    fn arm64_guardrails_return_actionable_errors_for_x64_only_variants() {
        let dl = IsoDownloader::new();

        let deb_err = dl
            .resolve(&DownloadQuery {
                distro: DistroId::Debian,
                variant: Some("live-xfce".into()),
                version: None,
                arch: IsoArch::Aarch64,
                language: None,
            })
            .unwrap_err();
        assert!(deb_err.to_string().contains("netinst"));

        let alp_err = dl
            .resolve(&DownloadQuery {
                distro: DistroId::Alpine,
                variant: Some("extended".into()),
                version: None,
                arch: IsoArch::Aarch64,
                language: None,
            })
            .unwrap_err();
        assert!(alp_err.to_string().contains("standard"));

        let arch_err = dl
            .resolve(&DownloadQuery {
                distro: DistroId::Arch,
                variant: None,
                version: None,
                arch: IsoArch::Aarch64,
                language: None,
            })
            .unwrap_err();
        assert!(arch_err.to_string().contains("x86_64"));
    }

    #[test]
    fn parses_double_encoded_microsoft_sku_json() {
        let double_encoded = r#""{\"Skus\":[{\"Id\":\"27160\",\"Language\":\"English\",\"LocalizedLanguage\":\"English (United States)\"}]}""#;
        let parsed = parse_ms_api_json(double_encoded).unwrap();
        let (sku_id, lang) = find_ms_sku(&parsed, "English (United States)").unwrap();
        assert_eq!(sku_id, "27160");
        assert_eq!(lang, "English");
    }
}
