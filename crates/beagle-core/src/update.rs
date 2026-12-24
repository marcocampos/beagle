//! Built-in GitHub Releases update checker for Beagle (CLI and GUI).
//!
//! Queries the GitHub Releases API over HTTPS with short timeouts, compares versions using a
//! pure-Rust SemVer 2.0.0 comparator, and selects the matching platform installer asset.

use crate::error::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::time::Duration;

/// Default GitHub Releases API endpoint for Beagle.
pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/marcocampos/beagle/releases/latest";

/// Default GitHub Releases web page.
pub const GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/marcocampos/beagle/releases";

/// Compile-time crate version of the running Beagle binary/library.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const USER_AGENT: &str = concat!(
    "beagle/",
    env!("CARGO_PKG_VERSION"),
    " (https://github.com/marcocampos/beagle)"
);

/// Returns `true` when `BEAGLE_NO_UPDATE_CHECK` opts out of automatic update checks.
#[must_use]
pub fn update_check_disabled_by_env() -> bool {
    std::env::var("BEAGLE_NO_UPDATE_CHECK").is_ok_and(|v| {
        let trimmed = v.trim();
        trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
    })
}

/// Parsed Semantic Version (`major.minor.patch[-pre][+build]`).
///
/// # Examples
/// ```
/// use beagle_core::SemVer;
///
/// let cur = SemVer::parse("0.4.3").expect("valid semver");
/// let rc = SemVer::parse("v0.5.0-rc.1").expect("valid semver");
/// let rel = SemVer::parse("v0.5.0").expect("valid semver");
/// assert!(cur < rc);
/// assert!(rc < rel);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    /// Parses a version string such as `"0.5.0"`, `"v0.5.0"`, or `"v1.2.3-rc.2+meta"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw
            .trim()
            .strip_prefix('v')
            .or_else(|| raw.trim().strip_prefix('V'))
            .unwrap_or(raw.trim());
        // Strip optional `+build` metadata (ignored for version precedence per SemVer 2.0.0)
        let without_build = s.split('+').next()?;
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
            Some(_) => return None,
            None => (without_build, None),
        };
        let mut nums = core.split('.');
        let major = nums.next()?.parse::<u64>().ok()?;
        let minor = nums.next()?.parse::<u64>().ok()?;
        let patch = nums.next().unwrap_or("0").parse::<u64>().ok()?;
        if nums.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(pa), Some(pb)) => {
                let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => pa.cmp(pb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Downloadable installer or archive attached to a GitHub Release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub size_bytes: u64,
}

/// Result of checking GitHub Releases for a newer version of Beagle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_name: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub release_notes: Option<String>,
    pub recommended_asset: Option<ReleaseAsset>,
    pub assets: Vec<ReleaseAsset>,
    pub upgrade_hint: String,
}

#[derive(Deserialize)]
struct GhReleasePayload {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GhAssetPayload>,
}

#[derive(Deserialize)]
struct GhAssetPayload {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Checks GitHub Releases for a newer Beagle release than [`CURRENT_VERSION`].
pub fn check_for_updates() -> Result<UpdateCheckResult> {
    check_for_updates_from_url(CURRENT_VERSION, GITHUB_LATEST_RELEASE_URL)
}

/// Checks `api_url` (GitHub Releases latest JSON schema) against `current_version`.
pub fn check_for_updates_from_url(
    current_version: &str,
    api_url: &str,
) -> Result<UpdateCheckResult> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(8))
        .user_agent(USER_AGENT)
        .build();

    let resp = agent
        .get(api_url)
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| BeagleError::DownloadError(format!("update check request failed: {e}")))?;

    let body = resp.into_string().map_err(|e| {
        BeagleError::DownloadError(format!("failed to read update check response: {e}"))
    })?;

    parse_github_release_json(
        current_version,
        &body,
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
}

/// Parses a GitHub Releases API JSON payload and compares its version against `current_version`.
pub fn parse_github_release_json(
    current_version: &str,
    json_body: &str,
    target_os: &str,
    target_arch: &str,
) -> Result<UpdateCheckResult> {
    let payload: GhReleasePayload = serde_json::from_str(json_body).map_err(|e| {
        BeagleError::DownloadError(format!("failed to parse GitHub release JSON: {e}"))
    })?;

    let latest_raw = payload
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    let current_clean = current_version
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();

    let update_available = match (SemVer::parse(&current_clean), SemVer::parse(&latest_raw)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => !latest_raw.is_empty() && latest_raw != current_clean,
    };

    let assets: Vec<ReleaseAsset> = payload
        .assets
        .into_iter()
        .map(|a| ReleaseAsset {
            name: a.name,
            download_url: a.browser_download_url,
            size_bytes: a.size,
        })
        .collect();

    let recommended_asset = select_recommended_asset(&assets, target_os, target_arch);

    let release_url = payload
        .html_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| format!("{GITHUB_RELEASES_PAGE_URL}/tag/{}", payload.tag_name));

    let release_name = payload
        .name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("Beagle v{latest_raw}"));

    let release_notes = payload
        .body
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty());

    let upgrade_hint = match target_os {
        "macos" => "brew upgrade beagle beagle-gui (or download the Universal .dmg)".to_string(),
        "linux" => "Download the latest .AppImage, .deb, or .rpm from GitHub Releases".to_string(),
        _ => format!("Visit {release_url} to download the latest release"),
    };

    Ok(UpdateCheckResult {
        current_version: current_clean,
        latest_version: latest_raw,
        update_available,
        release_name,
        release_url,
        published_at: payload.published_at,
        release_notes,
        recommended_asset,
        assets,
        upgrade_hint,
    })
}

/// Picks the best matching release asset for `(target_os, target_arch)`.
#[must_use]
pub fn select_recommended_asset(
    assets: &[ReleaseAsset],
    target_os: &str,
    target_arch: &str,
) -> Option<ReleaseAsset> {
    let mut best: Option<(i32, &ReleaseAsset)> = None;

    for asset in assets {
        let lower = asset.name.to_ascii_lowercase();
        if lower.ends_with(".sha256")
            || lower.ends_with(".txt")
            || lower.ends_with(".sig")
            || lower.ends_with(".rb")
        {
            continue;
        }

        let score = match target_os {
            "macos" => {
                if !lower.contains("macos") && !lower.contains("darwin") && !lower.ends_with(".dmg")
                {
                    continue;
                }
                let mut s = 10;
                if lower.ends_with(".dmg") {
                    s += 40;
                }
                if lower.contains("universal") {
                    s += 30;
                } else if (target_arch == "aarch64"
                    && (lower.contains("arm64") || lower.contains("aarch64")))
                    || (target_arch == "x86_64"
                        && (lower.contains("x86_64") || lower.contains("amd64")))
                {
                    s += 20;
                }
                s
            }
            "linux" => {
                let is_arm = lower.contains("aarch64") || lower.contains("arm64");
                let is_x64 = lower.contains("x86_64") || lower.contains("amd64");
                if target_arch == "aarch64" && is_x64 {
                    continue;
                }
                if target_arch == "x86_64" && is_arm {
                    continue;
                }
                if !(lower.contains("linux")
                    || lower.ends_with(".appimage")
                    || lower.ends_with(".deb")
                    || lower.ends_with(".rpm"))
                {
                    continue;
                }
                let mut s = 10;
                if lower.ends_with(".appimage") {
                    s += 40;
                } else if lower.ends_with(".deb") {
                    s += 30;
                } else if lower.ends_with(".rpm") {
                    s += 25;
                } else if lower.ends_with(".tar.gz") {
                    s += 15;
                }
                if (target_arch == "aarch64" && is_arm) || (target_arch == "x86_64" && is_x64) {
                    s += 20;
                }
                s
            }
            _ => 0,
        };

        if score > 0 && best.is_none_or(|(best_score, _)| score > best_score) {
            best = Some((score, asset));
        }
    }

    best.map(|(_, a)| a.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_handles_v_prefix_prerelease_and_build_meta() {
        let v042 = SemVer::parse("v0.4.2").unwrap();
        let v043 = SemVer::parse("0.4.3").unwrap();
        let v050_a2 = SemVer::parse("v0.5.0-alpha.2").unwrap();
        let v050_a10 = SemVer::parse("v0.5.0-alpha.10").unwrap();
        let v050_rc1 = SemVer::parse("0.5.0-rc.1+build.42").unwrap();
        let v050 = SemVer::parse("v0.5.0").unwrap();
        let v100 = SemVer::parse("1.0.0").unwrap();

        assert!(v042 < v043);
        assert!(v043 < v050_a2);
        assert!(v050_a2 < v050_a10);
        assert!(v050_a10 < v050_rc1);
        assert!(v050_rc1 < v050);
        assert!(v050 < v100);
        assert_eq!(SemVer::parse("v0.5.0+abc"), Some(v050));
        assert_eq!(SemVer::parse("not-a-version"), None);
    }

    #[test]
    fn github_release_json_detects_update_and_selects_platform_assets() {
        let sample = r###"{
            "tag_name": "v0.6.0",
            "name": "Beagle v0.6.0",
            "html_url": "https://github.com/marcocampos/beagle/releases/tag/v0.6.0",
            "published_at": "2026-12-25T12:00:00Z",
            "body": "## Highlights\n- Built-in updater",
            "assets": [
                {
                    "name": "Beagle-0.6.0-universal.dmg",
                    "browser_download_url": "https://example.com/Beagle-0.6.0-universal.dmg",
                    "size": 12000000
                },
                {
                    "name": "beagle-0.6.0-x86_64.AppImage",
                    "browser_download_url": "https://example.com/beagle-0.6.0-x86_64.AppImage",
                    "size": 9500000
                },
                {
                    "name": "beagle-0.6.0-aarch64.AppImage",
                    "browser_download_url": "https://example.com/beagle-0.6.0-aarch64.AppImage",
                    "size": 9100000
                },
                {
                    "name": "beagle_0.6.0_amd64.deb",
                    "browser_download_url": "https://example.com/beagle_0.6.0_amd64.deb",
                    "size": 7200000
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://example.com/SHA256SUMS.txt",
                    "size": 512
                }
            ]
        }"###;

        let mac = parse_github_release_json("0.5.0", sample, "macos", "aarch64").unwrap();
        assert!(mac.update_available);
        assert_eq!(mac.latest_version, "0.6.0");
        assert_eq!(
            mac.recommended_asset.as_ref().unwrap().name,
            "Beagle-0.6.0-universal.dmg"
        );

        let lin_x64 = parse_github_release_json("0.5.0", sample, "linux", "x86_64").unwrap();
        assert_eq!(
            lin_x64.recommended_asset.as_ref().unwrap().name,
            "beagle-0.6.0-x86_64.AppImage"
        );

        let lin_arm = parse_github_release_json("0.5.0", sample, "linux", "aarch64").unwrap();
        assert_eq!(
            lin_arm.recommended_asset.as_ref().unwrap().name,
            "beagle-0.6.0-aarch64.AppImage"
        );

        let up_to_date = parse_github_release_json("0.6.0", sample, "macos", "aarch64").unwrap();
        assert!(!up_to_date.update_available);
    }
}
