use crate::flash::verify::{ExpectedFatFile, ExpectedFileCheck, format_sha256_hex};
use crate::image::{ArchiveEntry, IsoArchive};
use crate::partition::BGLINUX_LOADER_BIN;
use crate::partition::fat32::create_fat_file;
use crate::progress::CancelToken;
use crate::Result;
use fatfs::FileSystem;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, Write};

const DEFAULT_INITRD_LOAD_ADDR: u32 = 0x0400_0000; // 64 MiB

/// Parsed default Linux boot entry extracted from `isolinux.cfg` / `syslinux.cfg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslinuxBootEntry {
    pub label: String,
    pub kernel_path: String,
    pub initrd_path: Option<String>,
    pub cmdline: String,
}

/// Parses an ISOLINUX / SYSLINUX config text and returns the default (or first) Linux kernel boot entry.
///
/// Handles `DEFAULT`, `LABEL`, `KERNEL`/`LINUX`, `INITRD`, and `APPEND` (including inline `initrd=...`
/// inside `APPEND`, which is standard in Ubuntu/Debian/Alpine/Fedora `isolinux.cfg`).
pub fn parse_syslinux_cfg(config_text: &str, cfg_dir: &str) -> Option<SyslinuxBootEntry> {
    let mut default_label: Option<String> = None;
    let mut entries: Vec<SyslinuxBootEntry> = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_kernel: Option<String> = None;
    let mut cur_initrd: Option<String> = None;
    let mut cur_append: Vec<String> = Vec::new();

    let flush_entry = |cur_label: &mut Option<String>,
                       cur_kernel: &mut Option<String>,
                       cur_initrd: &mut Option<String>,
                       cur_append: &mut Vec<String>,
                       entries: &mut Vec<SyslinuxBootEntry>| {
        if let (Some(label), Some(kernel)) = (cur_label.take(), cur_kernel.take()) {
            // Skip non-Linux COM32 modules (menu.c32, vesamenu.c32, chain.c32, localboot)
            let k_lower = kernel.to_ascii_lowercase();
            if !k_lower.ends_with(".c32") && !k_lower.ends_with(".bin") && k_lower != "localboot" {
                let resolved_kernel = resolve_iso_path(cfg_dir, &kernel);
                let resolved_initrd = cur_initrd.take().map(|p| resolve_iso_path(cfg_dir, &p));
                entries.push(SyslinuxBootEntry {
                    label,
                    kernel_path: resolved_kernel,
                    initrd_path: resolved_initrd,
                    cmdline: cur_append.join(" ").trim().to_string(),
                });
            }
        }
        *cur_initrd = None;
        cur_append.clear();
    };

    for raw_line in config_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let kw = parts.next().unwrap_or("").to_ascii_lowercase();
        let rest = parts.next().unwrap_or("").trim();

        match kw.as_str() {
            "default" if cur_label.is_none() => {
                if let Some(tok) = rest.split_whitespace().next() {
                    let lower = tok.to_ascii_lowercase();
                    if !lower.ends_with(".c32") {
                        default_label = Some(tok.to_string());
                    }
                }
            }
            "label" => {
                flush_entry(
                    &mut cur_label,
                    &mut cur_kernel,
                    &mut cur_initrd,
                    &mut cur_append,
                    &mut entries,
                );
                cur_label = rest.split_whitespace().next().map(|s| s.to_string());
            }
            "kernel" | "linux" => {
                if let Some(tok) = rest.split_whitespace().next() {
                    cur_kernel = Some(tok.to_string());
                }
            }
            "initrd" => {
                if let Some(tok) = rest.split_whitespace().next() {
                    cur_initrd = Some(tok.split(',').next().unwrap_or(tok).to_string());
                }
            }
            "append" => {
                for tok in rest.split_whitespace() {
                    if let Some(initrd_val) = tok
                        .strip_prefix("initrd=")
                        .or_else(|| tok.strip_prefix("INITRD="))
                    {
                        cur_initrd = Some(
                            initrd_val
                                .split(',')
                                .next()
                                .unwrap_or(initrd_val)
                                .to_string(),
                        );
                    } else {
                        cur_append.push(tok.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    flush_entry(
        &mut cur_label,
        &mut cur_kernel,
        &mut cur_initrd,
        &mut cur_append,
        &mut entries,
    );

    if let Some(ref def) = default_label
        && let Some(found) = entries.iter().find(|e| e.label.eq_ignore_ascii_case(def))
    {
        return Some(found.clone());
    }
    entries.into_iter().next()
}

fn resolve_iso_path(cfg_dir: &str, raw_path: &str) -> String {
    let cleaned = raw_path.replace('\\', "/");
    if let Some(abs) = cleaned.strip_prefix('/') {
        abs.to_string()
    } else if cfg_dir.is_empty() {
        cleaned
    } else {
        format!("{}/{cleaned}", cfg_dir.trim_end_matches('/'))
    }
}

/// Discovers the best Linux boot entry from an ISO archive's ISOLINUX/SYSLINUX configs
/// (including `INCLUDE`d `.cfg` files), or falls back to scanning for common `vmlinuz`/`initrd` paths.
pub fn discover_linux_boot_entry(
    archive: &IsoArchive,
    entries: &[ArchiveEntry],
) -> Option<SyslinuxBootEntry> {
    const CANDIDATE_CFGS: &[&str] = &[
        "boot/syslinux/syslinux.cfg",
        "syslinux/syslinux.cfg",
        "isolinux/isolinux.cfg",
        "isolinux/txt.cfg",
        "isolinux/live.cfg",
        "boot/isolinux/isolinux.cfg",
    ];

    // Collect combined config text from any matching syslinux/isolinux .cfg files
    for &cfg_path in CANDIDATE_CFGS {
        let Some(matched) = entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case(cfg_path))
        else {
            continue;
        };
        let Ok(mut r) = archive.open_entry_reader(&matched.path) else {
            continue;
        };
        let mut text = String::new();
        if r.read_to_string(&mut text).is_err() {
            continue;
        }
        let cfg_dir = matched
            .path
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or("");

        // Expand one level of `INCLUDE <other.cfg>` lines
        let mut expanded = text.clone();
        for line in text.lines() {
            let trimmed = line.trim();
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            if parts
                .next()
                .map(|k| k.eq_ignore_ascii_case("include"))
                .unwrap_or(false)
                && let Some(inc) = parts.next()
            {
                let inc_path = resolve_iso_path(cfg_dir, inc.trim());
                if let Some(inc_entry) = entries
                    .iter()
                    .find(|e| e.path.eq_ignore_ascii_case(&inc_path))
                    && let Ok(mut ir) = archive.open_entry_reader(&inc_entry.path)
                {
                    let mut inc_text = String::new();
                    if ir.read_to_string(&mut inc_text).is_ok() {
                        expanded.push('\n');
                        expanded.push_str(&inc_text);
                    }
                }
            }
        }

        if let Some(entry) = parse_syslinux_cfg(&expanded, cfg_dir)
            && entries
                .iter()
                .any(|e| e.path.eq_ignore_ascii_case(&entry.kernel_path))
        {
            return Some(entry);
        }
    }

    // Fallback heuristic: find any vmlinuz / bzImage + matching initrd / initramfs
    let kernel = entries.iter().find(|e| {
        let lower = e.path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);
        name.starts_with("vmlinuz") || name == "bzimage" || name == "linux"
    })?;

    let initrd = entries.iter().find(|e| {
        let lower = e.path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);
        name.starts_with("initrd") || name.starts_with("initramfs")
    });

    Some(SyslinuxBootEntry {
        label: "linux".into(),
        kernel_path: kernel.path.clone(),
        initrd_path: initrd.map(|e| e.path.clone()),
        cmdline: String::new(),
    })
}

/// Builds the 512-byte `BGLINUX.CFG` binary descriptor consumed by `BGLINUX.SYS`.
pub fn build_bglinux_cfg(
    has_initrd: bool,
    cmdline: &str,
    initrd_load_addr: u32,
) -> [u8; 512] {
    let mut cfg = [0u8; 512];
    cfg[0..4].copy_from_slice(b"BGLX");
    cfg[4..15].copy_from_slice(b"BGLKERN BIN");
    if has_initrd {
        cfg[15..26].copy_from_slice(b"BGLINIT IMG");
    } else {
        cfg[15..26].copy_from_slice(b"           ");
    }
    cfg[26..30].copy_from_slice(&initrd_load_addr.to_le_bytes());
    let cmd_bytes = cmdline.as_bytes();
    let copy_len = cmd_bytes.len().min(479);
    cfg[32..32 + copy_len].copy_from_slice(&cmd_bytes[..copy_len]);
    cfg[32 + copy_len] = 0;
    cfg
}

/// Stages `BGLINUX.SYS`, `BGLINUX.CFG`, `BGLKERN.BIN`, and optional `BGLINIT.IMG` at the
/// FAT32 root so Beagle's Stage-2 Legacy BIOS VBR boots non-hybrid Linux ISOs directly in pure x86.
///
/// Returns `(extra_bytes_written, expected_files_for_verify)`.
pub fn stage_non_hybrid_linux_bios<T: Read + Write + Seek>(
    archive: &IsoArchive,
    entries: &[ArchiveEntry],
    entry: &SyslinuxBootEntry,
    fs: &FileSystem<T>,
    cancel: &CancelToken,
) -> Result<(u64, Vec<ExpectedFatFile>)> {
    let mut written: u64 = 0;
    let mut verified = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];

    // 1. Copy Linux kernel to root `BGLKERN.BIN`
    cancel.check()?;
    let kern_entry = entries
        .iter()
        .find(|e| e.path.eq_ignore_ascii_case(&entry.kernel_path))
        .ok_or_else(|| {
            crate::BeagleError::ArchiveError(format!(
                "Linux kernel '{}' missing from ISO",
                entry.kernel_path
            ))
        })?;
    {
        let mut r = archive.open_entry_reader(&kern_entry.path)?;
        let mut out = create_fat_file(fs, "BGLKERN.BIN")?;
        let (sz, hash) = copy_and_hash(&mut r, &mut out, &mut buf)?;
        out.flush()?;
        written += sz;
        verified.push(ExpectedFatFile {
            path: "BGLKERN.BIN".into(),
            size: sz,
            check: ExpectedFileCheck::FullSha256(hash),
        });
    }

    // 2. Copy optional initrd to root `BGLINIT.IMG`
    let mut has_initrd = false;
    if let Some(ref initrd_path) = entry.initrd_path
        && let Some(initrd_entry) = entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case(initrd_path))
    {
        cancel.check()?;
        let mut r = archive.open_entry_reader(&initrd_entry.path)?;
        let mut out = create_fat_file(fs, "BGLINIT.IMG")?;
        let (sz, hash) = copy_and_hash(&mut r, &mut out, &mut buf)?;
        out.flush()?;
        written += sz;
        has_initrd = true;
        verified.push(ExpectedFatFile {
            path: "BGLINIT.IMG".into(),
            size: sz,
            check: ExpectedFileCheck::FullSha256(hash),
        });
    }

    // 3. Write `BGLINUX.CFG` (512 bytes)
    cancel.check()?;
    let cfg = build_bglinux_cfg(has_initrd, &entry.cmdline, DEFAULT_INITRD_LOAD_ADDR);
    {
        let mut out = create_fat_file(fs, "BGLINUX.CFG")?;
        out.write_all(&cfg)?;
        out.flush()?;
        written += cfg.len() as u64;
        verified.push(ExpectedFatFile {
            path: "BGLINUX.CFG".into(),
            size: cfg.len() as u64,
            check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(cfg))),
        });
    }

    // 4. Write `BGLINUX.SYS` (pure-x86 Linux bzImage bootloader)
    cancel.check()?;
    {
        let mut out = create_fat_file(fs, "BGLINUX.SYS")?;
        out.write_all(BGLINUX_LOADER_BIN)?;
        out.flush()?;
        written += BGLINUX_LOADER_BIN.len() as u64;
        verified.push(ExpectedFatFile {
            path: "BGLINUX.SYS".into(),
            size: BGLINUX_LOADER_BIN.len() as u64,
            check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(
                BGLINUX_LOADER_BIN,
            ))),
        });
    }

    Ok((written, verified))
}

fn copy_and_hash<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok((total, format_sha256_hex(&hasher.finalize())))
}
