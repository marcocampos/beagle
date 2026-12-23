use crate::flash::verify::{ExpectedFatFile, ExpectedFileCheck, format_sha256_hex};
use crate::image::{ArchiveEntry, ArchiveEntryKind, IsoArchive};
use crate::partition::fat32::create_fat_file;
use crate::progress::CancelToken;
use crate::Result;
use fatfs::FileSystem;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, Write};

/// Stages Windows XP / Server 2003 Legacy BIOS USB boot files (`NTLDR`, `NTDETECT.COM`,
/// `BOOTFONT.BIN`, `TXTSETUP.SIF`, and `\$WIN_NT$.~BT\`) onto the target FAT32 volume.
///
/// When `SETUPLDR.BIN` (chainloaded as `NTLDR`) boots from a USB hard disk (drive `0x80`)
/// instead of an El Torito CD-ROM, it loads text-mode boot files from `\$WIN_NT$.~BT\`.
/// Returns `(extra_bytes_written, staged_file_digests)`.
pub fn stage_windows_xp_usb_boot<T: Read + Write + Seek>(
    archive: &IsoArchive,
    entries: &[ArchiveEntry],
    fs: &FileSystem<T>,
    cancel: &CancelToken,
) -> Result<(u64, Vec<ExpectedFatFile>)> {
    let mut bytes_written: u64 = 0;
    let mut verified_files = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];

    // 1. Stage root loader files (`NTLDR`, `NTDETECT.COM`, `BOOTFONT.BIN`)
    let root_copies: &[(&str, &str)] = &[
        ("i386/setupldr.bin", "NTLDR"),
        ("i386/ntdetect.com", "NTDETECT.COM"),
        ("i386/bootfont.bin", "BOOTFONT.BIN"),
    ];
    for &(src, dest) in root_copies {
        cancel.check()?;
        let already = entries.iter().any(|e| e.path.eq_ignore_ascii_case(dest));
        if !already
            && let Ok(mut reader) = archive.open_entry_reader(src)
        {
            let mut out = create_fat_file(fs, dest)?;
            let (copied, hash) = copy_and_hash(&mut reader, &mut out, &mut buf)?;
            out.flush()?;
            bytes_written += copied;
            verified_files.push(ExpectedFatFile {
                path: dest.to_string(),
                size: copied,
                check: ExpectedFileCheck::FullSha256(hash),
            });
        }
    }

    // 2. Patch `I386/TXTSETUP.SIF` so Setup finds boot files in `\$WIN_NT$.~BT\` and
    //    installation files at `\I386\` (SetupSourcePath = "\"), and write to BOTH root
    //    `TXTSETUP.SIF` and `$WIN_NT$.~BT/TXTSETUP.SIF`.
    if let Ok(mut reader) = archive.open_entry_reader("i386/txtsetup.sif") {
        let mut raw = Vec::new();
        reader.read_to_end(&mut raw)?;
        let patched = patch_txtsetup_sif(&raw);
        let hash = format_sha256_hex(&Sha256::digest(&patched));

        for dest in ["TXTSETUP.SIF", "$WIN_NT$.~BT/TXTSETUP.SIF"] {
            cancel.check()?;
            let mut out = create_fat_file(fs, dest)?;
            out.write_all(&patched)?;
            out.flush()?;
            bytes_written += patched.len() as u64;
            verified_files.push(ExpectedFatFile {
                path: dest.to_string(),
                size: patched.len() as u64,
                check: ExpectedFileCheck::FullSha256(hash.clone()),
            });
        }
    }

    // 3. Stage text-mode boot files from `I386/` into `$WIN_NT$.~BT/`
    for entry in entries.iter().filter(|e| e.kind == ArchiveEntryKind::File) {
        cancel.check()?;
        let lower = entry.path.to_ascii_lowercase();
        let Some(rel_in_i386) = lower.strip_prefix("i386/") else {
            continue;
        };
        if rel_in_i386 == "txtsetup.sif" {
            continue; // Already wrote patched version
        }

        let should_stage = if let Some(sub) = rel_in_i386.strip_prefix("system32/") {
            !sub.contains('/')
        } else if !rel_in_i386.contains('/') {
            is_xp_boot_phase_file(rel_in_i386)
        } else {
            false
        };

        if !should_stage {
            continue;
        }

        // Preserve original relative casing after "I386/"
        let orig_rel = &entry.path[5..];
        let dest = format!("$WIN_NT$.~BT/{orig_rel}");
        if let Ok(mut reader) = archive.open_entry_reader(&entry.path) {
            let mut out = create_fat_file(fs, &dest)?;
            let (copied, hash) = copy_and_hash(&mut reader, &mut out, &mut buf)?;
            out.flush()?;
            bytes_written += copied;
            verified_files.push(ExpectedFatFile {
                path: dest,
                size: copied,
                check: ExpectedFileCheck::FullSha256(hash),
            });
        }
    }

    Ok((bytes_written, verified_files))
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

fn is_xp_boot_phase_file(lower_name: &str) -> bool {
    // Core boot metadata, kernel, HALs, fonts, codepages, and all boot-start drivers (*.sy_ / *.sys)
    matches!(
        lower_name,
        "biosinfo.inf"
            | "setupreg.hiv"
            | "ntdetect.com"
            | "bootfont.bin"
            | "bootvid.dl_"
            | "bootvid.dll"
            | "kdcom.dl_"
            | "kdcom.dll"
            | "kd1394.dl_"
            | "kd1394.dll"
            | "ntoskrnl.ex_"
            | "ntoskrnl.exe"
            | "ntkrnlmp.ex_"
            | "ntkrnlmp.exe"
            | "ntkrnlpa.ex_"
            | "ntkrpamp.ex_"
            | "spcmdcon.sys"
            | "winnt.sif"
    ) || lower_name.starts_with("hal") && (lower_name.ends_with(".dl_") || lower_name.ends_with(".dll"))
        || lower_name.ends_with(".sy_")
        || lower_name.ends_with(".sys")
        || lower_name.ends_with(".nl_")
        || lower_name.ends_with(".nls")
        || lower_name.ends_with(".fo_")
        || lower_name.ends_with(".fon")
}

/// Ensures `[SetupData]` in `TXTSETUP.SIF` specifies `BootPath = \$WIN_NT$.~BT\`
/// and `SetupSourcePath = "\"` for USB-HDD booting.
pub fn patch_txtsetup_sif(raw: &[u8]) -> Vec<u8> {
    // TXTSETUP.SIF is single-byte Windows-1252 / Latin-1 text with CRLF line endings.
    let text: String = raw.iter().map(|&b| b as char).collect();
    let mut out = String::with_capacity(text.len() + 128);
    let mut in_setup_data = false;
    let mut wrote_boot_path = false;

    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_setup_data && !wrote_boot_path {
                out.push_str("BootPath = \\$WIN_NT$.~BT\\\r\n");
                wrote_boot_path = true;
            }
            in_setup_data = trimmed.eq_ignore_ascii_case("[SetupData]");
            out.push_str(line);
            continue;
        }

        if in_setup_data {
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("bootpath") && lower.contains('=') {
                out.push_str("BootPath = \\$WIN_NT$.~BT\\\r\n");
                wrote_boot_path = true;
                continue;
            }
            if lower.starts_with("setupsourcepath") && lower.contains('=') {
                out.push_str("SetupSourcePath = \"\\\"\r\n");
                continue;
            }
        }
        out.push_str(line);
    }

    if in_setup_data && !wrote_boot_path {
        out.push_str("BootPath = \\$WIN_NT$.~BT\\\r\n");
    }

    out.chars().map(|c| c as u8).collect()
}
