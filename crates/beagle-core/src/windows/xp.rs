use crate::Result;
use crate::flash::verify::{ExpectedFatFile, ExpectedFileCheck, format_sha256_hex};
use crate::image::{ArchiveEntry, ArchiveEntryKind, IsoArchive};
use crate::partition::PartitionLayout;
use crate::partition::fat32::create_fat_file;
use crate::progress::CancelToken;
use fatfs::FileSystem;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, Write};

/// Stages Windows XP / Server 2003 Legacy BIOS USB boot files (`NTLDR`, `NTDETECT.COM`,
/// `BOOTFONT.BIN`, hardened `TXTSETUP.SIF`, `\$WIN_NT$.~BT\migrate.inf`, and `\$WIN_NT$.~BT\`)
/// onto the target FAT32 volume.
///
/// When `SETUPLDR.BIN` (chainloaded as `NTLDR`) boots from a USB hard disk (drive `0x80`)
/// instead of an El Torito CD-ROM, it loads text-mode boot files from `\$WIN_NT$.~BT\`.
/// Writing `migrate.inf` pins the USB partition to drive letter `U:` so the internal HDD
/// keeps `C:`, and adding USB host-controller / storage drivers to `[BootBusExtenders.Load]`
/// prevents `STOP 0x7B` (`INACCESSIBLE_BOOT_DEVICE`) on USB-HDD boot.
///
/// Returns `(extra_bytes_written, staged_file_digests)`.
pub fn stage_windows_xp_usb_boot<T: Read + Write + Seek>(
    archive: &IsoArchive,
    entries: &[ArchiveEntry],
    layout: &PartitionLayout,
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
        if !already && let Ok(mut reader) = archive.open_entry_reader(src) {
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

    // 2.5 Write `$WIN_NT$.~BT/migrate.inf` pinning the USB partition's MBR signature + offset
    //     to drive letter `U:` so Windows XP installs onto the internal hard drive as `C:`.
    if let Some(disk_sig) = layout.mbr_disk_signature {
        cancel.check()?;
        let migrate = generate_migrate_inf(disk_sig, layout.byte_offset, 'U');
        let migrate_bytes = migrate.as_bytes();
        let hash = format_sha256_hex(&Sha256::digest(migrate_bytes));
        let mut out = create_fat_file(fs, "$WIN_NT$.~BT/migrate.inf")?;
        out.write_all(migrate_bytes)?;
        out.flush()?;
        bytes_written += migrate_bytes.len() as u64;
        verified_files.push(ExpectedFatFile {
            path: "$WIN_NT$.~BT/migrate.inf".to_string(),
            size: migrate_bytes.len() as u64,
            check: ExpectedFileCheck::FullSha256(hash),
        });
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
    ) || lower_name.starts_with("hal")
        && (lower_name.ends_with(".dl_") || lower_name.ends_with(".dll"))
        || lower_name.ends_with(".sy_")
        || lower_name.ends_with(".sys")
        || lower_name.ends_with(".nl_")
        || lower_name.ends_with(".nls")
        || lower_name.ends_with(".fo_")
        || lower_name.ends_with(".fon")
}

/// Generates a Windows XP `migrate.inf` mapping the USB partition's 12-byte MBR MountedDevices
/// key (`disk_signature[0..4] || partition_byte_offset_le[0..8]`) to `drive_letter` (e.g. `'U'`),
/// preventing Windows XP Setup from claiming `C:` for the USB installation drive.
pub fn generate_migrate_inf(
    mbr_disk_signature: [u8; 4],
    partition_byte_offset: u64,
    drive_letter: char,
) -> String {
    let letter = drive_letter.to_ascii_uppercase();
    let mut key = [0u8; 12];
    key[0..4].copy_from_slice(&mbr_disk_signature);
    key[4..12].copy_from_slice(&partition_byte_offset.to_le_bytes());

    let hex_bytes = key
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(",");

    format!(
        "[Version]\r\n\
         Signature = \"$Windows NT$\"\r\n\
         \r\n\
         [Addreg]\r\n\
         HKLM,\"SYSTEM\\MountedDevices\",\"\\DosDevices\\{letter}:\",0x00030001,{hex_bytes}\r\n"
    )
}

/// Ensures `[SetupData]` in `TXTSETUP.SIF` specifies `BootPath = \$WIN_NT$.~BT\` and
/// `SetupSourcePath = "\"` for USB-HDD booting, and adds USB boot-start drivers
/// (`usbehci`, `usbohci`, `usbuhci`, `usbhub`, `usbstor`) to `[BootBusExtenders.Load]`
/// and `[BootBusExtenders]` to prevent `STOP 0x7B` across diverse USB host controllers.
pub fn patch_txtsetup_sif(raw: &[u8]) -> Vec<u8> {
    const USB_BOOT_LOAD_ENTRIES: &[(&str, &str)] = &[
        ("usbehci", "usbehci = usbehci.sys"),
        ("usbohci", "usbohci = usbohci.sys"),
        ("usbuhci", "usbuhci = usbuhci.sys"),
        ("usbhub", "usbhub = usbhub.sys"),
        ("usbstor", "usbstor = usbstor.sys"),
    ];
    const USB_BOOT_DESC_ENTRIES: &[(&str, &str)] = &[
        (
            "usbehci",
            "usbehci = \"Enhanced Host Controller\",files.usbehci,usbehci",
        ),
        (
            "usbohci",
            "usbohci = \"Open Host Controller\",files.usbohci,usbohci",
        ),
        (
            "usbuhci",
            "usbuhci = \"Universal Host Controller\",files.usbuhci,usbuhci",
        ),
        (
            "usbhub",
            "usbhub = \"Generic USB Hub Driver\",files.usbhub,usbhub",
        ),
        (
            "usbstor",
            "usbstor = \"USB Storage Class Driver\",files.usbstor,usbstor",
        ),
    ];

    // TXTSETUP.SIF is single-byte Windows-1252 / Latin-1 text with CRLF line endings.
    let text: String = raw.iter().map(|&b| b as char).collect();
    let mut out = String::with_capacity(text.len() + 512);

    #[derive(PartialEq, Eq)]
    enum Section {
        Other,
        SetupData,
        BootBusExtendersLoad,
        BootBusExtenders,
    }

    let mut section = Section::Other;
    let mut wrote_boot_path = false;
    let mut seen_load = [false; 5];
    let mut seen_desc = [false; 5];

    let flush_section = |sec: &Section,
                         out: &mut String,
                         wrote_boot_path: &mut bool,
                         seen_load: &[bool; 5],
                         seen_desc: &[bool; 5]| {
        match sec {
            Section::SetupData => {
                if !*wrote_boot_path {
                    out.push_str("BootPath = \\$WIN_NT$.~BT\\\r\n");
                    *wrote_boot_path = true;
                }
            }
            Section::BootBusExtendersLoad => {
                for (i, &(_, entry)) in USB_BOOT_LOAD_ENTRIES.iter().enumerate() {
                    if !seen_load[i] {
                        out.push_str(entry);
                        out.push_str("\r\n");
                    }
                }
            }
            Section::BootBusExtenders => {
                for (i, &(_, entry)) in USB_BOOT_DESC_ENTRIES.iter().enumerate() {
                    if !seen_desc[i] {
                        out.push_str(entry);
                        out.push_str("\r\n");
                    }
                }
            }
            Section::Other => {}
        }
    };

    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            flush_section(
                &section,
                &mut out,
                &mut wrote_boot_path,
                &seen_load,
                &seen_desc,
            );
            section = if trimmed.eq_ignore_ascii_case("[SetupData]") {
                Section::SetupData
            } else if trimmed.eq_ignore_ascii_case("[BootBusExtenders.Load]") {
                Section::BootBusExtendersLoad
            } else if trimmed.eq_ignore_ascii_case("[BootBusExtenders]") {
                Section::BootBusExtenders
            } else {
                Section::Other
            };
            out.push_str(line);
            continue;
        }

        match section {
            Section::SetupData => {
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
            Section::BootBusExtendersLoad => {
                if let Some((key, _)) = trimmed.split_once('=') {
                    let k = key.trim().to_ascii_lowercase();
                    for (i, &(name, _)) in USB_BOOT_LOAD_ENTRIES.iter().enumerate() {
                        if k == name {
                            seen_load[i] = true;
                        }
                    }
                }
            }
            Section::BootBusExtenders => {
                if let Some((key, _)) = trimmed.split_once('=') {
                    let k = key.trim().to_ascii_lowercase();
                    for (i, &(name, _)) in USB_BOOT_DESC_ENTRIES.iter().enumerate() {
                        if k == name {
                            seen_desc[i] = true;
                        }
                    }
                }
            }
            Section::Other => {}
        }
        out.push_str(line);
    }

    flush_section(
        &section,
        &mut out,
        &mut wrote_boot_path,
        &seen_load,
        &seen_desc,
    );

    out.chars().map(|c| c as u8).collect()
}
