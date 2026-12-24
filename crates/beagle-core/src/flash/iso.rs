use super::verify::{
    ExpectedFatFile, ExpectedFileCheck, format_sha256_hex, verify_exfat_files, verify_fat32_files,
};
use super::{FlashMode, FlashOptions, FlashReport, TargetSystem};
use crate::device::{BlockDevice, DeviceBackend};
use crate::fd_broker::{open_read, read_file_bytes};
use crate::image::inspect::FAT32_MAX_FILE_SIZE;
use crate::image::{
    ArchiveEntry, ArchiveEntryKind, CompressionFormat, ImageInfo, ImageKind, IsoArchive,
    RecommendedFlashMode,
};
use crate::linux_boot::{discover_linux_boot_entry, stage_non_hybrid_linux_bios};
use crate::partition::exfat::ExFatBuilder;
use crate::partition::fat32::{
    create_fat_file, ensure_dir_all, format_and_open_fat32, format_and_populate_uefi_esp,
};
use crate::partition::{
    BiosBootTarget, IsoFilesystem, PartitionScheme, UEFI_EXFAT_BOOTAA64_EFI,
    UEFI_EXFAT_BOOTX64_EFI, create_dual_exfat_uefi_partitions, create_single_partition,
    install_fat32_bios_vbr,
};
use crate::progress::{CancelToken, FlashStage, ProgressEvent, ProgressReporter};
use crate::windows::{extract_file_from_wim, split_wim, stage_windows_xp_usb_boot};
use crate::{BeagleError, Result};
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read, Write};
use std::time::{Duration, Instant};

const COPY_BUF_SIZE: usize = 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Partitions the USB drive (GPT or MBR), formats FAT32 directly on the raw block device,
/// extracts all ISO9660/UDF files, and automatically splits any `.wim` exceeding the threshold into `.swm` parts.
pub fn flash_iso(
    backend: &dyn DeviceBackend,
    device: &BlockDevice,
    image: &ImageInfo,
    options: &FlashOptions,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<FlashReport> {
    if image.compression != CompressionFormat::None {
        return Err(BeagleError::InvalidImage {
            path: image.path.clone(),
            reason: "ISO extraction mode requires an uncompressed .iso file".into(),
        });
    }
    options.windows_unattend.validate()?;

    let archive = IsoArchive::open(&image.path)?;
    let entries = archive.list_entries()?;

    let volume_label = options
        .volume_label
        .as_deref()
        .or(image.volume_label.as_deref())
        .or(archive.volume_label())
        .unwrap_or("BEAGLE_USB")
        .to_string();

    let total_file_bytes: u64 = entries
        .iter()
        .filter(|e| e.kind == ArchiveEntryKind::File)
        .map(|e| e.size)
        .sum();
    let total_files = entries
        .iter()
        .filter(|e| e.kind == ArchiveEntryKind::File)
        .count();

    if total_file_bytes > device.size_bytes {
        return Err(BeagleError::ImageTooLarge {
            device: device.device_path.display().to_string(),
            image_bytes: total_file_bytes,
            device_bytes: device.size_bytes,
        });
    }

    let has_bootmgr = entries
        .iter()
        .any(|e| e.path.eq_ignore_ascii_case("bootmgr"));
    let has_xp_setupldr = entries
        .iter()
        .any(|e| e.path.eq_ignore_ascii_case("i386/setupldr.bin"));
    let has_uefi_bootx64 = entries
        .iter()
        .any(|e| e.path.eq_ignore_ascii_case("efi/boot/bootx64.efi"));
    let linux_boot_entry = if !has_bootmgr && !has_xp_setupldr {
        discover_linux_boot_entry(&archive, &entries)
    } else {
        None
    };

    // Resolve effective partition scheme & Legacy BIOS VBR target
    let effective_scheme = match (options.partition_scheme, options.target_system) {
        (Some(explicit), _) => explicit,
        (None, TargetSystem::Uefi) => PartitionScheme::Gpt,
        (None, TargetSystem::Bios) => PartitionScheme::Mbr,
        (None, TargetSystem::Auto) => match image.kind {
            ImageKind::WindowsXpIso => PartitionScheme::Mbr,
            ImageKind::WindowsIso
                if image.recommended_mode == RecommendedFlashMode::WindowsBios =>
            {
                PartitionScheme::Mbr
            }
            _ if linux_boot_entry.is_some() && !has_uefi_bootx64 => PartitionScheme::Mbr,
            _ => PartitionScheme::Gpt,
        },
    };

    let bios_boot_target = if effective_scheme == PartitionScheme::Mbr
        && options.target_system != TargetSystem::Uefi
    {
        if has_bootmgr {
            BiosBootTarget::WindowsBootmgr
        } else if has_xp_setupldr {
            BiosBootTarget::WindowsNtldr
        } else if linux_boot_entry.is_some() {
            BiosBootTarget::LinuxBzImage
        } else {
            BiosBootTarget::None
        }
    } else {
        BiosBootTarget::None
    };

    let has_non_splittable_oversize = entries.iter().any(|e| {
        e.kind == ArchiveEntryKind::File
            && e.size > FAT32_MAX_FILE_SIZE
            && !e.path.to_ascii_lowercase().ends_with(".wim")
    });

    let effective_fs = match options.iso_filesystem {
        IsoFilesystem::Exfat => IsoFilesystem::Exfat,
        IsoFilesystem::Fat32 => IsoFilesystem::Fat32,
        IsoFilesystem::Auto => {
            if has_non_splittable_oversize {
                progress.on_event(ProgressEvent::Warning {
                    message: "ISO contains a >4 GiB non-WIM file (e.g. .esd); automatically using exFAT + UEFI ESP dual-partition mode".into(),
                });
                IsoFilesystem::Exfat
            } else {
                IsoFilesystem::Fat32
            }
        }
    };

    let mut driver_files: Vec<(String, std::path::PathBuf)> = Vec::new();
    if !options.win_driver_dirs.is_empty() {
        driver_files = collect_driver_files(&options.win_driver_dirs)?;
    }

    if effective_fs == IsoFilesystem::Exfat {
        if options.target_system == TargetSystem::Bios || image.kind == ImageKind::WindowsXpIso {
            return Err(BeagleError::FilesystemError(
                "exFAT + UEFI ESP mode targets UEFI systems; use --fs fat32 for Legacy BIOS / Windows XP".into(),
            ));
        }
        return flash_iso_exfat(
            backend,
            device,
            image,
            &archive,
            &entries,
            &volume_label,
            total_file_bytes,
            total_files,
            effective_scheme,
            options,
            progress,
            cancel,
        );
    }

    let mut handle = backend.open_rw(device)?;

    // 1. Write partition table (GPT or MBR; MBR automatically embeds Stage-0 Legacy BIOS bootcode)
    cancel.check()?;
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Partitioning,
        message: format!(
            "Creating {:?} partition table on {}",
            effective_scheme,
            device.device_path.display()
        ),
    });
    let layout = create_single_partition(&mut *handle, effective_scheme, &volume_label)?;

    // 2. Format FAT32 directly onto the partition
    cancel.check()?;
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Formatting,
        message: format!("Formatting FAT32 volume '{volume_label}'"),
    });
    let fs = format_and_open_fat32(&mut *handle, &layout, &volume_label)?;

    // 3. Extract directories & files
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Extracting,
        message: format!("Extracting {total_files} files from ISO"),
    });

    for entry in entries
        .iter()
        .filter(|e| e.kind == ArchiveEntryKind::Directory)
    {
        cancel.check()?;
        ensure_dir_all(&fs, &entry.path)?;
    }

    let split_limit = options.wim_split_bytes.min(FAT32_MAX_FILE_SIZE);
    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
    let mut bytes_written: u64 = 0;
    let mut files_done: usize = 0;
    let mut wim_parts_created: Option<usize> = None;
    let mut expected_files: Vec<ExpectedFatFile> = Vec::with_capacity(total_files + 8);

    let extract_start = Instant::now();
    let mut last_report = Instant::now();

    for entry in entries.iter().filter(|e| e.kind == ArchiveEntryKind::File) {
        cancel.check()?;

        files_done += 1;
        progress.on_event(ProgressEvent::FileProgress {
            path: entry.path.clone(),
            files_done,
            files_total: total_files,
        });

        let is_wim = entry.path.to_ascii_lowercase().ends_with(".wim");
        if entry.size > split_limit && is_wim {
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::SplittingWim,
                message: format!(
                    "Splitting {} ({} bytes) into .swm parts for FAT32",
                    entry.path, entry.size
                ),
            });

            let (parent_dir, file_name) = match entry.path.rsplit_once('/') {
                Some((dir, name)) => (dir, name),
                None => ("", entry.path.as_str()),
            };
            let stem = file_name
                .strip_suffix(".wim")
                .or_else(|| file_name.strip_suffix(".WIM"))
                .unwrap_or(file_name);

            let mut wim_reader =
                BufReader::with_capacity(4 * 1024 * 1024, archive.open_entry_reader(&entry.path)?);
            let split_res = split_wim(
                &mut wim_reader,
                stem,
                split_limit,
                cancel,
                |_part_num, swm_filename| {
                    let rel_path = if parent_dir.is_empty() {
                        swm_filename.to_string()
                    } else {
                        format!("{parent_dir}/{swm_filename}")
                    };
                    create_fat_file(&fs, &rel_path)
                },
                |delta| {
                    bytes_written += delta;
                    if last_report.elapsed() >= PROGRESS_INTERVAL {
                        let secs = extract_start.elapsed().as_secs_f64().max(0.001);
                        progress.on_event(ProgressEvent::BytesProgress {
                            stage: FlashStage::SplittingWim,
                            bytes_done: bytes_written,
                            bytes_total: Some(total_file_bytes),
                            bytes_per_sec: bytes_written as f64 / secs,
                        });
                        last_report = Instant::now();
                    }
                },
            )?;

            if options.verify {
                for digest in &split_res.part_digests {
                    let rel_path = if parent_dir.is_empty() {
                        digest.filename.clone()
                    } else {
                        format!("{parent_dir}/{}", digest.filename)
                    };
                    expected_files.push(ExpectedFatFile {
                        path: rel_path,
                        size: digest.total_bytes,
                        check: ExpectedFileCheck::SplitWim {
                            header: Box::new(digest.header),
                            body_sha256: digest.body_sha256.clone(),
                        },
                    });
                }
            }

            wim_parts_created = Some(split_res.part_names.len());
            progress.on_event(ProgressEvent::StageChanged {
                stage: FlashStage::Extracting,
                message: format!(
                    "Split {} into {} .swm parts; continuing extraction",
                    entry.path,
                    split_res.part_names.len()
                ),
            });
            continue;
        }

        if entry.size > FAT32_MAX_FILE_SIZE {
            return Err(BeagleError::FilesystemError(format!(
                "file '{}' ({} bytes) exceeds FAT32's 4 GiB limit and is not a splittable .wim",
                entry.path, entry.size
            )));
        }

        let mut reader = archive.open_entry_reader(&entry.path)?;
        let mut out_file = create_fat_file(&fs, &entry.path)?;
        let mut file_hasher = options.verify.then(Sha256::new);
        let mut file_written: u64 = 0;

        loop {
            cancel.check()?;
            let n = reader.read(&mut copy_buf)?;
            if n == 0 {
                break;
            }
            if let Some(ref mut h) = file_hasher {
                h.update(&copy_buf[..n]);
            }
            out_file.write_all(&copy_buf[..n])?;
            file_written += n as u64;
            bytes_written += n as u64;

            if last_report.elapsed() >= PROGRESS_INTERVAL {
                let secs = extract_start.elapsed().as_secs_f64().max(0.001);
                progress.on_event(ProgressEvent::BytesProgress {
                    stage: FlashStage::Extracting,
                    bytes_done: bytes_written,
                    bytes_total: Some(total_file_bytes),
                    bytes_per_sec: bytes_written as f64 / secs,
                });
                last_report = Instant::now();
            }
        }
        out_file.flush()?;

        if let Some(h) = file_hasher {
            expected_files.push(ExpectedFatFile {
                path: entry.path.clone(),
                size: file_written,
                check: ExpectedFileCheck::FullSha256(format_sha256_hex(&h.finalize())),
            });
        }
    }

    let secs = extract_start.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Extracting,
        bytes_done: bytes_written,
        bytes_total: Some(total_file_bytes.max(bytes_written)),
        bytes_per_sec: bytes_written as f64 / secs,
    });

    // Windows 7 x64 UEFI compatibility fix:
    // Official Windows 7 x64 ISOs omit `efi/boot/bootx64.efi` from the ISO root.
    // Extract the genuine UEFI PE application (`subsystem = 10`, `bootmgfw.efi`) directly
    // from `sources/install.wim` (or `sources/boot.wim`) in pure Rust.
    let has_efi_bootx64 = entries
        .iter()
        .any(|e| e.path.eq_ignore_ascii_case("efi/boot/bootx64.efi"));
    if !has_efi_bootx64 && image.kind == ImageKind::WindowsIso {
        let mut extracted_efi: Option<(&str, Vec<u8>)> = None;
        let mut last_err: Option<String> = None;
        for &wim_path in &["sources/install.wim", "sources/boot.wim"] {
            if entries
                .iter()
                .any(|e| e.path.eq_ignore_ascii_case(wim_path))
            {
                match archive.open_entry_reader(wim_path).and_then(|mut r| {
                    extract_file_from_wim(&mut r, 1, "Windows/Boot/EFI/bootmgfw.efi")
                }) {
                    Ok(efi_bytes) if is_valid_uefi_app_pe(&efi_bytes) => {
                        extracted_efi = Some((wim_path, efi_bytes));
                        break;
                    }
                    Ok(efi_bytes) => {
                        last_err = Some(format!(
                            "{wim_path}: extracted {} bytes but PE subsystem != 10",
                            efi_bytes.len()
                        ));
                    }
                    Err(e) => {
                        last_err = Some(format!("{wim_path}: {e}"));
                    }
                }
            }
        }

        if let Some((src_wim, efi_bytes)) = extracted_efi {
            let mut out_file = create_fat_file(&fs, "efi/boot/bootx64.efi")?;
            out_file.write_all(&efi_bytes)?;
            out_file.flush()?;
            bytes_written += efi_bytes.len() as u64;
            if options.verify {
                expected_files.push(ExpectedFatFile {
                    path: "efi/boot/bootx64.efi".into(),
                    size: efi_bytes.len() as u64,
                    check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(
                        &efi_bytes,
                    ))),
                });
            }
            progress.on_event(ProgressEvent::Warning {
                message: format!(
                    "Extracted authentic Windows UEFI bootloader efi/boot/bootx64.efi ({} bytes) from {src_wim}",
                    efi_bytes.len()
                ),
            });
        } else if bios_boot_target == BiosBootTarget::None {
            let detail = last_err.unwrap_or_else(|| "no WIM found".into());
            progress.on_event(ProgressEvent::Warning {
                message: format!(
                    "ISO omits efi/boot/bootx64.efi and bootmgfw.efi could not be extracted ({detail}); use --bios on Legacy BIOS/CSM systems."
                ),
            });
        }
    }

    // Windows Vista SP1/SP2 x64 UEFI compatibility: synthesize `efi/microsoft/boot/bcd` from
    // `boot/bcd` when missing so UEFI bootmgfw.efi can locate the BCD store.
    if image.kind == ImageKind::WindowsIso
        && !entries
            .iter()
            .any(|e| e.path.eq_ignore_ascii_case("efi/microsoft/boot/bcd"))
        && let Some(bcd_entry) = entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case("boot/bcd"))
        && let Ok(mut bcd_reader) = archive.open_entry_reader(&bcd_entry.path)
    {
        let mut bcd_bytes = Vec::new();
        if bcd_reader.read_to_end(&mut bcd_bytes).is_ok() && !bcd_bytes.is_empty() {
            let mut out_file = create_fat_file(&fs, "efi/microsoft/boot/bcd")?;
            out_file.write_all(&bcd_bytes)?;
            out_file.flush()?;
            bytes_written += bcd_bytes.len() as u64;
            if options.verify {
                expected_files.push(ExpectedFatFile {
                    path: "efi/microsoft/boot/bcd".into(),
                    size: bcd_bytes.len() as u64,
                    check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(
                        &bcd_bytes,
                    ))),
                });
            }
            progress.on_event(ProgressEvent::Warning {
                message: format!(
                    "Copied boot/bcd -> efi/microsoft/boot/bcd ({} bytes) for Windows Vista/7 UEFI compatibility",
                    bcd_bytes.len()
                ),
            });
        }
    }

    // Windows 10/11 unattended & OOBE bypasses (`autounattend.xml`)
    if image.kind == ImageKind::WindowsIso && options.windows_unattend.is_enabled() {
        let arch = if entries
            .iter()
            .any(|e| e.path.eq_ignore_ascii_case("efi/boot/bootaa64.efi"))
        {
            "arm64"
        } else {
            "amd64"
        };
        if let Some(xml) = options.windows_unattend.generate_xml(arch)? {
            let xml_bytes = xml.as_bytes();
            let mut out_file = create_fat_file(&fs, "autounattend.xml")?;
            out_file.write_all(xml_bytes)?;
            out_file.flush()?;
            bytes_written += xml_bytes.len() as u64;
            if options.verify {
                expected_files.push(ExpectedFatFile {
                    path: "autounattend.xml".into(),
                    size: xml_bytes.len() as u64,
                    check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(
                        xml_bytes,
                    ))),
                });
            }
            progress.on_event(ProgressEvent::Warning {
                message: format!(
                    "Generated autounattend.xml ({arch}, {} bytes) at volume root",
                    xml_bytes.len()
                ),
            });
        }
    }

    // Inject Windows storage/Wi-Fi/NIC drivers into `$WinPEDriver$` (auto-loaded by Windows Setup)
    if !driver_files.is_empty() {
        let mut drv_bytes: u64 = 0;
        for (rel_dest, host_src) in &driver_files {
            cancel.check()?;
            let mut src = open_read(host_src)?;
            let mut dst = create_fat_file(&fs, rel_dest)?;
            let mut h = options.verify.then(Sha256::new);
            let mut fsize: u64 = 0;
            loop {
                let n = src.read(&mut copy_buf)?;
                if n == 0 {
                    break;
                }
                dst.write_all(&copy_buf[..n])?;
                if let Some(ref mut hasher) = h {
                    hasher.update(&copy_buf[..n]);
                }
                fsize += n as u64;
                drv_bytes += n as u64;
            }
            dst.flush()?;
            if let Some(hasher) = h {
                expected_files.push(ExpectedFatFile {
                    path: rel_dest.clone(),
                    size: fsize,
                    check: ExpectedFileCheck::FullSha256(format_sha256_hex(&hasher.finalize())),
                });
            }
        }
        bytes_written += drv_bytes;
        progress.on_event(ProgressEvent::Warning {
            message: format!(
                "Injected {} driver file(s) ({} bytes) into $WinPEDriver$",
                driver_files.len(),
                drv_bytes
            ),
        });
    }

    // Windows XP / Server 2003 Legacy BIOS boot staging:
    // Stage NTLDR, NTDETECT.COM, BOOTFONT.BIN, patched TXTSETUP.SIF, and `\$WIN_NT$.~BT\`
    // boot-phase files so `SETUPLDR.BIN` boots XP Setup cleanly from USB-HDD.
    if bios_boot_target == BiosBootTarget::WindowsNtldr {
        let (staged_bytes, staged_expected) =
            stage_windows_xp_usb_boot(&archive, &entries, &layout, &fs, cancel)?;
        bytes_written += staged_bytes;
        if options.verify {
            // Deduplicate by lowercase path in case root files were overwritten (e.g. TXTSETUP.SIF)
            for ef in staged_expected {
                let key = ef.path.to_ascii_lowercase();
                if let Some(slot) = expected_files
                    .iter_mut()
                    .find(|x| x.path.to_ascii_lowercase() == key)
                {
                    *slot = ef;
                } else {
                    expected_files.push(ef);
                }
            }
        }
        progress.on_event(ProgressEvent::Warning {
            message: format!(
                "Staged Windows XP Legacy BIOS USB boot files (NTLDR + $WIN_NT$.~BT, {} bytes)",
                staged_bytes
            ),
        });
    }

    // Non-hybrid Legacy BIOS Linux ISO staging:
    // Stage BGLINUX.SYS, BGLINUX.CFG, BGLKERN.BIN, and optional BGLINIT.IMG so our
    // Stage-2 FAT32 VBR boots the Linux kernel directly without external Syslinux blobs.
    if bios_boot_target == BiosBootTarget::LinuxBzImage
        && let Some(ref linux_entry) = linux_boot_entry
    {
        let (staged_bytes, staged_expected) =
            stage_non_hybrid_linux_bios(&archive, &entries, linux_entry, &fs, cancel)?;
        bytes_written += staged_bytes;
        if options.verify {
            for ef in staged_expected {
                let key = ef.path.to_ascii_lowercase();
                if let Some(slot) = expected_files
                    .iter_mut()
                    .find(|x| x.path.to_ascii_lowercase() == key)
                {
                    *slot = ef;
                } else {
                    expected_files.push(ef);
                }
            }
        }
        progress.on_event(ProgressEvent::Warning {
            message: format!(
                "Staged Legacy BIOS Linux bzImage bootloader (kernel='{}', initrd={:?}, {} bytes)",
                linux_entry.kernel_path, linux_entry.initrd_path, staged_bytes
            ),
        });
    }

    // 4. Cleanly unmount FAT32 volume before patching raw VBR boot sectors
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Flushing,
        message: "Finalizing FAT32 volume".into(),
    });
    fs.unmount()
        .map_err(|e| BeagleError::FilesystemError(format!("FAT32 unmount failed: {e}")))?;

    // 5. Install Legacy BIOS FAT32 VBR (Stage-1 + Stage-2 + BPB_HiddSec) when targeting BIOS/MBR
    if bios_boot_target != BiosBootTarget::None {
        progress.on_event(ProgressEvent::StageChanged {
            stage: FlashStage::InstallingBootloader,
            message: format!("Installing Legacy BIOS FAT32 VBR ({bios_boot_target:?})"),
        });
        install_fat32_bios_vbr(&mut *handle, &layout, bios_boot_target)?;
    }

    handle.sync_all_data()?;
    drop(handle);

    // 6. Optional read-back SHA-256 verification of every extracted/generated file on FAT32
    let verified = if options.verify {
        verify_fat32_files(backend, device, &layout, &expected_files, progress, cancel)?;
        true
    } else {
        false
    };

    Ok(FlashReport {
        device: device.clone(),
        image: image.clone(),
        effective_mode: FlashMode::Iso,
        partition_scheme: Some(effective_scheme),
        filesystem: Some(IsoFilesystem::Fat32),
        bios_boot_target,
        bytes_written,
        files_extracted: Some(files_done),
        wim_parts_created,
        persistence_bytes: None,
        sha256: None,
        verified,
        elapsed_ms: 0,
    })
}

/// Flashes an ISO onto a Rufus-style dual-partition layout:
/// - Partition 1: exFAT data partition containing the unmodified ISO tree (including `>4 GiB`
///   `install.wim` / `install.esd` without splitting!)
/// - Partition 2: trailing 2 MiB FAT12 EFI System Partition containing `\EFI\BOOT\BOOTX64.EFI`
///   (Beagle's pure-Rust UEFI exFAT driver & chainloader, or a custom override via `uefi_esp_efi_override`).
#[allow(clippy::too_many_arguments)]
fn flash_iso_exfat(
    backend: &dyn DeviceBackend,
    device: &BlockDevice,
    image: &ImageInfo,
    archive: &IsoArchive,
    entries: &[ArchiveEntry],
    volume_label: &str,
    total_file_bytes: u64,
    total_files: usize,
    effective_scheme: PartitionScheme,
    options: &FlashOptions,
    progress: &dyn ProgressReporter,
    cancel: &CancelToken,
) -> Result<FlashReport> {
    let custom_efi: Option<Vec<u8>> = if let Some(ref path) = options.uefi_esp_efi_override {
        Some(read_file_bytes(path)?)
    } else {
        None
    };
    let esp_efi_bytes: &[u8] = custom_efi.as_deref().unwrap_or(UEFI_EXFAT_BOOTX64_EFI);

    let mut handle = backend.open_rw(device)?;

    // 1. Write dual partition table (Partition 1 = exFAT data, Partition 2 = 2 MiB UEFI ESP)
    cancel.check()?;
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Partitioning,
        message: format!(
            "Creating {:?} dual-partition table (exFAT + 2 MiB UEFI ESP) on {}",
            effective_scheme,
            device.device_path.display()
        ),
    });
    let dual = create_dual_exfat_uefi_partitions(&mut *handle, effective_scheme, volume_label)?;

    // 2. Initialize streaming pure-Rust exFAT volume on Partition 1
    cancel.check()?;
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Formatting,
        message: format!("Formatting exFAT volume '{volume_label}'"),
    });
    let mut exfat = ExFatBuilder::create(&mut *handle, &dual.data, volume_label)?;

    // 3. Extract all directories & files directly (no WIM splitting required!)
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Extracting,
        message: format!("Extracting {total_files} files from ISO to exFAT"),
    });

    for entry in entries
        .iter()
        .filter(|e| e.kind == ArchiveEntryKind::Directory)
    {
        cancel.check()?;
        exfat.ensure_dir_all(&entry.path)?;
    }

    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
    let mut bytes_written: u64 = 0;
    let mut files_done: usize = 0;
    let mut expected_files: Vec<ExpectedFatFile> = Vec::with_capacity(total_files + 4);
    let extract_start = Instant::now();
    let mut last_report = Instant::now();

    for entry in entries.iter().filter(|e| e.kind == ArchiveEntryKind::File) {
        cancel.check()?;
        files_done += 1;
        progress.on_event(ProgressEvent::FileProgress {
            path: entry.path.clone(),
            files_done,
            files_total: total_files,
        });

        let mut reader =
            BufReader::with_capacity(4 * 1024 * 1024, archive.open_entry_reader(&entry.path)?);
        let mut file_hasher = options.verify.then(Sha256::new);

        let file_written =
            exfat.write_file_from_reader(&entry.path, &mut reader, &mut copy_buf, |chunk| {
                cancel.check()?;
                if let Some(ref mut h) = file_hasher {
                    h.update(chunk);
                }
                bytes_written += chunk.len() as u64;
                if last_report.elapsed() >= PROGRESS_INTERVAL {
                    let secs = extract_start.elapsed().as_secs_f64().max(0.001);
                    progress.on_event(ProgressEvent::BytesProgress {
                        stage: FlashStage::Extracting,
                        bytes_done: bytes_written,
                        bytes_total: Some(total_file_bytes),
                        bytes_per_sec: bytes_written as f64 / secs,
                    });
                    last_report = Instant::now();
                }
                Ok(())
            })?;

        if let Some(h) = file_hasher {
            expected_files.push(ExpectedFatFile {
                path: entry.path.clone(),
                size: file_written,
                check: ExpectedFileCheck::FullSha256(format_sha256_hex(&h.finalize())),
            });
        }
    }

    let secs = extract_start.elapsed().as_secs_f64().max(0.001);
    progress.on_event(ProgressEvent::BytesProgress {
        stage: FlashStage::Extracting,
        bytes_done: bytes_written,
        bytes_total: Some(total_file_bytes.max(bytes_written)),
        bytes_per_sec: bytes_written as f64 / secs,
    });

    // Windows 7 x64 UEFI compatibility fix: extract authentic bootmgfw.efi if missing
    let has_efi_bootx64 = entries
        .iter()
        .any(|e| e.path.eq_ignore_ascii_case("efi/boot/bootx64.efi"));
    if !has_efi_bootx64 && image.kind == ImageKind::WindowsIso {
        for &wim_path in &[
            "sources/install.wim",
            "sources/boot.wim",
            "sources/install.esd",
        ] {
            if entries
                .iter()
                .any(|e| e.path.eq_ignore_ascii_case(wim_path))
                && let Ok(efi_bytes) = archive.open_entry_reader(wim_path).and_then(|mut r| {
                    extract_file_from_wim(&mut r, 1, "Windows/Boot/EFI/bootmgfw.efi")
                })
                && is_valid_uefi_app_pe(&efi_bytes)
            {
                exfat.write_file_bytes("efi/boot/bootx64.efi", &efi_bytes)?;
                bytes_written += efi_bytes.len() as u64;
                if options.verify {
                    expected_files.push(ExpectedFatFile {
                        path: "efi/boot/bootx64.efi".into(),
                        size: efi_bytes.len() as u64,
                        check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(
                            &efi_bytes,
                        ))),
                    });
                }
                progress.on_event(ProgressEvent::Warning {
                    message: format!(
                        "Extracted authentic Windows UEFI bootloader efi/boot/bootx64.efi ({} bytes) from {wim_path}",
                        efi_bytes.len()
                    ),
                });
                break;
            }
        }
    }

    // Windows Vista SP1/SP2 x64 UEFI compatibility on exFAT: copy `boot/bcd` if `efi/microsoft/boot/bcd` is absent
    if image.kind == ImageKind::WindowsIso
        && !entries
            .iter()
            .any(|e| e.path.eq_ignore_ascii_case("efi/microsoft/boot/bcd"))
        && let Some(bcd_entry) = entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case("boot/bcd"))
        && let Ok(mut bcd_reader) = archive.open_entry_reader(&bcd_entry.path)
    {
        let mut bcd_bytes = Vec::new();
        if bcd_reader.read_to_end(&mut bcd_bytes).is_ok() && !bcd_bytes.is_empty() {
            exfat.write_file_bytes("efi/microsoft/boot/bcd", &bcd_bytes)?;
            bytes_written += bcd_bytes.len() as u64;
            if options.verify {
                expected_files.push(ExpectedFatFile {
                    path: "efi/microsoft/boot/bcd".into(),
                    size: bcd_bytes.len() as u64,
                    check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(
                        &bcd_bytes,
                    ))),
                });
            }
        }
    }

    // Windows 10/11 unattended & OOBE bypasses (`autounattend.xml`)
    if image.kind == ImageKind::WindowsIso && options.windows_unattend.is_enabled() {
        let arch = if entries
            .iter()
            .any(|e| e.path.eq_ignore_ascii_case("efi/boot/bootaa64.efi"))
        {
            "arm64"
        } else {
            "amd64"
        };
        if let Some(xml) = options.windows_unattend.generate_xml(arch)? {
            let xml_bytes = xml.as_bytes();
            exfat.write_file_bytes("autounattend.xml", xml_bytes)?;
            bytes_written += xml_bytes.len() as u64;
            if options.verify {
                expected_files.push(ExpectedFatFile {
                    path: "autounattend.xml".into(),
                    size: xml_bytes.len() as u64,
                    check: ExpectedFileCheck::FullSha256(format_sha256_hex(&Sha256::digest(
                        xml_bytes,
                    ))),
                });
            }
            progress.on_event(ProgressEvent::Warning {
                message: format!(
                    "Generated autounattend.xml ({arch}, {} bytes) at exFAT volume root",
                    xml_bytes.len()
                ),
            });
        }
    }

    // Inject Windows storage/Wi-Fi/NIC drivers into `$WinPEDriver$` on exFAT
    if !options.win_driver_dirs.is_empty() {
        let driver_files = collect_driver_files(&options.win_driver_dirs)?;
        let mut drv_bytes: u64 = 0;
        for (rel_dest, host_src) in &driver_files {
            cancel.check()?;
            let mut src = open_read(host_src)?;
            let mut h = options.verify.then(Sha256::new);
            let fsize =
                exfat.write_file_from_reader(rel_dest, &mut src, &mut copy_buf, |chunk| {
                    cancel.check()?;
                    if let Some(ref mut hasher) = h {
                        hasher.update(chunk);
                    }
                    Ok(())
                })?;
            drv_bytes += fsize;
            if let Some(hasher) = h {
                expected_files.push(ExpectedFatFile {
                    path: rel_dest.clone(),
                    size: fsize,
                    check: ExpectedFileCheck::FullSha256(format_sha256_hex(&hasher.finalize())),
                });
            }
        }
        bytes_written += drv_bytes;
        progress.on_event(ProgressEvent::Warning {
            message: format!(
                "Injected {} driver file(s) ({} bytes) into $WinPEDriver$",
                driver_files.len(),
                drv_bytes
            ),
        });
    }

    // 4. Finalize exFAT metadata (directories, Allocation Bitmap, Up-Case Table, FAT, Boot Regions)
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::Flushing,
        message: "Finalizing exFAT volume".into(),
    });
    exfat.finish()?;

    // 5. Format Partition 2 (2 MiB FAT12 UEFI ESP) and install dual-arch UEFI exFAT chainloaders
    let esp_aa64 = if custom_efi.is_some() {
        None
    } else {
        Some(UEFI_EXFAT_BOOTAA64_EFI)
    };
    progress.on_event(ProgressEvent::StageChanged {
        stage: FlashStage::InstallingBootloader,
        message: format!(
            "Installing UEFI exFAT chainloaders (x64: {} bytes, aa64: {} bytes) onto 2 MiB EFI System Partition",
            esp_efi_bytes.len(),
            esp_aa64.map_or(0, |b| b.len())
        ),
    });
    format_and_populate_uefi_esp(
        &mut *handle,
        &dual.esp,
        esp_efi_bytes,
        esp_aa64,
        "UEFI_EXFAT",
    )?;

    handle.sync_all_data()?;
    drop(handle);

    // 6. Optional full read-back SHA-256 verification of every file on exFAT
    let verified = if options.verify {
        verify_exfat_files(
            backend,
            device,
            &dual.data,
            &expected_files,
            progress,
            cancel,
        )?;
        true
    } else {
        false
    };

    Ok(FlashReport {
        device: device.clone(),
        image: image.clone(),
        effective_mode: FlashMode::Iso,
        partition_scheme: Some(effective_scheme),
        filesystem: Some(IsoFilesystem::Exfat),
        bios_boot_target: BiosBootTarget::None,
        bytes_written,
        files_extracted: Some(files_done),
        wim_parts_created: None,
        persistence_bytes: None,
        sha256: None,
        verified,
        elapsed_ms: 0,
    })
}

/// Checks if a PE buffer is an x64 UEFI Application (`IMAGE_SUBSYSTEM_EFI_APPLICATION = 10`).
fn is_valid_uefi_app_pe(buf: &[u8]) -> bool {
    if buf.len() < 0x40 || &buf[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([buf[0x3C], buf[0x3D], buf[0x3E], buf[0x3F]]) as usize;
    if pe_off + 24 + 70 > buf.len() || &buf[pe_off..pe_off + 4] != b"PE\0\0" {
        return false;
    }
    let subsystem = u16::from_le_bytes([buf[pe_off + 24 + 68], buf[pe_off + 24 + 69]]);
    subsystem == 10
}

fn collect_driver_files(dirs: &[std::path::PathBuf]) -> Result<Vec<(String, std::path::PathBuf)>> {
    let mut out = Vec::new();
    for root in dirs {
        if !root.exists() {
            return Err(BeagleError::PlatformError(format!(
                "Windows driver path '{}' does not exist",
                root.display()
            )));
        }
        let base_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("driver");
        if root.is_file() {
            out.push((format!("$WinPEDriver$/{base_name}"), root.clone()));
        } else if root.is_dir() {
            walk_driver_dir(root, &format!("$WinPEDriver$/{base_name}"), &mut out)?;
        }
    }
    Ok(out)
}

fn walk_driver_dir(
    dir: &std::path::Path,
    prefix: &str,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let dest = format!("{prefix}/{name}");
        if path.is_dir() {
            walk_driver_dir(&path, &dest, out)?;
        } else if path.is_file() {
            out.push((dest, path));
        }
    }
    Ok(())
}
