mod cli;
mod output;

use beagle_core::device::MockBackend;
use beagle_core::{
    BeagleError, BiosBootTarget, CancelToken, DeviceBackend, DeviceEvent, DeviceFilter,
    DeviceSafetyPolicy, DiskCheckMode, DiskCheckOptions, DiskChecker, DistroId, DownloadOptions,
    DownloadQuery, FlashEngine, FlashOptions, FreeDosOptions, IsoArch, IsoDownloader,
    IsoFilesystem, MockDevice, MultiBootInitOptions, TargetSystem, WindowsUnattendOptions,
    add_multiboot_iso, check_for_updates, compute_file_checksums, create_freedos_usb,
    default_backend, default_downloads_dir, init_multiboot_usb, inspect_image, list_multiboot_usb,
    verify_against_checksum_file, verify_file_checksum,
};
use clap::{CommandFactory, Parser};
use clap_complete::generate;
use cli::{Cli, CliCheckMode, Commands, MultibootAction};
use output::{
    CliProgressMode, CliProgressReporter, format_bytes, print_json, spawn_cancel_file_watcher,
};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if std::env::args().any(|a| a == "--json") {
                let obj = serde_json::json!({
                    "error": err.code(),
                    "message": err.to_string(),
                });
                println!("{obj}");
            } else {
                eprintln!("Error [{}]: {err}", err.code());
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> beagle_core::Result<()> {
    beagle_core::set_fd_broker_socket(cli.fd_socket);
    let cancel = CancelToken::new();
    let _cancel_watcher = spawn_cancel_file_watcher(cli.cancel_file, &cancel);
    match cli.command {
        Commands::List { all } => {
            let backend = default_backend();
            let filter = if all {
                DeviceFilter::all()
            } else {
                DeviceFilter::removable_only()
            };
            let devices = backend.list_devices(&filter)?;
            if cli.json {
                return print_json(&devices);
            }

            if devices.is_empty() {
                println!("No removable USB/SD drives detected. Pass --all to inspect all disks.");
                return Ok(());
            }

            println!(
                "{:<14} {:<12} {:<11} {:<10} NAME",
                "DEVICE", "SIZE", "BUS", "STATUS"
            );
            for dev in devices {
                let status = if dev.is_system {
                    "SYSTEM"
                } else if dev.is_virtual {
                    "VIRTUAL"
                } else if dev.is_read_only {
                    "READ-ONLY"
                } else if dev.is_removable {
                    "REMOVABLE"
                } else {
                    "INTERNAL"
                };
                println!(
                    "{:<14} {:<12} {:<11} {:<10} {}",
                    dev.device_path.display(),
                    format_bytes(dev.size_bytes),
                    dev.bus_type.to_string(),
                    status,
                    dev.name
                );
            }
            Ok(())
        }

        Commands::Inspect { image, files } => {
            let info = inspect_image(&image)?;
            if cli.json {
                return print_json(&info);
            }

            println!("Image:            {}", info.path.display());
            println!("Kind:             {}", info.kind);
            println!("File Size:        {}", format_bytes(info.file_size));
            println!("Compression:      {}", info.compression);
            if let Some(lbl) = &info.volume_label {
                println!("Volume Label:     {lbl}");
            }
            println!(
                "Signatures:       MBR={} GPT={} ISO9660={} UDF={}",
                info.has_mbr, info.has_gpt, info.has_iso9660, info.has_udf
            );
            if let Some(wim_sz) = info.install_wim_size {
                println!(
                    "install.wim:      {} {}",
                    format_bytes(wim_sz),
                    if info.has_large_wim {
                        "(>4 GiB, will auto-split to .swm)"
                    } else {
                        "(fits FAT32)"
                    }
                );
            }
            if !info.windows_editions.is_empty() {
                println!("Windows Editions ({}):", info.windows_editions.len());
                for ed in &info.windows_editions {
                    let arch = ed.architecture.as_deref().unwrap_or("?");
                    let build = ed.build.as_deref().unwrap_or("");
                    let extra = if build.is_empty() {
                        arch.to_string()
                    } else {
                        format!("{arch}, build {build}")
                    };
                    println!("  [{}] {} ({extra})", ed.index, ed.name);
                }
            }
            println!("Recommended Mode: {:?}", info.recommended_mode);
            if files && (info.has_iso9660 || info.has_udf) {
                let archive = beagle_core::image::IsoArchive::open(&image)?;
                let entries = archive.list_entries()?;
                let file_count = entries
                    .iter()
                    .filter(|e| e.kind == beagle_core::image::ArchiveEntryKind::File)
                    .count();
                let dir_count = entries.len() - file_count;
                let total_bytes: u64 = entries.iter().map(|e| e.size).sum();
                println!(
                    "Archive ({}):   {} files, {} dirs, {} total",
                    if archive.is_udf() { "UDF" } else { "ISO9660" },
                    file_count,
                    dir_count,
                    format_bytes(total_bytes)
                );
                for e in entries.iter().take(40) {
                    println!("  {:<10} {}", format_bytes(e.size), e.path);
                }
                if entries.len() > 40 {
                    println!("  ... ({} more entries)", entries.len() - 40);
                }
            }
            Ok(())
        }

        Commands::Flash {
            image,
            target,
            mode,
            scheme,
            fs,
            uefi_esp_efi,
            target_system,
            bios,
            label,
            no_verify,
            eject,
            yes,
            allow_unsafe,
            virtual_size,
            win_bypass_hw,
            win_bypass_msa,
            win_local_user,
            win_disable_privacy,
            win_disable_bitlocker,
            win_defaults,
            win_edition_index,
            win_driver_dirs,
            persist_mib,
            persist_label,
            dl_variant,
            dl_version,
            dl_arch,
            dl_lang,
            dl_dir,
            sha256,
        } => {
            let (backend, resolved_target): (Box<dyn DeviceBackend>, String) =
                if let Some(size_mib) = virtual_size {
                    let bytes = size_mib.saturating_mul(1024 * 1024);
                    let mock = MockDevice::create("virtual0", &target, bytes)?;
                    (
                        Box::new(MockBackend::new(vec![mock])),
                        "virtual0".to_string(),
                    )
                } else {
                    (default_backend(), target)
                };
            let device = backend.resolve_device(&resolved_target)?;
            let safety = DeviceSafetyPolicy {
                allow_unsafe_target: allow_unsafe,
            };
            safety.validate_target(&device)?;

            if !yes && !cli.json && virtual_size.is_none() {
                println!("WARNING: ALL DATA ON THE TARGET DEVICE WILL BE PERMANENTLY ERASED!");
                println!("  Source image:  {image}");
                println!(
                    "  Target device: {} ({}, {}, {})",
                    device.device_path.display(),
                    device.name,
                    format_bytes(device.size_bytes),
                    device.bus_type
                );
                print!("Type 'yes' to continue: ");
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if input.trim() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let effective_target = if bios {
                TargetSystem::Bios
            } else {
                target_system.into()
            };

            let windows_unattend = WindowsUnattendOptions {
                bypass_hardware_checks: win_bypass_hw || win_defaults,
                bypass_msa: win_bypass_msa || win_defaults,
                local_account: win_local_user,
                disable_privacy_questions: win_disable_privacy || win_defaults,
                disable_bitlocker: win_disable_bitlocker || win_defaults,
                image_index: win_edition_index,
            };
            windows_unattend.validate()?;

            let options = FlashOptions {
                mode: mode.into(),
                partition_scheme: scheme.map(Into::into),
                target_system: effective_target,
                volume_label: label,
                verify: !no_verify,
                eject,
                safety,
                iso_filesystem: fs.into(),
                uefi_esp_efi_override: uefi_esp_efi,
                windows_unattend,
                win_driver_dirs,
                persist_mib,
                persist_label,
                ..FlashOptions::default()
            };

            let reporter = CliProgressReporter::new(cli.json, CliProgressMode::Flash);

            // One-step Download -> Flash when `image` is `download:<distro>` or `http(s)://...`
            let local_image_path: PathBuf =
                if let Some(distro_str) = image.strip_prefix("download:") {
                    let parsed_distro: DistroId = distro_str
                        .parse()
                        .map_err(|e: String| BeagleError::DownloadError(e))?;
                    let parsed_arch: IsoArch = dl_arch
                        .parse()
                        .map_err(|e: String| BeagleError::DownloadError(e))?;
                    let downloader = IsoDownloader::new();
                    let mut rel = downloader.resolve(&DownloadQuery {
                        distro: parsed_distro,
                        variant: dl_variant,
                        version: dl_version,
                        arch: parsed_arch,
                        language: dl_lang,
                    })?;
                    if let Some(override_sha) = sha256 {
                        rel.sha256 = Some(override_sha);
                    }
                    let dl_opts = DownloadOptions {
                        output_dir: dl_dir.unwrap_or_else(default_downloads_dir),
                        output_path: None,
                        resume: true,
                        verify_sha256: !no_verify,
                        overwrite: false,
                    };
                    let dl_rep = downloader.download(&rel, &dl_opts, &reporter, &cancel)?;
                    dl_rep.output_path
                } else if image.starts_with("https://") || image.starts_with("http://") {
                    let downloader = IsoDownloader::new();
                    let dl_opts = DownloadOptions {
                        output_dir: dl_dir.unwrap_or_else(default_downloads_dir),
                        output_path: None,
                        resume: true,
                        verify_sha256: !no_verify,
                        overwrite: false,
                    };
                    let dl_rep =
                        downloader.download_url(&image, sha256, &dl_opts, &reporter, &cancel)?;
                    dl_rep.output_path
                } else {
                    PathBuf::from(&image)
                };

            let engine = FlashEngine::new(backend.as_ref());
            let report = engine.flash(
                &local_image_path,
                &resolved_target,
                &options,
                &reporter,
                &cancel,
            )?;
            reporter.finish();

            if cli.json {
                print_json(&report)?;
            } else {
                let extra = match (
                    report.partition_scheme,
                    report.filesystem,
                    report.bios_boot_target,
                ) {
                    (Some(sch), Some(IsoFilesystem::Exfat), _) => format!(" [{sch:?}, exFAT+UEFI]"),
                    (Some(sch), Some(IsoFilesystem::Fat32), BiosBootTarget::None) => {
                        format!(" [{sch:?}, FAT32]")
                    }
                    (Some(sch), _, BiosBootTarget::None) => format!(" [{sch:?}]"),
                    (Some(sch), _, tgt) => format!(" [{sch:?}, Legacy BIOS: {tgt:?}]"),
                    _ => String::new(),
                };
                println!(
                    "Done in {:.2}s — wrote {} ({:?} mode){}{}",
                    report.elapsed_ms as f64 / 1000.0,
                    format_bytes(report.bytes_written),
                    report.effective_mode,
                    extra,
                    if report.verified { " [verified]" } else { "" }
                );
                if let Some(hash) = report.sha256 {
                    println!("SHA-256: {hash}");
                }
                if let Some(pbytes) = report.persistence_bytes {
                    println!("Persistence ext4 partition: {}", format_bytes(pbytes));
                }
            }
            Ok(())
        }

        Commands::Freedos {
            target,
            label,
            freedos_dir,
            extra_paths,
            no_verify,
            eject,
            yes,
            allow_unsafe,
            virtual_size,
        } => {
            let (backend, resolved_target): (Box<dyn DeviceBackend>, String) =
                if let Some(size_mib) = virtual_size {
                    let bytes = size_mib.saturating_mul(1024 * 1024);
                    let mock = MockDevice::create("virtual0", &target, bytes)?;
                    (
                        Box::new(MockBackend::new(vec![mock])),
                        "virtual0".to_string(),
                    )
                } else {
                    (default_backend(), target)
                };
            let device = backend.resolve_device(&resolved_target)?;
            let safety = DeviceSafetyPolicy {
                allow_unsafe_target: allow_unsafe,
            };
            safety.validate_target(&device)?;

            if !yes && !cli.json && virtual_size.is_none() {
                println!("WARNING: ALL DATA ON THE TARGET DEVICE WILL BE PERMANENTLY ERASED!");
                println!(
                    "  Target device: {} ({}, {}, {})",
                    device.device_path.display(),
                    device.name,
                    format_bytes(device.size_bytes),
                    device.bus_type
                );
                print!("Type 'yes' to continue: ");
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if input.trim() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let opts = FreeDosOptions {
                volume_label: label,
                freedos_dir,
                extra_paths,
                verify: !no_verify,
                eject,
                safety,
            };
            let reporter = CliProgressReporter::new(cli.json, CliProgressMode::StageOnly);

            let report = create_freedos_usb(
                backend.as_ref(),
                &resolved_target,
                &opts,
                &reporter,
                &cancel,
            )?;
            reporter.finish();

            if cli.json {
                print_json(&report)?;
            } else {
                println!(
                    "Done in {:.2}s — created FreeDOS USB '{}' ({} files, {}){}",
                    report.elapsed_ms as f64 / 1000.0,
                    report.volume_label,
                    report.files_written,
                    format_bytes(report.bytes_written),
                    if report.verified { " [verified]" } else { "" }
                );
            }
            Ok(())
        }

        Commands::Check {
            target,
            mode,
            passes,
            yes,
            allow_unsafe,
            virtual_size,
        } => {
            let (backend, resolved_target): (Box<dyn DeviceBackend>, String) =
                if let Some(size_mib) = virtual_size {
                    let bytes = size_mib.saturating_mul(1024 * 1024);
                    let mock = MockDevice::create("virtual0", &target, bytes)?;
                    (
                        Box::new(MockBackend::new(vec![mock])),
                        "virtual0".to_string(),
                    )
                } else {
                    (default_backend(), target)
                };
            let device = backend.resolve_device(&resolved_target)?;
            let safety = DeviceSafetyPolicy {
                allow_unsafe_target: allow_unsafe,
            };
            safety.validate_target(&device)?;

            if !yes && !cli.json && virtual_size.is_none() {
                println!("WARNING: DISK CHECK WRITES TEST PATTERNS AND ERASES DATA ON TARGET!");
                println!(
                    "  Target device: {} ({}, {}, {})",
                    device.device_path.display(),
                    device.name,
                    format_bytes(device.size_bytes),
                    device.bus_type
                );
                print!("Type 'yes' to continue: ");
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if input.trim() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let check_mode = match mode {
                CliCheckMode::Quick => DiskCheckMode::QuickFakeCapacity,
                CliCheckMode::Full => DiskCheckMode::FullBadBlocks {
                    passes: passes.clamp(1, 4),
                },
            };
            let opts = DiskCheckOptions {
                mode: check_mode,
                safety,
            };

            let reporter = CliProgressReporter::new(cli.json, CliProgressMode::Check);

            let report = DiskChecker::new(backend.as_ref()).check(
                &resolved_target,
                &opts,
                &reporter,
                &cancel,
            )?;
            reporter.finish();

            if cli.json {
                print_json(&report)?;
            } else {
                println!(
                    "Result: {} in {:.2}s — tested {} ({} blocks)",
                    if report.passed { "PASS" } else { "FAIL" },
                    report.elapsed_ms as f64 / 1000.0,
                    format_bytes(report.bytes_tested),
                    report.blocks_tested
                );
                println!(
                    "Speed:  write {:.1} MiB/s | read {:.1} MiB/s",
                    report.write_mb_per_sec, report.read_mb_per_sec
                );
                if report.fake_capacity_detected {
                    println!(
                        "⚠ Fake capacity detected (wrap-around: {})",
                        report.wrap_around_detected
                    );
                    if let Some(real) = report.estimated_real_bytes {
                        println!("  Estimated usable capacity: {}", format_bytes(real));
                    }
                }
                if report.bad_block_count > 0 {
                    println!("Bad blocks: {}", report.bad_block_count);
                    for rec in report.bad_blocks.iter().take(10) {
                        println!(
                            "  pass {} @ offset 0x{:012x}: {:?}",
                            rec.pass, rec.offset_bytes, rec.kind
                        );
                    }
                }
            }
            Ok(())
        }

        Commands::Watch { all } => {
            let backend = default_backend();
            let filter = if all {
                DeviceFilter::all()
            } else {
                DeviceFilter::removable_only()
            };
            if !cli.json {
                println!("Watching for block device events (Ctrl+C to stop)...");
            }
            backend.watch_devices(&filter, &cancel, &mut |ev| {
                if cli.json {
                    if let Ok(line) = serde_json::to_string(&ev) {
                        println!("{line}");
                    }
                } else {
                    match ev {
                        DeviceEvent::Added { device } => {
                            println!(
                                "+ ADDED   {} ({}, {}, {})",
                                device.device_path.display(),
                                device.name,
                                format_bytes(device.size_bytes),
                                device.bus_type
                            );
                        }
                        DeviceEvent::Removed { device_path, .. } => {
                            println!("- REMOVED {}", device_path.display());
                        }
                    }
                }
            })
        }

        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            let bin_name = cmd.get_name().to_string();
            generate(shell, &mut cmd, bin_name, &mut io::stdout());
            Ok(())
        }

        Commands::Download {
            distro,
            list,
            variant,
            version,
            arch,
            lang,
            url,
            sha256,
            out_dir,
            output,
            resolve_only,
            no_resume,
            no_verify,
            force,
        } => {
            if list {
                let catalog = IsoDownloader::catalog();
                if cli.json {
                    print_json(&catalog)?;
                } else {
                    println!(
                        "{:<11} {:<14} {:<13} {:<8} DESCRIPTION",
                        "DISTRO", "VARIANT", "VERSION", "ARCH"
                    );
                    println!("{}", "-".repeat(92));
                    for item in &catalog {
                        println!(
                            "{:<11} {:<14} {:<13} {:<8} {}",
                            item.distro.as_str(),
                            item.variant,
                            item.version,
                            item.arch.as_str(),
                            item.description
                        );
                    }
                    println!();
                    println!("Examples:");
                    println!("  beagle download ubuntu --variant desktop --version 24.04");
                    println!("  beagle download debian --variant live-xfce");
                    println!("  beagle download fedora --variant workstation");
                    println!("  beagle download alpine --variant standard");
                    println!("  beagle download windows11 --lang en-US");
                }
                return Ok(());
            }

            let downloader = IsoDownloader::new();
            let parsed_arch: IsoArch = arch
                .parse()
                .map_err(|e: String| BeagleError::DownloadError(e))?;

            let mut release = if let Some(direct_url) = url {
                let filename = direct_url
                    .split('?')
                    .next()
                    .and_then(|s| s.rsplit('/').next())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("download.iso")
                    .to_string();
                beagle_core::ResolvedRelease {
                    distro: None,
                    name: filename.clone(),
                    variant: "custom".into(),
                    version: "custom".into(),
                    arch: parsed_arch,
                    filename,
                    url: direct_url,
                    sha256: sha256.clone(),
                    expected_size: None,
                    checksum_source: None,
                }
            } else {
                let distro_str = distro.ok_or_else(|| {
                    BeagleError::DownloadError(
                        "specify a distro (e.g., `beagle download ubuntu`), `--url <URL>`, or `--list`"
                            .into(),
                    )
                })?;
                let parsed_distro: DistroId = distro_str
                    .parse()
                    .map_err(|e: String| BeagleError::DownloadError(e))?;
                let query = DownloadQuery {
                    distro: parsed_distro,
                    variant,
                    version,
                    arch: parsed_arch,
                    language: lang,
                };
                if !cli.json {
                    println!(
                        "→ Resolving latest official {} image…",
                        parsed_distro.display_name()
                    );
                }
                let mut rel = downloader.resolve(&query)?;
                if let Some(override_hash) = sha256 {
                    rel.sha256 = Some(override_hash);
                }
                rel
            };

            if let Some(ref mut h) = release.sha256 {
                *h = h.trim().to_ascii_lowercase();
            }

            if resolve_only {
                if cli.json {
                    print_json(&release)?;
                } else {
                    println!("Name:     {}", release.name);
                    println!("Filename: {}", release.filename);
                    println!("URL:      {}", release.url);
                    if let Some(sz) = release.expected_size {
                        println!("Size:     {}", format_bytes(sz));
                    }
                    if let Some(h) = &release.sha256 {
                        println!("SHA-256:  {h}");
                    }
                    if let Some(src) = &release.checksum_source {
                        println!("Source:   {src}");
                    }
                }
                return Ok(());
            }

            let opts = DownloadOptions {
                output_dir: out_dir.unwrap_or_else(default_downloads_dir),
                output_path: output,
                resume: !no_resume,
                verify_sha256: !no_verify,
                overwrite: force,
            };

            let reporter = CliProgressReporter::new(cli.json, CliProgressMode::Download);

            let report = downloader.download(&release, &opts, &reporter, &cancel)?;
            reporter.finish();

            if cli.json {
                print_json(&report)?;
            } else {
                println!(
                    "Saved:   {} ({})",
                    report.output_path.display(),
                    format_bytes(report.total_bytes)
                );
                println!(
                    "SHA-256: {} ({})",
                    report.sha256,
                    if report.verified {
                        "VERIFIED against official upstream checksum"
                    } else {
                        "unverified"
                    }
                );
                if report.skipped_existing {
                    println!("Status:  Reused existing verified file");
                } else if report.bytes_downloaded > 0 {
                    println!(
                        "Speed:   {:.2} MiB/s ({:.2}s){}",
                        report.avg_mb_per_sec,
                        report.elapsed_ms as f64 / 1000.0,
                        if report.resumed_from_bytes > 0 {
                            format!(", resumed from {}", format_bytes(report.resumed_from_bytes))
                        } else {
                            String::new()
                        }
                    );
                }
            }
            Ok(())
        }

        Commands::Multiboot { action } => match action {
            MultibootAction::Init {
                target,
                label,
                isos,
                no_verify,
                eject,
                yes,
                allow_unsafe,
                virtual_size,
            } => {
                let (backend, resolved_target): (Box<dyn DeviceBackend>, String) =
                    if let Some(size_mib) = virtual_size {
                        let bytes = size_mib.saturating_mul(1024 * 1024);
                        let mock = MockDevice::create("virtual0", &target, bytes)?;
                        (Box::new(MockBackend::new(vec![mock])), "virtual0".into())
                    } else {
                        (default_backend(), target)
                    };

                let device = backend.resolve_device(&resolved_target)?;
                let safety = DeviceSafetyPolicy {
                    allow_unsafe_target: allow_unsafe,
                };
                safety.validate_target(&device)?;

                if !yes && !cli.json && virtual_size.is_none() {
                    println!("WARNING: ALL DATA ON THE TARGET DEVICE WILL BE PERMANENTLY ERASED!");
                    println!(
                        "  Target device: {} ({}, {}, {})",
                        device.device_path.display(),
                        device.name,
                        format_bytes(device.size_bytes),
                        device.bus_type
                    );
                    println!("  Action:        Initialize Beagle Multi-Boot UEFI USB ('{label}')");
                    print!("Type 'yes' to continue: ");
                    io::stdout().flush()?;
                    let mut input = String::new();
                    io::stdin().read_line(&mut input)?;
                    if input.trim() != "yes" {
                        println!("Aborted.");
                        return Ok(());
                    }
                }

                let opts = MultiBootInitOptions {
                    volume_label: label,
                    initial_isos: isos,
                    verify: !no_verify,
                    eject,
                    safety,
                };
                let reporter = CliProgressReporter::new(cli.json, CliProgressMode::MultiBootInit);

                let report = init_multiboot_usb(
                    backend.as_ref(),
                    &resolved_target,
                    &opts,
                    &reporter,
                    &cancel,
                )?;
                reporter.finish();

                if cli.json {
                    print_json(&report)?;
                } else {
                    println!(
                        "Done in {:.2}s — initialized Multi-Boot USB '{}' ({} ISO(s), {}){}",
                        report.elapsed_ms as f64 / 1000.0,
                        report.volume_label,
                        report.isos_written.len(),
                        format_bytes(report.bytes_written),
                        if report.verified { " [verified]" } else { "" }
                    );
                }
                Ok(())
            }

            MultibootAction::List { target } => {
                let (backend, resolved_target): (Box<dyn DeviceBackend>, String) =
                    if PathBuf::from(&target).is_file() {
                        let mock = MockDevice::open_existing("virtual0", &target)?;
                        (Box::new(MockBackend::new(vec![mock])), "virtual0".into())
                    } else {
                        (default_backend(), target)
                    };
                let status = list_multiboot_usb(backend.as_ref(), &resolved_target)?;
                if cli.json {
                    print_json(&status)?;
                } else {
                    println!(
                        "Multi-Boot USB: {} (label: {})",
                        status.device.device_path.display(),
                        status.volume_label.as_deref().unwrap_or("?")
                    );
                    println!(
                        "Capacity:       {} total, {} free",
                        format_bytes(status.total_bytes),
                        format_bytes(status.free_bytes)
                    );
                    if status.isos.is_empty() {
                        println!(
                            "ISOs:           (none — copy .iso files into /isos/ or run `beagle multiboot add`)"
                        );
                    } else {
                        println!("ISOs ({}):", status.isos.len());
                        for (i, iso) in status.isos.iter().enumerate() {
                            println!(
                                "  [{}] {:<40} {}",
                                i + 1,
                                iso.path,
                                format_bytes(iso.size_bytes)
                            );
                        }
                    }
                }
                Ok(())
            }

            MultibootAction::Add {
                target,
                iso,
                no_verify,
                allow_unsafe,
            } => {
                let (backend, resolved_target): (Box<dyn DeviceBackend>, String) =
                    if PathBuf::from(&target).is_file() {
                        let mock = MockDevice::open_existing("virtual0", &target)?;
                        (Box::new(MockBackend::new(vec![mock])), "virtual0".into())
                    } else {
                        (default_backend(), target)
                    };
                let safety = DeviceSafetyPolicy {
                    allow_unsafe_target: allow_unsafe,
                };
                let reporter = CliProgressReporter::new(cli.json, CliProgressMode::MultiBootAdd);

                let report = add_multiboot_iso(
                    backend.as_ref(),
                    &resolved_target,
                    &iso,
                    &safety,
                    !no_verify,
                    &reporter,
                    &cancel,
                )?;
                reporter.finish();

                if cli.json {
                    print_json(&report)?;
                } else {
                    println!(
                        "Done in {:.2}s — appended {} ({}){}",
                        report.elapsed_ms as f64 / 1000.0,
                        iso.display(),
                        format_bytes(report.bytes_written),
                        if report.verified { " [verified]" } else { "" }
                    );
                }
                Ok(())
            }
        },

        Commands::Hash {
            file,
            expected,
            checksum_file,
        } => {
            let reporter = CliProgressReporter::new(cli.json, CliProgressMode::Hash);

            if let Some(sums_path) = checksum_file {
                let ver = verify_against_checksum_file(&file, &sums_path, &reporter, &cancel)?;
                reporter.finish();
                if cli.json {
                    print_json(&ver)?;
                } else {
                    println!(
                        "File:      {} ({})",
                        ver.checksums.path.display(),
                        format_bytes(ver.checksums.file_size)
                    );
                    println!(
                        "Algorithm: {} (from {})",
                        ver.algorithm,
                        sums_path.display()
                    );
                    println!("Expected:  {}", ver.expected);
                    println!("Actual:    {}", ver.actual);
                    println!(
                        "Result:    {}",
                        if ver.matched {
                            "PASS (MATCH)"
                        } else {
                            "FAIL (MISMATCH)"
                        }
                    );
                }
                if !ver.matched {
                    return Err(BeagleError::VerificationFailed {
                        expected: ver.expected,
                        actual: ver.actual,
                    });
                }
                return Ok(());
            }

            if let Some(exp) = expected {
                let ver = verify_file_checksum(&file, &exp, &reporter, &cancel)?;
                reporter.finish();
                if cli.json {
                    print_json(&ver)?;
                } else {
                    println!(
                        "File:      {} ({})",
                        ver.checksums.path.display(),
                        format_bytes(ver.checksums.file_size)
                    );
                    println!("Algorithm: {}", ver.algorithm);
                    println!("Expected:  {}", ver.expected);
                    println!("Actual:    {}", ver.actual);
                    println!(
                        "Result:    {}",
                        if ver.matched {
                            "PASS (MATCH)"
                        } else {
                            "FAIL (MISMATCH)"
                        }
                    );
                }
                if !ver.matched {
                    return Err(BeagleError::VerificationFailed {
                        expected: ver.expected,
                        actual: ver.actual,
                    });
                }
                return Ok(());
            }

            let c = compute_file_checksums(&file, &reporter, &cancel)?;
            reporter.finish();
            if cli.json {
                print_json(&c)?;
            } else {
                println!(
                    "File:    {} ({})",
                    c.path.display(),
                    format_bytes(c.file_size)
                );
                println!("MD5:     {}", c.md5);
                println!("SHA-1:   {}", c.sha1);
                println!("SHA-256: {}", c.sha256);
                println!("SHA-512: {}", c.sha512);
                println!("Elapsed: {:.2}s", c.elapsed_ms as f64 / 1000.0);
            }
            Ok(())
        }

        Commands::CheckUpdate { download, out_dir } => {
            if !cli.json {
                println!("→ Checking GitHub Releases for updates…");
            }
            let info = check_for_updates()?;

            if !download {
                if cli.json {
                    print_json(&info)?;
                } else if info.update_available {
                    println!(
                        "✓ New version available: v{} (current: v{})",
                        info.latest_version, info.current_version
                    );
                    println!("  Release:  {}", info.release_url);
                    if let Some(asset) = &info.recommended_asset {
                        println!(
                            "  Asset:    {} ({})",
                            asset.name,
                            format_bytes(asset.size_bytes)
                        );
                        println!("  Download: {}", asset.download_url);
                    }
                    println!("  Upgrade:  {}", info.upgrade_hint);
                    println!(
                        "  Tip:      run `beagle check-update --download` to fetch the installer"
                    );
                } else {
                    println!(
                        "✓ Beagle v{} is up to date (latest: v{})",
                        info.current_version, info.latest_version
                    );
                }
                return Ok(());
            }

            let asset = info.recommended_asset.as_ref().ok_or_else(|| {
                BeagleError::DownloadError(format!(
                    "no matching installer asset found for {}/{}; visit {}",
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    info.release_url
                ))
            })?;

            let dl_opts = DownloadOptions {
                output_dir: out_dir.unwrap_or_else(default_downloads_dir),
                output_path: None,
                resume: true,
                verify_sha256: false,
                overwrite: false,
            };
            let reporter = CliProgressReporter::new(cli.json, CliProgressMode::Download);
            let downloader = IsoDownloader::new();
            let dl_report =
                downloader.download_url(&asset.download_url, None, &dl_opts, &reporter, &cancel)?;
            reporter.finish();

            if cli.json {
                print_json(&serde_json::json!({
                    "update": info,
                    "download": dl_report,
                }))?;
            } else {
                println!(
                    "✓ Downloaded {} ({}) to {}",
                    asset.name,
                    format_bytes(dl_report.total_bytes),
                    dl_report.output_path.display()
                );
                println!("  SHA-256: {}", dl_report.sha256);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap_complete::Shell;

    #[test]
    fn generates_shell_completions_for_bash_zsh_and_fish() {
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut cmd = Cli::command();
            let mut buf = Vec::new();
            generate(shell, &mut cmd, "beagle", &mut buf);
            let script = String::from_utf8(buf).expect("valid UTF-8 completion script");
            assert!(
                !script.is_empty() && script.contains("beagle") && script.contains("flash"),
                "completion script for {shell:?} should reference beagle and flash"
            );
        }
    }
}
