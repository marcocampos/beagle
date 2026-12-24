use beagle_core::device::MockBackend;
use beagle_core::{
    BeagleError, BiosBootTarget, CancelToken, DeviceBackend, DeviceEvent, DeviceFilter,
    DeviceSafetyPolicy, DiskCheckMode, DiskCheckOptions, DiskChecker, DistroId, DownloadOptions,
    DownloadQuery, FlashEngine, FlashMode, FlashOptions, FlashStage, FnProgress, FreeDosOptions,
    IsoArch, IsoDownloader, IsoFilesystem, MockDevice, MultiBootInitOptions, PartitionScheme,
    ProgressEvent, TargetSystem, WindowsUnattendOptions, add_multiboot_iso, compute_file_checksums,
    create_freedos_usb, default_backend, default_downloads_dir, init_multiboot_usb, inspect_image,
    list_multiboot_usb, verify_against_checksum_file, verify_file_checksum,
};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{Shell, generate};
use indicatif::{ProgressBar, ProgressStyle};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "beagle",
    version,
    about = "Cross-platform bootable USB creator for macOS and Linux"
)]
struct Cli {
    /// Emit machine-readable JSON output (NDJSON events during flash)
    #[arg(long, global = true)]
    json: bool,

    /// Internal sentinel file path whose creation triggers cooperative cancellation (used by GUI elevation).
    #[arg(long, global = true, hide = true)]
    cancel_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List available target block devices
    List {
        /// Include internal/system and virtual disks
        #[arg(long)]
        all: bool,
    },
    /// Inspect an ISO or raw disk image without writing anything
    Inspect {
        /// Path to `.iso`, `.img`, `.raw`, `.gz`, `.xz`, or `.zst` image
        image: PathBuf,
        /// List files inside an ISO9660/UDF archive
        #[arg(long)]
        files: bool,
    },
    /// Flash an image (local file, `https://...` URL, or `download:<distro>`) to a target USB device
    Flash {
        /// Source image path, `https://...` URL, or `download:<distro>` (e.g. `download:ubuntu`)
        image: String,
        /// Target whole block device (e.g., /dev/disk4 on macOS, /dev/sdb on Linux)
        target: String,
        /// Flashing mode: auto, raw (DD), or iso (partition + FAT32 + extract/WIM-split)
        #[arg(long, value_enum, default_value_t = CliFlashMode::Auto)]
        mode: CliFlashMode,
        /// Partition table scheme used in `iso` mode (defaults to GPT for UEFI or MBR for BIOS/WinXP)
        #[arg(long, value_enum)]
        scheme: Option<CliPartitionScheme>,
        /// Target filesystem in `iso` mode: auto, fat32 (with WIM split), or exfat (dual-partition + UEFI chainloader, no 4 GiB limit)
        #[arg(long, value_enum, default_value_t = CliIsoFilesystem::Auto)]
        fs: CliIsoFilesystem,
        /// Optional custom BOOTX64.EFI binary to place on the 2 MiB UEFI ESP in `--fs exfat` mode
        #[arg(long)]
        uefi_esp_efi: Option<PathBuf>,
        /// Target firmware system: auto, uefi (GPT), or bios (MBR + Legacy BIOS/UEFI dual-boot)
        #[arg(long, value_enum, default_value_t = CliTargetSystem::Auto)]
        target_system: CliTargetSystem,
        /// Shorthand for `--target-system bios` (MBR + Legacy BIOS bootcode)
        #[arg(long)]
        bios: bool,
        /// Custom FAT32 volume label (up to 11 ASCII chars) used in `iso` mode
        #[arg(long)]
        label: Option<String>,
        /// Skip read-back SHA-256 verification after raw writes
        #[arg(long)]
        no_verify: bool,
        /// Eject the device after flashing completes
        #[arg(long)]
        eject: bool,
        /// Skip interactive destructive-write confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        /// Allow flashing non-removable/virtual devices (DANGEROUS; still blocks OS root mounts)
        #[arg(long)]
        allow_unsafe: bool,
        /// Flash into a file-backed virtual USB image of SIZE_MIB MiB (for VM/QEMU testing; no root needed)
        #[arg(long)]
        virtual_size: Option<u64>,
        /// Windows 11: bypass TPM 2.0, Secure Boot, CPU, and 4 GiB RAM checks (generates autounattend.xml)
        #[arg(long)]
        win_bypass_hw: bool,
        /// Windows 11: bypass Microsoft Account / internet requirement during OOBE
        #[arg(long)]
        win_bypass_msa: bool,
        /// Windows 10/11: pre-create a local Administrator account with this username
        #[arg(long)]
        win_local_user: Option<String>,
        /// Windows 10/11: skip OOBE privacy & telemetry questions
        #[arg(long)]
        win_disable_privacy: bool,
        /// Windows 10/11: disable automatic BitLocker device encryption
        #[arg(long)]
        win_disable_bitlocker: bool,
        /// Windows 11 preset: enable --win-bypass-hw, --win-bypass-msa, --win-disable-privacy, and --win-disable-bitlocker
        #[arg(long)]
        win_defaults: bool,
        /// Windows 10/11: pre-select a specific 1-based edition index from install.wim/esd in autounattend.xml
        #[arg(long)]
        win_edition_index: Option<u32>,
        /// Windows 10/11: inject driver folder(s) or files into $WinPEDriver$ on the USB drive (repeatable)
        #[arg(long = "win-driver")]
        win_driver_dirs: Vec<PathBuf>,
        /// Live Linux: append an ext4 persistence partition of SIZE_MIB MiB after hybrid ISO flashing (0 = all remaining free space)
        #[arg(long)]
        persist_mib: Option<u64>,
        /// Live Linux: custom ext4 persistence volume label (defaults to 'writable' for Ubuntu or 'persistence' for Debian/Kali)
        #[arg(long)]
        persist_label: Option<String>,
        /// Download-to-flash: distro variant when flashing `download:<distro>` (e.g. desktop, live-xfce, workstation)
        #[arg(long)]
        dl_variant: Option<String>,
        /// Download-to-flash: distro version when flashing `download:<distro>` (e.g. 24.04, latest)
        #[arg(long)]
        dl_version: Option<String>,
        /// Download-to-flash: CPU architecture when flashing `download:<distro>` (x86_64 or aarch64)
        #[arg(long, default_value = "x86_64")]
        dl_arch: String,
        /// Download-to-flash: language for `download:windows11` / `download:windows10`
        #[arg(long)]
        dl_lang: Option<String>,
        /// Download-to-flash: directory where downloaded ISOs are cached (defaults to ~/Downloads)
        #[arg(long)]
        dl_dir: Option<PathBuf>,
        /// Download-to-flash: expected SHA-256 hex digest when flashing an `https://...` URL
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Create a Legacy BIOS FreeDOS-compatible bootable USB drive (for BIOS/firmware flashing tools)
    Freedos {
        /// Target whole block device (e.g., /dev/disk4 on macOS, /dev/sdb on Linux)
        target: String,
        /// FAT32 volume label (up to 11 ASCII chars)
        #[arg(long, default_value = "BEAGLE_DOS")]
        label: String,
        /// Optional directory containing upstream FreeDOS KERNEL.SYS & COMMAND.COM (defaults to built-in DOS shell)
        #[arg(long)]
        freedos_dir: Option<PathBuf>,
        /// Extra files or directories (e.g. motherboard BIOS flashers) to copy onto the USB root
        #[arg(long = "copy")]
        extra_paths: Vec<PathBuf>,
        /// Skip read-back SHA-256 verification
        #[arg(long)]
        no_verify: bool,
        /// Eject the device after creation completes
        #[arg(long)]
        eject: bool,
        /// Skip interactive destructive-write confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        /// Allow targeting non-removable/virtual devices (DANGEROUS; still blocks OS root mounts)
        #[arg(long)]
        allow_unsafe: bool,
        /// Create a file-backed virtual USB image of SIZE_MIB MiB (for VM/QEMU testing; no root needed)
        #[arg(long)]
        virtual_size: Option<u64>,
    },
    /// Test a USB drive for counterfeit/fake capacity or bad flash blocks (DESTRUCTIVE)
    Check {
        /// Target whole block device (e.g., /dev/disk4 on macOS, /dev/sdb on Linux)
        target: String,
        /// Check mode: quick (fast fake-capacity/wrap-around probe) or full (100% surface bad-block scan)
        #[arg(long, value_enum, default_value_t = CliCheckMode::Quick)]
        mode: CliCheckMode,
        /// Number of read/write passes (1..=4) when `--mode full` is selected
        #[arg(long, default_value_t = 1)]
        passes: u8,
        /// Skip interactive destructive-write confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        /// Allow checking non-removable/virtual devices (DANGEROUS; still blocks OS root mounts)
        #[arg(long)]
        allow_unsafe: bool,
        /// Test a file-backed virtual USB image of SIZE_MIB MiB (safe dry run; no root needed)
        #[arg(long)]
        virtual_size: Option<u64>,
    },
    /// Watch for real-time USB/block device plug and unplug events
    Watch {
        /// Include internal/system and virtual disks
        #[arg(long)]
        all: bool,
    },
    /// Generate shell completion scripts (bash, zsh, fish, elvish, powershell)
    Completions {
        /// Target shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Download official OS ISOs (Ubuntu, Debian, Fedora, Alpine, Arch, FreeDOS, Windows) with SHA-256 verification
    Download {
        /// Official distro id (ubuntu, debian, fedora, alpine, arch, freedos, windows11, windows10)
        distro: Option<String>,
        /// List curated official OS catalog entries and exit
        #[arg(long)]
        list: bool,
        /// Distro variant (e.g., desktop, server, netinst, live-xfce, workstation, kde, standard, livecd)
        #[arg(long)]
        variant: Option<String>,
        /// Distro version (e.g., 24.04, 22.04, 42, 1.4, latest)
        #[arg(long)]
        version: Option<String>,
        /// Target CPU architecture (x86_64 or aarch64)
        #[arg(long, default_value = "x86_64")]
        arch: String,
        /// ISO language for Windows downloads (e.g., en-US, "English (United States)", Spanish)
        #[arg(long)]
        lang: Option<String>,
        /// Direct HTTPS/HTTP URL to download instead of resolving a catalog distro
        #[arg(long)]
        url: Option<String>,
        /// Expected SHA-256 hex digest (for `--url` or to override upstream checksum)
        #[arg(long)]
        sha256: Option<String>,
        /// Output directory (defaults to ~/Downloads)
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Explicit output file path (overrides `--out-dir` and remote filename)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Only resolve the official download URL and SHA-256 without downloading
        #[arg(long)]
        resolve_only: bool,
        /// Disable HTTP Range resume of partial `.part` files
        #[arg(long)]
        no_resume: bool,
        /// Skip upstream SHA-256 checksum verification
        #[arg(long)]
        no_verify: bool,
        /// Overwrite existing destination file if present
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Create and manage a Ventoy-style Multi-Boot UEFI USB drive (exFAT + pure-Rust UEFI ISO menu)
    Multiboot {
        #[command(subcommand)]
        action: MultibootAction,
    },
    /// Compute MD5, SHA-1, SHA-256, and SHA-512 checksums for a file (and optionally verify against a hash or SHA256SUMS)
    #[command(visible_aliases = ["checksum", "verify"])]
    Hash {
        /// Path to the image or file to hash
        file: PathBuf,
        /// Expected MD5 / SHA-1 / SHA-256 / SHA-512 hex digest to verify against
        #[arg(long, short = 'e')]
        expected: Option<String>,
        /// Path to a GNU or BSD checksum file (e.g. SHA256SUMS) to verify against
        #[arg(long, short = 'c')]
        checksum_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum MultibootAction {
    /// Format a USB drive as a Beagle Multi-Boot UEFI drive (DESTRUCTIVE) and optionally copy initial ISOs
    Init {
        /// Target whole block device (e.g., /dev/disk4 on macOS, /dev/sdb on Linux)
        target: String,
        /// exFAT volume label (up to 11 ASCII chars)
        #[arg(long, default_value = "BEAGLE_MB")]
        label: String,
        /// Initial `.iso` file(s) to copy into `/isos/` (repeatable)
        #[arg(long = "iso")]
        isos: Vec<PathBuf>,
        /// Skip read-back SHA-256 verification
        #[arg(long)]
        no_verify: bool,
        /// Eject the device after initialization completes
        #[arg(long)]
        eject: bool,
        /// Skip interactive destructive-write confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        /// Allow targeting non-removable/virtual devices (DANGEROUS; still blocks OS root mounts)
        #[arg(long)]
        allow_unsafe: bool,
        /// Create a file-backed virtual USB image of SIZE_MIB MiB (for VM/QEMU testing; no root needed)
        #[arg(long)]
        virtual_size: Option<u64>,
    },
    /// List ISOs and free space on an existing Beagle Multi-Boot USB drive (or virtual `.img`)
    List {
        /// Target block device or virtual Multi-Boot `.img` file
        target: String,
    },
    /// Append an additional `.iso` file into `/isos/` on an existing Beagle Multi-Boot USB drive without erasing it
    Add {
        /// Target block device or existing virtual Multi-Boot `.img` file
        target: String,
        /// Path to the `.iso` file to add
        iso: PathBuf,
        /// Skip read-back SHA-256 verification
        #[arg(long)]
        no_verify: bool,
        /// Allow targeting non-removable/virtual devices (DANGEROUS; still blocks OS root mounts)
        #[arg(long)]
        allow_unsafe: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCheckMode {
    Quick,
    Full,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliFlashMode {
    Auto,
    Raw,
    Iso,
}

impl From<CliFlashMode> for FlashMode {
    fn from(value: CliFlashMode) -> Self {
        match value {
            CliFlashMode::Auto => FlashMode::Auto,
            CliFlashMode::Raw => FlashMode::Raw,
            CliFlashMode::Iso => FlashMode::Iso,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTargetSystem {
    Auto,
    Uefi,
    Bios,
}

impl From<CliTargetSystem> for TargetSystem {
    fn from(value: CliTargetSystem) -> Self {
        match value {
            CliTargetSystem::Auto => TargetSystem::Auto,
            CliTargetSystem::Uefi => TargetSystem::Uefi,
            CliTargetSystem::Bios => TargetSystem::Bios,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliIsoFilesystem {
    Auto,
    Fat32,
    Exfat,
}

impl From<CliIsoFilesystem> for IsoFilesystem {
    fn from(value: CliIsoFilesystem) -> Self {
        match value {
            CliIsoFilesystem::Auto => IsoFilesystem::Auto,
            CliIsoFilesystem::Fat32 => IsoFilesystem::Fat32,
            CliIsoFilesystem::Exfat => IsoFilesystem::Exfat,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPartitionScheme {
    Gpt,
    Mbr,
}

impl From<CliPartitionScheme> for PartitionScheme {
    fn from(value: CliPartitionScheme) -> Self {
        match value {
            CliPartitionScheme::Gpt => PartitionScheme::Gpt,
            CliPartitionScheme::Mbr => PartitionScheme::Mbr,
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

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

struct CancelWatcherGuard(Option<Arc<AtomicBool>>);

impl Drop for CancelWatcherGuard {
    fn drop(&mut self) {
        if let Some(stop) = &self.0 {
            stop.store(true, Ordering::Release);
        }
    }
}

fn spawn_cancel_file_watcher(
    path: Option<PathBuf>,
    cancel: &CancelToken,
) -> CancelWatcherGuard {
    let Some(cancel_path) = path else {
        return CancelWatcherGuard(None);
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let token_bg = cancel.clone();
    std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            if cancel_path.exists() {
                token_bg.cancel();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    CancelWatcherGuard(Some(stop))
}

fn run(cli: Cli) -> beagle_core::Result<()> {
    let root_cancel = CancelToken::new();
    let _cancel_watcher = spawn_cancel_file_watcher(cli.cancel_file, &root_cancel);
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
                println!("{}", serde_json::to_string_pretty(&devices).unwrap());
                return Ok(());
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
                println!("{}", serde_json::to_string_pretty(&info).unwrap());
                return Ok(());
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
                    (Box::new(MockBackend::new(vec![mock])), "virtual0".to_string())
                } else {
                    (default_backend(), target.clone())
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

            let cancel = root_cancel.clone();
            let bar_slot: Mutex<Option<ProgressBar>> = Mutex::new(None);

            let reporter = FnProgress(|event: ProgressEvent| {
                if cli.json {
                    if let Ok(line) = serde_json::to_string(&event) {
                        println!("{line}");
                    }
                    return;
                }

                let mut guard = bar_slot.lock().unwrap();
                match event {
                    ProgressEvent::StageChanged { stage, message } => {
                        if let Some(pb) = guard.take() {
                            pb.finish_and_clear();
                        }
                        if stage == FlashStage::Completed {
                            println!("✓ {message}");
                        } else {
                            println!("→ {message}");
                        }
                    }
                    ProgressEvent::BytesProgress {
                        stage,
                        bytes_done,
                        bytes_total,
                        ..
                    } => {
                        let pb = guard.get_or_insert_with(|| {
                            let pb = match bytes_total {
                                Some(total) => ProgressBar::new(total),
                                None => ProgressBar::new_spinner(),
                            };
                            let template = if bytes_total.is_some() {
                                "{prefix:>10} [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}"
                            } else {
                                "{prefix:>10} {spinner} {bytes} ({bytes_per_sec}) {msg}"
                            };
                            pb.set_style(
                                ProgressStyle::with_template(template)
                                    .unwrap()
                                    .progress_chars("=> "),
                            );
                            pb
                        });
                        let prefix = match stage {
                            FlashStage::Downloading => "Download",
                            FlashStage::Writing => "Writing",
                            FlashStage::Verifying => "Verifying",
                            FlashStage::Extracting => "Extracting",
                            FlashStage::SplittingWim => "Split WIM",
                            _ => "Working",
                        };
                        pb.set_prefix(prefix);
                        if let Some(total) = bytes_total {
                            pb.set_length(total);
                        }
                        pb.set_position(bytes_done);
                    }
                    ProgressEvent::FileProgress {
                        path,
                        files_done,
                        files_total,
                    } => {
                        let msg = format!("[{files_done}/{files_total}] {path}");
                        if let Some(pb) = guard.as_ref() {
                            pb.set_message(msg);
                        }
                    }
                    ProgressEvent::Warning { message } => {
                        if let Some(pb) = guard.as_ref() {
                            pb.println(format!("⚠ {message}"));
                        } else {
                            eprintln!("⚠ {message}");
                        }
                    }
                }
            });

            // One-step Download -> Flash when `image` is `download:<distro>` or `http(s)://...`
            let local_image_path: PathBuf = if let Some(distro_str) = image.strip_prefix("download:") {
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
                let dl_rep = downloader.download_url(&image, sha256, &dl_opts, &reporter, &cancel)?;
                dl_rep.output_path
            } else {
                PathBuf::from(&image)
            };

            let engine = FlashEngine::new(backend.as_ref());
            let report = engine.flash(&local_image_path, &resolved_target, &options, &reporter, &cancel)?;

            if let Some(pb) = bar_slot.lock().unwrap().take() {
                pb.finish_and_clear();
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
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
                    (Box::new(MockBackend::new(vec![mock])), "virtual0".to_string())
                } else {
                    (default_backend(), target.clone())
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
            let cancel = root_cancel.clone();
            let reporter = FnProgress(|event: ProgressEvent| {
                if cli.json {
                    if let Ok(line) = serde_json::to_string(&event) {
                        println!("{line}");
                    }
                    return;
                }
                match event {
                    ProgressEvent::StageChanged { stage, message } => {
                        if stage == FlashStage::Completed {
                            println!("✓ {message}");
                        } else {
                            println!("→ {message}");
                        }
                    }
                    ProgressEvent::Warning { message } => eprintln!("⚠ {message}"),
                    _ => {}
                }
            });

            let report = create_freedos_usb(
                backend.as_ref(),
                &resolved_target,
                &opts,
                &reporter,
                &cancel,
            )?;

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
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
                    (Box::new(MockBackend::new(vec![mock])), "virtual0".to_string())
                } else {
                    (default_backend(), target.clone())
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

            let cancel = root_cancel.clone();
            let bar_slot: Mutex<Option<ProgressBar>> = Mutex::new(None);
            let reporter = FnProgress(|event: ProgressEvent| {
                if cli.json {
                    if let Ok(line) = serde_json::to_string(&event) {
                        println!("{line}");
                    }
                    return;
                }
                let mut guard = bar_slot.lock().unwrap();
                match event {
                    ProgressEvent::StageChanged { stage, message } => {
                        if let Some(pb) = guard.take() {
                            pb.finish_and_clear();
                        }
                        if stage == FlashStage::Completed {
                            println!("✓ {message}");
                        } else {
                            println!("→ {message}");
                        }
                    }
                    ProgressEvent::BytesProgress {
                        stage,
                        bytes_done,
                        bytes_total,
                        ..
                    } => {
                        let pb = guard.get_or_insert_with(|| {
                            let bar = match bytes_total {
                                Some(total) => ProgressBar::new(total),
                                None => ProgressBar::new_spinner(),
                            };
                            bar.set_style(
                                ProgressStyle::with_template(
                                    "{prefix:>10.cyan.bold} [{bar:35.green/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
                                )
                                .unwrap()
                                .progress_chars("=> "),
                            );
                            bar
                        });
                        pb.set_prefix(match stage {
                            FlashStage::Writing => "Writing",
                            FlashStage::Verifying => "Verifying",
                            _ => "Checking",
                        });
                        if let Some(total) = bytes_total {
                            pb.set_length(total);
                        }
                        pb.set_position(bytes_done);
                    }
                    ProgressEvent::Warning { message } => {
                        if let Some(pb) = guard.as_ref() {
                            pb.println(format!("⚠ {message}"));
                        } else {
                            eprintln!("⚠ {message}");
                        }
                    }
                    ProgressEvent::FileProgress { .. } => {}
                }
            });

            let report = DiskChecker::new(backend.as_ref()).check(
                &resolved_target,
                &opts,
                &reporter,
                &cancel,
            )?;

            if let Some(pb) = bar_slot.lock().unwrap().take() {
                pb.finish_and_clear();
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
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
            let cancel = root_cancel.clone();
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
                    println!("{}", serde_json::to_string_pretty(&catalog).unwrap());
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
                    println!("{}", serde_json::to_string_pretty(&release).unwrap());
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

            let cancel = root_cancel.clone();
            let bar_slot: Mutex<Option<ProgressBar>> = Mutex::new(None);
            let reporter = FnProgress(|event: ProgressEvent| {
                if cli.json {
                    if let Ok(line) = serde_json::to_string(&event) {
                        println!("{line}");
                    }
                    return;
                }
                let mut guard = bar_slot.lock().unwrap();
                match event {
                    ProgressEvent::StageChanged { stage, message } => {
                        if let Some(pb) = guard.take() {
                            pb.finish_and_clear();
                        }
                        if stage == FlashStage::Completed {
                            println!("✓ {message}");
                        } else {
                            println!("→ {message}");
                        }
                    }
                    ProgressEvent::BytesProgress {
                        stage,
                        bytes_done,
                        bytes_total,
                        ..
                    } => {
                        let pb = guard.get_or_insert_with(|| {
                            let pb = match bytes_total {
                                Some(total) => ProgressBar::new(total),
                                None => ProgressBar::new_spinner(),
                            };
                            let template = if bytes_total.is_some() {
                                "{prefix:>11} [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})"
                            } else {
                                "{prefix:>11} {spinner} {bytes} ({bytes_per_sec})"
                            };
                            pb.set_style(
                                ProgressStyle::with_template(template)
                                    .unwrap()
                                    .progress_chars("=> "),
                            );
                            pb
                        });
                        pb.set_prefix(match stage {
                            FlashStage::Downloading => "Downloading",
                            FlashStage::Verifying => "Verifying",
                            _ => "Working",
                        });
                        if let Some(total) = bytes_total {
                            pb.set_length(total);
                        }
                        pb.set_position(bytes_done);
                    }
                    ProgressEvent::Warning { message } => {
                        if let Some(pb) = guard.as_ref() {
                            pb.println(format!("⚠ {message}"));
                        } else {
                            eprintln!("⚠ {message}");
                        }
                    }
                    ProgressEvent::FileProgress { .. } => {}
                }
            });

            let report = downloader.download(&release, &opts, &reporter, &cancel)?;
            if let Some(pb) = bar_slot.lock().unwrap().take() {
                pb.finish_and_clear();
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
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
                        (default_backend(), target.clone())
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
                let cancel = root_cancel.clone();
                let bar_slot: Mutex<Option<ProgressBar>> = Mutex::new(None);
                let reporter = FnProgress(|event: ProgressEvent| {
                    if cli.json {
                        if let Ok(line) = serde_json::to_string(&event) {
                            println!("{line}");
                        }
                        return;
                    }
                    let mut guard = bar_slot.lock().unwrap();
                    match event {
                        ProgressEvent::StageChanged { stage, message } => {
                            if let Some(pb) = guard.take() {
                                pb.finish_and_clear();
                            }
                            if stage == FlashStage::Completed {
                                println!("✓ {message}");
                            } else {
                                println!("→ {message}");
                            }
                        }
                        ProgressEvent::BytesProgress {
                            stage,
                            bytes_done,
                            bytes_total,
                            ..
                        } => {
                            let pb = guard.get_or_insert_with(|| {
                                let pb = match bytes_total {
                                    Some(total) => ProgressBar::new(total),
                                    None => ProgressBar::new_spinner(),
                                };
                                pb.set_style(
                                    ProgressStyle::with_template(
                                        "{prefix:>10} [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
                                    )
                                    .unwrap()
                                    .progress_chars("=> "),
                                );
                                pb
                            });
                            pb.set_prefix(match stage {
                                FlashStage::Writing => "Copying",
                                FlashStage::Verifying => "Verifying",
                                _ => "Working",
                            });
                            if let Some(total) = bytes_total {
                                pb.set_length(total);
                            }
                            pb.set_position(bytes_done);
                        }
                        ProgressEvent::Warning { message } => {
                            if let Some(pb) = guard.as_ref() {
                                pb.println(format!("⚠ {message}"));
                            } else {
                                eprintln!("⚠ {message}");
                            }
                        }
                        ProgressEvent::FileProgress { .. } => {}
                    }
                });

                let report =
                    init_multiboot_usb(backend.as_ref(), &resolved_target, &opts, &reporter, &cancel)?;
                if let Some(pb) = bar_slot.lock().unwrap().take() {
                    pb.finish_and_clear();
                }

                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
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
                        (default_backend(), target.clone())
                    };
                let status = list_multiboot_usb(backend.as_ref(), &resolved_target)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&status).unwrap());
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
                        println!("ISOs:           (none — copy .iso files into /isos/ or run `beagle multiboot add`)");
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
                        (default_backend(), target.clone())
                    };
                let safety = DeviceSafetyPolicy {
                    allow_unsafe_target: allow_unsafe,
                };
                let cancel = root_cancel.clone();
                let bar_slot: Mutex<Option<ProgressBar>> = Mutex::new(None);
                let reporter = FnProgress(|event: ProgressEvent| {
                    if cli.json {
                        if let Ok(line) = serde_json::to_string(&event) {
                            println!("{line}");
                        }
                        return;
                    }
                    let mut guard = bar_slot.lock().unwrap();
                    match event {
                        ProgressEvent::StageChanged { stage, message } => {
                            if let Some(pb) = guard.take() {
                                pb.finish_and_clear();
                            }
                            if stage == FlashStage::Completed {
                                println!("✓ {message}");
                            } else {
                                println!("→ {message}");
                            }
                        }
                        ProgressEvent::BytesProgress {
                            stage,
                            bytes_done,
                            bytes_total,
                            ..
                        } => {
                            let pb = guard.get_or_insert_with(|| {
                                let pb = match bytes_total {
                                    Some(total) => ProgressBar::new(total),
                                    None => ProgressBar::new_spinner(),
                                };
                                pb.set_style(
                                    ProgressStyle::with_template(
                                        "{prefix:>10} [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
                                    )
                                    .unwrap()
                                    .progress_chars("=> "),
                                );
                                pb
                            });
                            pb.set_prefix(match stage {
                                FlashStage::Writing => "Appending",
                                FlashStage::Verifying => "Verifying",
                                _ => "Working",
                            });
                            if let Some(total) = bytes_total {
                                pb.set_length(total);
                            }
                            pb.set_position(bytes_done);
                        }
                        ProgressEvent::Warning { message } => {
                            if let Some(pb) = guard.as_ref() {
                                pb.println(format!("⚠ {message}"));
                            } else {
                                eprintln!("⚠ {message}");
                            }
                        }
                        ProgressEvent::FileProgress { .. } => {}
                    }
                });

                let report = add_multiboot_iso(
                    backend.as_ref(),
                    &resolved_target,
                    &iso,
                    &safety,
                    !no_verify,
                    &reporter,
                    &cancel,
                )?;
                if let Some(pb) = bar_slot.lock().unwrap().take() {
                    pb.finish_and_clear();
                }

                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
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
            let cancel = root_cancel.clone();
            let bar_slot: Mutex<Option<ProgressBar>> = Mutex::new(None);
            let reporter = FnProgress(|event: ProgressEvent| {
                if cli.json {
                    return;
                }
                let mut guard = bar_slot.lock().unwrap();
                match event {
                    ProgressEvent::BytesProgress {
                        bytes_done,
                        bytes_total,
                        ..
                    } => {
                        let pb = guard.get_or_insert_with(|| {
                            let pb = ProgressBar::new(bytes_total.unwrap_or(0));
                            pb.set_style(
                                ProgressStyle::with_template(
                                    "   Hashing [{bar:35.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec})",
                                )
                                .unwrap()
                                .progress_chars("=> "),
                            );
                            pb
                        });
                        if let Some(total) = bytes_total {
                            pb.set_length(total);
                        }
                        pb.set_position(bytes_done);
                    }
                    ProgressEvent::StageChanged { .. }
                    | ProgressEvent::FileProgress { .. }
                    | ProgressEvent::Warning { .. } => {}
                }
            });

            if let Some(sums_path) = checksum_file {
                let ver = verify_against_checksum_file(&file, &sums_path, &reporter, &cancel)?;
                if let Some(pb) = bar_slot.lock().unwrap().take() {
                    pb.finish_and_clear();
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&ver).unwrap());
                } else {
                    println!("File:      {} ({})", ver.checksums.path.display(), format_bytes(ver.checksums.file_size));
                    println!("Algorithm: {} (from {})", ver.algorithm, sums_path.display());
                    println!("Expected:  {}", ver.expected);
                    println!("Actual:    {}", ver.actual);
                    println!("Result:    {}", if ver.matched { "PASS (MATCH)" } else { "FAIL (MISMATCH)" });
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
                if let Some(pb) = bar_slot.lock().unwrap().take() {
                    pb.finish_and_clear();
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&ver).unwrap());
                } else {
                    println!("File:      {} ({})", ver.checksums.path.display(), format_bytes(ver.checksums.file_size));
                    println!("Algorithm: {}", ver.algorithm);
                    println!("Expected:  {}", ver.expected);
                    println!("Actual:    {}", ver.actual);
                    println!("Result:    {}", if ver.matched { "PASS (MATCH)" } else { "FAIL (MISMATCH)" });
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
            if let Some(pb) = bar_slot.lock().unwrap().take() {
                pb.finish_and_clear();
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&c).unwrap());
            } else {
                println!("File:    {} ({})", c.path.display(), format_bytes(c.file_size));
                println!("MD5:     {}", c.md5);
                println!("SHA-1:   {}", c.sha1);
                println!("SHA-256: {}", c.sha256);
                println!("SHA-512: {}", c.sha512);
                println!("Elapsed: {:.2}s", c.elapsed_ms as f64 / 1000.0);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
