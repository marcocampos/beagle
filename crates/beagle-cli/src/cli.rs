use beagle_core::{FlashMode, IsoFilesystem, PartitionScheme, TargetSystem};
use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "beagle",
    version,
    about = "Cross-platform bootable USB creator for macOS and Linux"
)]
pub(crate) struct Cli {
    /// Emit machine-readable JSON output (NDJSON events during flash)
    #[arg(long, global = true)]
    pub(crate) json: bool,

    /// Internal sentinel file path whose creation triggers cooperative cancellation (used by GUI elevation).
    #[arg(long, global = true, hide = true)]
    pub(crate) cancel_file: Option<PathBuf>,

    /// Internal Unix domain socket path for macOS TCC read-only FD brokering (used by GUI elevation).
    #[arg(long, global = true, hide = true)]
    pub(crate) fd_socket: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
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
    /// Check GitHub Releases for a newer version of Beagle (and optionally download the installer)
    #[command(visible_alias = "update")]
    CheckUpdate {
        /// Download the matching platform installer for the latest release into --out-dir
        #[arg(long)]
        download: bool,
        /// Output directory when --download is used (defaults to ~/Downloads)
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum MultibootAction {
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
pub(crate) enum CliCheckMode {
    Quick,
    Full,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliFlashMode {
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
pub(crate) enum CliTargetSystem {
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
pub(crate) enum CliIsoFilesystem {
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
pub(crate) enum CliPartitionScheme {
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
