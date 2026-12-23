# Beagle

A cross-platform, Rufus-inspired bootable USB creator for **macOS** and **Linux**, written in **Rust** with a GUI-agnostic library architecture.

## Workspace Layout

- **`crates/beagle-core`** — Pure Rust library with zero terminal/UI coupling:
  - **Device discovery, hotplug & safety guardrails** (`macOS` natively via `IOKit` + `DiskArbitration` + `getfsstat` in ~9 ms with real-time hotplug callbacks + `/dev/rdiskN` + `F_NOCACHE`, with `diskutil` fallback; `Linux` via `/sys/block` + `/proc/mounts` + `umount2`/`BLKRRPART`/`BLKFLSBUF`; plus `MockBackend` for safe testing).
  - **USB bad-block & fake-capacity diagnostics** — Fast power-of-2 boundary & wrap-around fake-drive detector (`beagle check --mode quick`) plus multi-pass 100% surface bad-block scanner (`beagle check --mode full --passes 1..4`) with read/write throughput metrics.
  - **Linux & utility USB modes** — Pure-Rust `ext4` persistence partition appender (`--persist-mib` / `--persist-label` supporting Ubuntu `writable` and Debian `persistence` + `/persistence.conf` on MBR and GPT hybrid ISOs), pure-x86 Legacy BIOS Linux `bzImage` bootloader (`BGLINUX.SYS`, 1.4 KiB) for non-hybrid ISOLINUX/SYSLINUX ISOs, and Legacy BIOS FreeDOS-compatible bootable USB mode (`beagle freedos`, with built-in DOS shell or upstream FreeDOS `KERNEL.SYS`).
  - **Image inspection & transparent decompression** — Detects raw MBR/GPT `.img`, hybrid Linux ISOs, Windows 7/10/11 UDF ISOs (including `>4 GiB install.wim`), Windows XP/2003 Legacy BIOS ISOs, and streams `.gz`, `.xz`, and `.zst` compressed images on the fly.
  - **Raw / DD flashing & read-back verification** — Sector-aligned 4 MiB streaming I/O with live SHA-256 verification, throughput events, and cooperative cancellation.
  - **Built-in official ISO downloader** — Dynamically resolves official release links and upstream SHA-256 checksums for Ubuntu, Debian, Fedora, Alpine Linux, Arch Linux, FreeDOS, and Windows 10/11 (plus direct custom HTTPS URLs) with HTTP Range resume and automatic SHA-256 verification (`beagle download` + `beagle-gui` **Download ISO** tab).
  - **Windows bootable USB mode (UEFI x64/ARM64 & Legacy BIOS, zero external tools)** — Pure-Rust GPT/MBR partitioning (including custom 16-bit x86 Stage-0 MBR + FAT32 Stage-1/Stage-2 VBR bootloaders for `BOOTMGR` and `NTLDR`), direct block-level FAT32 (`fatfs`) and pure-Rust **exFAT + 2 MiB dual-arch UEFI ESP** mode (with Beagle's pure-Rust `x86_64` & `aarch64` UEFI exFAT driver/chainloader in [`uefi-exfat/`](uefi-exfat/) for unmodified `>4 GiB` files and `.esd` images), pure-Rust ISO9660/Joliet + UDF 1.02 reader, pure-Rust WIM splitting (`install.wim` → `install.swm`, …), WIM/ESD XML edition inspector (`--win-edition-index`), `$WinPEDriver$` driver slipstreaming (`--win-driver`), XPRESS/LZX/LZMS/solid-ESD extraction, Windows XP `$WIN_NT$.~BT` + `migrate.inf` + USB boot-start hardening, Windows 11 `autounattend.xml` bypass generation, and post-extraction read-back SHA-256 verification.
  - **Multi-Boot UEFI USB mode (Ventoy-style)** — Pure-Rust dual-arch (`x86_64` + `aarch64`) UEFI Multi-Boot Menu & Virtual ISO / El Torito EFI chainloader on exFAT (`beagle multiboot init|list|add` + **Multi-Boot** GUI tab) supporting in-place ISO appending without erasing existing ISOs.
- **`crates/beagle-cli`** — Thin CLI binary (`beagle`) with progress bars, safety confirmation prompts, and `--json` / NDJSON output.
- **`crates/beagle-gui`** — Native pure-Rust Rufus-style desktop GUI (`beagle-gui`, built on `eframe`/`egui` + `rfd`) with live USB hotplug detection, drag-and-drop image inspection, Flash/Check/FreeDOS tabs, and OS-native privilege elevation (`osascript` on macOS, `pkexec` on Linux).
- **`crates/beagle-ffi`** — C-ABI dynamic/static library + [`include/beagle.h`](crates/beagle-ffi/include/beagle.h) for embedding in third-party GUIs (Swift, Qt/C++, Electron, Flutter, or Tauri).
- **`uefi-exfat`** — Standalone `#![no_std]` pure-Rust `x86_64-unknown-uefi` read-only exFAT `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` driver & chainloader embedded into `beagle-core` (zero third-party blobs).

## Usage

```bash
# Build CLI and native desktop GUI
cargo build --release --workspace

# Launch the native desktop GUI (prompts for admin privileges automatically on Start)
./target/release/beagle-gui

# List removable USB/SD drives (--all includes internal/system disks)
./target/release/beagle list
./target/release/beagle list --all --json

# Inspect an ISO or compressed disk image
./target/release/beagle inspect ~/Downloads/Win11_24H2_English_x64.iso
./target/release/beagle inspect ~/Downloads/ubuntu-24.04.iso --json

# Flash a Linux hybrid ISO with an appended 4 GiB ext4 persistence partition (Ubuntu 'writable' / Debian 'persistence')
sudo ./target/release/beagle flash ubuntu-24.04.iso /dev/disk4 --persist-mib 4096

# Flash a non-hybrid Legacy BIOS Linux ISO (FAT32 + pure-x86 BGLINUX.SYS bzImage bootloader)
sudo ./target/release/beagle flash --mode iso --bios older-linux.iso /dev/disk4

# Create a Legacy BIOS FreeDOS-compatible bootable USB with motherboard BIOS flash tools
sudo ./target/release/beagle freedos /dev/disk4 --copy ./BIOS_UPDATE/

# Flash a Linux hybrid ISO or .img.xz (auto-selects raw mode + SHA-256 verify)
sudo ./target/release/beagle flash ubuntu-24.04.iso /dev/disk4 --eject

# Flash Windows 7/10/11 for pure UEFI (GPT + FAT32 + auto WIM split + SHA-256 verify)
sudo ./target/release/beagle flash Win11_25H2.iso /dev/disk4

# Flash Windows 11 onto exFAT + 2 MiB dual-arch UEFI ESP (x64 & ARM64) with edition pre-selection & driver injection
sudo ./target/release/beagle flash --fs exfat --win-defaults --win-local-user marco --win-edition-index 6 --win-driver ./nvme_vmd_drivers Win11_25H2.iso /dev/disk4

# Create and manage a Ventoy-style Multi-Boot UEFI USB drive (exFAT + pure-Rust UEFI ISO menu)
sudo ./target/release/beagle multiboot init /dev/disk4 --iso ubuntu-24.04.iso --iso debian-live.iso
sudo ./target/release/beagle multiboot add /dev/disk4 fedora-workstation.iso
./target/release/beagle multiboot list /dev/disk4

# Flash Windows 11 with Rufus-style autounattend.xml bypasses on FAT32
sudo ./target/release/beagle flash --win-defaults --win-local-user marco Win11_25H2.iso /dev/disk4

# Or enable individual Windows 11 bypasses (and skip verification with --no-verify if desired)
sudo ./target/release/beagle flash --win-bypass-hw --win-bypass-msa Win11_25H2.iso /dev/disk4

# Flash Windows 7/10/11 for Legacy BIOS + UEFI dual-boot (MBR + BOOTMGR VBR + UEFI)
sudo ./target/release/beagle flash --bios Win7_Ultimate_x64.iso /dev/disk4

# Flash Windows XP SP3 for Legacy BIOS (auto-selects MBR + NTLDR VBR + root staging)
sudo ./target/release/beagle flash WinXP_SP3.iso /dev/disk4

# Check a USB drive for counterfeit/fake capacity (quick) or bad flash blocks (full)
sudo ./target/release/beagle check /dev/disk4 --mode quick
sudo ./target/release/beagle check /dev/disk4 --mode full --passes 2

# Watch for real-time USB plug/unplug events (native DiskArbitration on macOS)
./target/release/beagle watch

# List and download official OS ISOs with automatic upstream SHA-256 verification
./target/release/beagle download --list
./target/release/beagle download ubuntu --variant desktop --version 24.04
./target/release/beagle download debian --variant live-xfce
./target/release/beagle download fedora --variant workstation
./target/release/beagle download alpine --variant standard
./target/release/beagle download windows11 --lang en-US

# Generate shell completions (bash, zsh, fish, elvish, powershell)
./target/release/beagle completions zsh > ~/.zsh/completions/_beagle
./target/release/beagle completions bash > ~/.local/share/bash-completion/completions/beagle
./target/release/beagle completions fish > ~/.config/fish/completions/beagle.fish
```

## Packaging & Releases

Packaging scripts and distribution metadata live under [`packaging/`](packaging/):

- **macOS (`.app` + `.dmg` + `.tar.gz` + Homebrew)**:
  ```bash
  cargo build --release --workspace
  packaging/scripts/package-macos.sh
  ```
  Produces `dist/Beagle-<version>-macos-<arch>.dmg` (containing `Beagle.app` with both `beagle-gui` and `beagle`, ad-hoc or Developer ID signed) and `dist/beagle-<version>-macos-<arch>.tar.gz`. Homebrew templates are provided in [`packaging/homebrew/beagle.rb`](packaging/homebrew/beagle.rb) (Formula) and [`packaging/homebrew/beagle-gui.rb`](packaging/homebrew/beagle-gui.rb) (Cask).
- **Linux (`.deb`, `.rpm`, `.AppImage`, `.tar.gz`)**:
  ```bash
  cargo build --release --workspace
  packaging/scripts/package-deb.sh
  packaging/scripts/package-rpm.sh
  packaging/scripts/package-appimage.sh
  packaging/scripts/package-linux-tarball.sh
  ```
  Packages include desktop integration (`beagle-gui.desktop`), SVG/PNG icons, AppStream metadata, a Polkit policy (`io.github.beagle.policy` for `pkexec`), `beagle.1` man page, and `bash`/`zsh`/`fish` shell completions.
- **Automated Releases**: Pushing a Git tag matching `v*` (e.g. `v0.1.0`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to build macOS Universal `.dmg` + tarballs, Linux `.deb` / `.rpm` / `.AppImage` / `.tar.gz`, and `SHA256SUMS.txt`.

## Running Tests

All unit and integration tests run safely against file-backed `MockDevice` images without touching real disks:

```bash
cargo test --workspace
```

### Automated QEMU Boot Testing (BIOS & UEFI)

With `qemu` installed (`brew install qemu` on macOS or `apt install qemu-system-x86 ovmf` on Linux), you can run the headless CI regression suite (which live-boots both Legacy BIOS FreeDOS and UEFI `exFAT + UEFI:EXFAT` virtual USB images) or boot-test any custom ISO:

```bash
# Headless CI boot regression suite (Legacy BIOS FreeDOS + UEFI exFAT chainloader)
python3 scripts/ci_qemu_boot_test.py

# Legacy BIOS test (SeaBIOS + virtual USB storage)
python3 scripts/boot_test.py --iso Win7_x64.iso --firmware bios --bios-flag --size-mib 4096 --out-dir /tmp/beagle-win7

# UEFI test (EDK2/OVMF x86_64 + virtual USB storage)
python3 scripts/boot_test.py --iso Win11_25H2.iso --firmware uefi --size-mib 8192 --out-dir /tmp/beagle-win11
```
