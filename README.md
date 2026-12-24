<div align="center">

<img src="packaging/assets/beagle.svg" alt="Beagle Logo" width="112" height="112" />

# Beagle

**A fast, safe, Rufus-inspired bootable USB creator for macOS & Linux — written from scratch in pure Rust.**

[![CI](https://github.com/marcocampos/beagle/actions/workflows/ci.yml/badge.svg)](https://github.com/marcocampos/beagle/actions/workflows/ci.yml)
[![Release](https://github.com/marcocampos/beagle/actions/workflows/release.yml/badge.svg)](https://github.com/marcocampos/beagle/releases)
![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20(x64%20%26%20ARM64)-blue)
![Rust](https://img.shields.io/badge/written%20in-Rust-orange)
![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-green)

[Screenshots](#-screenshots) • [Features](#-features) • [Quick Start](#-quick-start) • [How It Works](#-how-it-works) • [CLI Guide](#-cli-guide) • [Architecture](#-architecture) • [Packaging](#-packaging--releases) • [Testing](#-testing--qemu-boot-suite)

</div>

---

Beagle gives macOS and Linux users the power of **Rufus** and **Ventoy** in one native, zero-external-dependency tool. Flash Windows 11 (with TPM/MSA bypasses, edition selection, and driver injection), create persistent Live Linux drives, build a Multi-Boot UEFI USB carrying multiple ISOs, download verified official OS images, or test counterfeit USB sticks — from either a compact **native desktop GUI** or a scriptable **CLI**.

> [!TIP]
> **Zero external dependencies:** Beagle implements GPT/MBR partitioning, FAT32/exFAT/ext4 formatting, ISO9660/UDF parsing, WIM splitting/decompression (XPRESS/LZX/LZMS/ESD), x86 BIOS bootloaders, and `x86_64`/`aarch64` UEFI drivers completely in-tree — no `wimlib`, `syslinux`, `grub-install`, or `mkfs` required.

---

## 📸 Screenshots

<table>
  <tr>
    <td align="center">
      <img src="docs/screenshots/flash-dark.png" alt="Beagle Flash ISO — Dark Theme" width="380" /><br />
      <sub><b>Flash ISO (Dark Theme)</b> — Windows 11 exFAT + UEFI ESP, edition picker & bypasses</sub>
    </td>
    <td align="center">
      <img src="docs/screenshots/multiboot-dark.png" alt="Beagle Multi-Boot UEFI USB" width="380" /><br />
      <sub><b>Multi-Boot UEFI USB</b> — Ventoy-style multi-ISO drive with in-place append</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/download-dark.png" alt="Beagle Official ISO Downloader" width="380" /><br />
      <sub><b>Official ISO Downloader</b> — Verified catalog &amp; one-click Download &amp; Flash</sub>
    </td>
    <td align="center">
      <img src="docs/screenshots/checksum-light.png" alt="Beagle Checksum Modal — Light Theme" width="380" /><br />
      <sub><b><code>#</code> Checksum Modal (Light Theme)</b> — Single-pass MD5 / SHA-1 / SHA-256 / SHA-512</sub>
    </td>
  </tr>
</table>

---

## ✨ Features

| Category | What Beagle Can Do |
| :--- | :--- |
| **🖥️ Native GUI & CLI** | Compact Rufus-style desktop app (`beagle-gui`, pure Rust `egui`/`eframe` + native file dialogs) with real-time USB hotplug detection, drag-and-drop, Light/Dark themes, and automatic OS privilege elevation (`osascript` on macOS, `pkexec`/Polkit on Linux). Full `--json` / NDJSON CLI (`beagle`) + C FFI library (`beagle.h`). |
| **🪟 Windows 11 / 10 / 7 / Vista / XP** | Pure-UEFI (x64 & ARM64) and Legacy BIOS/CSM boot (auto-selects MBR+BOOTMGR for Vista RTM and 32-bit Windows ISOs, and synthesizes missing Vista/7 UEFI BCD/EFI files). Automatic `install.wim` → `.swm` splitting for FAT32, **or** `--fs exfat` dual-partition mode (no splitting, supports `>4 GiB` `.wim`/`.esd` via Beagle's 9 KiB pure-Rust UEFI exFAT driver). Includes Rufus-style `autounattend.xml` bypasses, WIM/ESD **edition picker**, **`$WinPEDriver$` driver slipstreaming**, and Windows XP USB boot hardening. |
| **🐧 Linux & Persistence** | Direct raw/DD flashing with transparent `.gz`, `.xz`, `.zst` decompression. Appends a formatted `ext4` persistence partition (`--persist-mib`, Ubuntu `writable` / Debian `persistence` + `/persistence.conf`). Pure-x86 `BGLINUX.SYS` bootloader for non-hybrid Legacy BIOS Linux ISOs. |
| **🗂️ Multi-Boot UEFI USB** | Ventoy-style multi-ISO USB (`beagle multiboot`) using exFAT + Beagle's pure-Rust dual-arch (`x86_64` & `aarch64`) UEFI boot menu. Supports virtual El Torito / Hybrid ESP ISO booting and **in-place ISO appending** without erasing existing ISOs. |
| **⬇️ Official ISO Downloader** | Built-in catalog (`beagle download` + GUI **Download** tab) that dynamically resolves official release links and upstream SHA-256 checksums for **Ubuntu, Debian, Fedora, Alpine, Arch, FreeDOS, and Windows 10/11** with HTTP Range resume, automatic verification, and **one-step Download → Flash** (`beagle flash download:ubuntu /dev/disk4`). |
| **#️⃣ Checksum Calculator** | Single-pass **MD5, SHA-1, SHA-256, and SHA-512** calculator and verifier (`beagle hash <file> [--expected <hex> | --checksum-file SHA256SUMS]`), plus a Rufus-style **`#`** checksum & live-verify modal directly inside `beagle-gui`. |
| **💾 FreeDOS & Diagnostics** | Create Legacy BIOS FreeDOS bootable USBs (`beagle freedos`) for motherboard BIOS updates (built-in 16-bit DOS shell or upstream FreeDOS). Test USB drives for **counterfeit/fake capacity** (`beagle check --mode quick`) or **bad NAND blocks** (`--mode full --passes 1..4`). |
| **🛡️ Built-In Safety** | Always blocks OS root/system disks, read-only media, and virtual/loop devices by default, and verifies every written file or raw image with read-back **SHA-256** verification. |

---

## 🚀 Quick Start

### Download Pre-Built Releases

Grab the latest installers from [**GitHub Releases**](https://github.com/marcocampos/beagle/releases):

- **macOS (Apple Silicon & Intel Universal)**: Download `Beagle-<version>-macos-universal.dmg` and drag **Beagle.app** into `/Applications` (click **Install CLI** in the app header to add `beagle` to your `PATH` automatically, or install via the Homebrew `beagle-gui.rb` cask which links `beagle` automatically).
- **Linux (`x86_64` & `aarch64`)**: Download `.deb` (Debian/Ubuntu) or `.rpm` (Fedora/RHEL) — both install `beagle-gui` and `beagle` onto `/usr/bin` — or run the portable `.AppImage` (pass `--cli` for CLI mode, or click **Install CLI** in the app header).

### Build from Source

```bash
git clone https://github.com/marcocampos/beagle.git
cd beagle
cargo build --release --workspace
```

### Launch the Desktop GUI

```bash
# Prompts for administrator privileges automatically only when you click Start
./target/release/beagle-gui

# Or open an ISO directly in the GUI
./target/release/beagle-gui ~/Downloads/ubuntu-24.04.3-desktop-amd64.iso
```

---

## ⚙️ How It Works

### Smart Flashing Pipeline

When you run `beagle flash <image> <device>` (or click **Start Flash** in the GUI), Beagle inspects the image headers and automatically picks the safest, most compatible boot layout:

```mermaid
flowchart LR
    IMG["Source Image (.iso / .img / .gz / .xz / .zst)"] --> INSP["Inspect Headers & WIM Manifest"]
    INSP -->|"Hybrid Linux ISO or Raw .img"| RAW["Raw Sector-Aligned Stream (4 MiB)"]
    RAW -->|"--persist-mib"| PERSIST["Append ext4 Persistence Partition"]
    RAW --> VER["Read-Back SHA-256 Verify"]
    PERSIST --> VER

    INSP -->|"Windows 7/10/11 (FAT32)"| FAT["GPT or MBR + FAT32 + Auto WIM Split"]
    INSP -->|"Windows 10/11 (--fs exfat or >4 GiB .esd)"| EXF["Dual-Partition GPT: exFAT + 2 MiB UEFI ESP"]
    INSP -->|"Windows XP / 2003"| XP["MBR + FAT32 + NTLDR VBR + USB Hardening"]
    INSP -->|"Non-Hybrid Legacy Linux ISO"| LIN["MBR + FAT32 + BGLINUX.SYS Bootloader"]

    FAT --> WINOPT["Optional autounattend.xml & $WinPEDriver$"]
    EXF --> WINOPT
    WINOPT --> VER
    XP --> VER
    LIN --> VER
```

### Dual-Partition UEFI `exFAT` & Multi-Boot Sequence

Most UEFI firmwares can only read FAT12/FAT16/FAT32 natively, which has a 4 GiB single-file limit. Beagle solves this with a tiny **2 MiB FAT12 EFI System Partition** carrying our pure-Rust `#![no_std]` UEFI binaries (`BOOTX64.EFI` for PCs + `BOOTAA64.EFI` for ARM64):

```mermaid
sequenceDiagram
    participant FW as UEFI Firmware (x64 / ARM64)
    participant ESP as Partition 2: 2 MiB FAT12 ESP
    participant DRV as Beagle Pure-Rust UEFI Driver / Menu
    participant DATA as Partition 1: exFAT Data Volume

    FW->>ESP: Boot \EFI\BOOT\BOOTX64.EFI (or BOOTAA64.EFI)
    ESP->>DRV: Execute Beagle UEFI binary (9–18 KiB)
    DRV->>DATA: Locate sibling exFAT partition via BlockIo + DevicePath
    DRV->>DATA: Install EFI_SIMPLE_FILE_SYSTEM_PROTOCOL (read-only exFAT)
    alt Single-OS exFAT Mode
        DRV->>DATA: Chainload \EFI\BOOT\BOOTX64.EFI (e.g., Windows Setup)
    else Multi-Boot Mode
        DRV->>DATA: Scan \isos\*.iso & render interactive UEFI Menu
        DRV->>DATA: Mount virtual ISO BlockIo + El Torito / Hybrid ESP via FatDxe
        DRV->>FW: LoadImage & StartImage on selected OS bootloader
    end
```

---

## 💻 CLI Guide

### 1. Discover Drives & Inspect Images

```bash
# List removable USB / SD drives (use --all to include internal disks, --json for scripts)
beagle list
beagle watch

# Inspect any ISO/IMG — shows format, Windows editions inside install.wim/esd, and recommended mode
beagle inspect ~/Downloads/Windows_11_25H2_English_x64.iso
```

### 2. Download Official OS ISOs (SHA-256 Verified)

```bash
# View the built-in official OS catalog
beagle download --list

# Resolve & download with automatic HTTP Range resume and upstream SHA-256 verification
beagle download ubuntu --variant desktop --version 24.04
beagle download debian --variant live-xfce
beagle download fedora --variant workstation
beagle download alpine --variant standard
beagle download arch
beagle download freedos
beagle download windows11 --lang en-US

# Download and flash in a single command (official catalog or direct HTTPS URL)
sudo beagle flash download:ubuntu /dev/disk4 --dl-variant desktop --dl-version 24.04
sudo beagle flash https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/alpine-standard-3.25.1-x86_64.iso /dev/disk4

# Compute MD5, SHA-1, SHA-256, and SHA-512 checksums or verify against SHA256SUMS
beagle hash ~/Downloads/ubuntu-24.04.5.1-desktop-amd64.iso
beagle hash ~/Downloads/ubuntu-24.04.5.1-desktop-amd64.iso --checksum-file SHA256SUMS
```

### 3. Flash Windows (UEFI x64/ARM64 & Legacy BIOS)

```bash
# Windows 11 on exFAT + dual-arch UEFI ESP (no WIM split), bypasses, edition #6 (Pro), & NVMe drivers
sudo beagle flash --fs exfat \
  --win-defaults --win-local-user marco \
  --win-edition-index 6 \
  --win-driver ./nvme_vmd_drivers \
  Win11_25H2.iso /dev/disk4

# Windows 7 / 10 / 11 on FAT32 (auto-splits >4 GiB install.wim into .swm parts)
sudo beagle flash --win-defaults Win11_25H2.iso /dev/disk4

# Legacy BIOS + UEFI dual-boot (MBR + pure-x86 BOOTMGR VBR)
sudo beagle flash --bios Win7_Ultimate_x64.iso /dev/disk4

# Windows XP SP3 Legacy BIOS (auto-stages $WIN_NT$.~BT, migrate.inf, and USB boot-start drivers)
sudo beagle flash WinXP_SP3.iso /dev/disk4
```

### 4. Flash Linux & Persistent Live USBs

```bash
# Hybrid Linux ISO or compressed .img.xz / .img.zst (auto-selects raw mode + SHA-256 verify)
sudo beagle flash ubuntu-24.04.3-desktop-amd64.iso /dev/disk4 --eject

# Live Linux with a 4 GiB ext4 persistence partition (use 0 to claim all remaining free space)
sudo beagle flash debian-live-13-amd64-xfce.iso /dev/sdb --persist-mib 4096

# Non-hybrid Legacy BIOS Linux ISO (FAT32 + pure-x86 BGLINUX.SYS bzImage bootloader)
sudo beagle flash --mode iso --bios older-linux.iso /dev/sdb
```

### 5. Multi-Boot UEFI USB (Ventoy-Style)

```bash
# Format once with exFAT + Beagle's dual-arch UEFI Multi-Boot Menu and copy initial ISOs
sudo beagle multiboot init /dev/disk4 --iso ubuntu-24.04.iso --iso debian-live.iso

# Append another ISO later in-place without erasing existing ISOs
sudo beagle multiboot add /dev/disk4 fedora-workstation.iso

# List installed ISOs and remaining free space
beagle multiboot list /dev/disk4
```

### 6. FreeDOS & USB Fake-Capacity / Bad-Block Diagnostics

```bash
# Create a Legacy BIOS FreeDOS bootable USB with motherboard BIOS flash tools
sudo beagle freedos /dev/disk4 --copy ./BIOS_UPDATE/

# Quick fake-capacity / wrap-around probe (~1–5 s, destructive)
sudo beagle check /dev/disk4 --mode quick

# Full 100% surface bad-block scan (1–4 passes, destructive)
sudo beagle check /dev/disk4 --mode full --passes 2
```

### 7. Shell Completions

```bash
beagle completions zsh  > ~/.zsh/completions/_beagle
beagle completions bash > ~/.local/share/bash-completion/completions/beagle
beagle completions fish > ~/.config/fish/completions/beagle.fish
```

---

## 🏗️ Architecture

Beagle separates all disk, filesystem, ISO, WIM, downloader, and bootloader logic into a pure GUI-agnostic core library (`beagle-core`) so the CLI, native GUI, and third-party C/Swift/Qt/Electron apps share the exact same verified engine:

```mermaid
flowchart TB
    subgraph UI["User Interfaces & Bindings"]
        GUI["beagle-gui (Native egui/eframe + rfd)"]
        CLI["beagle-cli (CLI + Progress + NDJSON)"]
        FFI["beagle-ffi (C ABI + beagle.h)"]
    end

    subgraph CORE["beagle-core (Pure Rust Engine)"]
        FLASH["Flash & Verify Engine"]
        ISO["ISO9660 / UDF / WIM / ESD"]
        FS["FAT32 / exFAT / ext4 / GPT / MBR"]
        MB["Multi-Boot & FreeDOS"]
        DL["Official ISO Downloader (rustls)"]
        DIAG["Fake-Capacity & Bad-Block Checker"]
    end

    subgraph PLAT["Platform Backends & Embedded Bootloaders"]
        MAC["macOS: IOKit + DiskArbitration + /dev/rdiskN"]
        LIN["Linux: sysfs + umount2 + BLKRRPART/BLKFLSBUF"]
        MOCK["MockBackend (File-Backed Virtual USB)"]
        UEFI["uefi-exfat & uefi-multiboot (x64 + ARM64)"]
        BIOS["16-bit x86 MBR / VBR / BGLINUX / DOS Shell"]
    end

    GUI --> CORE
    CLI --> CORE
    FFI --> CORE
    CORE --> PLAT
```

### Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| [`crates/beagle-core`](crates/beagle-core) | Pure-Rust library: device discovery, safety guardrails, raw/ISO/exFAT/Multi-Boot/FreeDOS writers, WIM/ESD parser & decompressor, `ext4` persistence, diagnostics, and HTTPS ISO downloader. |
| [`crates/beagle-cli`](crates/beagle-cli) | Thin CLI binary (`beagle`) with progress bars, safety confirmation prompts, shell completions, and `--json` / NDJSON output. |
| [`crates/beagle-gui`](crates/beagle-gui) | Native Rufus-style desktop app (`beagle-gui`) with live USB hotplug, drag-and-drop, persistent prefs, embedded icon, and OS-native elevation. |
| [`crates/beagle-ffi`](crates/beagle-ffi) | C-ABI dynamic/static library + [`include/beagle.h`](crates/beagle-ffi/include/beagle.h) for embedding Beagle in Swift, Qt, Flutter, Tauri, or Electron apps. |
| [`uefi-exfat`](uefi-exfat) | Standalone `#![no_std]` pure-Rust UEFI exFAT driver, chainloader, and Multi-Boot Menu compiled for both `x86_64-unknown-uefi` and `aarch64-unknown-uefi`. |

---

## 📦 Packaging & Releases

All distribution scripts and metadata live under [`packaging/`](packaging/):

| Platform | Command | Output Artifacts |
| :--- | :--- | :--- |
| **macOS** | `packaging/scripts/package-macos.sh` | Signed `Beagle.app` `.dmg` (single-arch or `--arch universal`), `.tar.gz`, Homebrew Formula & Cask ([`packaging/homebrew/`](packaging/homebrew/)). |
| **Debian / Ubuntu** | `packaging/scripts/package-deb.sh` | `.deb` with `.desktop`, SVG/PNG icons, AppStream XML, Polkit policy (`pkexec`), man page, and shell completions. |
| **Fedora / RHEL** | `packaging/scripts/package-rpm.sh` | `.rpm` built via [`beagle.spec`](packaging/linux/beagle.spec). |
| **Portable Linux** | `packaging/scripts/package-appimage.sh` | `.AppImage` bundling both `beagle-gui` and `beagle` CLI (`--cli`). |

Pushing a version tag (`v*`) automatically triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to build macOS Universal + Linux `x86_64` & `aarch64` packages, `SHA256SUMS.txt`, and pre-rendered Homebrew Formula/Cask files.

---

## 🧪 Testing & QEMU Boot Suite

All unit and integration tests run safely against file-backed `MockDevice` images without touching real disks:

```bash
cargo test --workspace
```

### Automated Headless QEMU Boot Tests (Legacy BIOS + UEFI + Multi-Boot)

With QEMU installed (`brew install qemu` on macOS or `apt install qemu-system-x86 ovmf` on Linux), run the headless boot regression suite (also executed automatically in CI on every push and PR):

```bash
# Boots 3 virtual USB drives live in QEMU:
#   1. Legacy BIOS FreeDOS USB (verifies VGA C:\> prompt & live DIR output)
#   2. UEFI exFAT + pure-Rust UEFI:EXFAT chainloader under OVMF
#   3. UEFI Multi-Boot Menu listing multiple ISOs & mounting virtual El Torito ESP
python3 scripts/ci_qemu_boot_test.py

# Boot-test any real Windows or Linux ISO into a virtual USB disk with VGA screenshots
python3 scripts/boot_test.py --iso Win11_25H2.iso --firmware uefi --size-mib 8192 --out-dir /tmp/beagle-win11
python3 scripts/boot_test.py --iso Win7_x64.iso --firmware bios --bios-flag --size-mib 4096 --out-dir /tmp/beagle-win7
```

---

## 🤖 Built with LLMs

> [!NOTE]
> **Transparency notice:** This project was designed, implemented, and tested with the assistance of Large Language Models (LLMs), guided by human direction, real-hardware testing, and automated unit, integration, and QEMU BIOS/UEFI boot test suites. Because Beagle performs low-level block device writes, always verify your target device and back up important data before flashing.

---

## 📄 License

Dual-licensed under either [**MIT**](https://opensource.org/licenses/MIT) or [**Apache-2.0**](https://www.apache.org/licenses/LICENSE-2.0), at your option.
