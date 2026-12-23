# Beagle Roadmap & Proposed Features

A backlog of proposed features and enhancements to build on top of the current `beagle-core` / `beagle-cli` / `beagle-ffi` foundation.

---

## 1. Windows Bootable USB Enhancements
- **Windows 11 Unattended & Bypass Options (`autounattend.xml`)**
  - Rufus-style flags/options to generate `autounattend.xml` on the target USB:
    - Bypass TPM 2.0, Secure Boot, and 4 GiB RAM hardware requirements (`LabConfig` registry keys).
    - Bypass mandatory Microsoft Account (MSA) / internet requirement during OOBE.
    - Pre-create a local administrator account with matching regional/keyboard settings.
    - Disable telemetry/privacy questions and automatic BitLocker device encryption.
- **`exFAT + UEFI:NTFS` Dual-Partition Mode**
  - Optional secondary layout (large exFAT data partition + 1 MiB FAT12/16 `UEFI:NTFS` bootloader partition carrying an exFAT/NTFS UEFI driver) for unmodified `>4 GiB` files or solid LZMS `.esd` images that cannot be split without recompression.
- **Extended WIM Decompression (`wim_extract.rs`)**
  - Add XPRESS and LZMS chunk decompression alongside the existing pure-Rust LZX decompressor for extracting `bootmgfw.efi` or inspecting arbitrary WIM/ESD archives.
- **Windows XP USB Boot Hardening**
  - Optional `migrate.inf` generation (drive-letter preservation so XP installs to the internal disk cleanly) and USB boot-start registry tweaks to avoid `STOP 0x7B` across diverse USB host controllers.

## 2. Linux & Utility Image Enhancements
- **Live Linux Persistent Storage (`--persist-mib`)**
  - Rufus-style persistent partition (`writable` / `casper-rw` ext4) appended after flashing Ubuntu/Debian live ISOs so settings and packages persist across reboots.
- **Non-Hybrid Legacy BIOS Linux ISOs**
  - Support Syslinux/ISOLINUX installation onto FAT32 for older non-hybrid Linux ISOs.
- **FreeDOS Bootable USB Mode**
  - Create minimal Legacy BIOS FreeDOS USB sticks for motherboard/firmware flashing tools.

## 3. Verification, Diagnostics & Platform Hardening
- **ISO-Mode File Verification**
  - Optional post-extraction SHA-256 verification for `Iso` mode (raw mode already performs full read-back SHA-256 verification).
- **USB Bad-Block / Fake-Capacity Check**
  - Optional read/write pattern verification pass to detect counterfeit or failing flash drives before flashing.
- **Direct macOS IOKit / DiskArbitration Backend (Optional)**
  - Replace `diskutil` CLI calls with native IOKit/DiskArbitration bindings for faster device hotplug events in GUI apps.
- **Linux Cross-Compilation & CI Pipeline**
  - Automated CI for macOS (`aarch64`/`x86_64`) and Linux (`x86_64`/`aarch64`), including unit tests and headless QEMU BIOS/UEFI boot smoke tests via `scripts/boot_test.py`.

## 4. Cross-Platform GUI & Distribution
- **Cross-Platform Desktop GUI**
  - Build a GUI directly on `beagle-core` (e.g. **Tauri** with TypeScript UI, or native Rust **Slint / Iced / egui**) or via `beagle-ffi` (`include/beagle.h`) for Swift/Qt/Flutter.
  - Add clean privilege elevation helpers (`pkexec`/polkit on Linux, privileged helper/XPC on macOS) leveraging `beagle-core`'s read/write API boundary.
  - Real-time USB hotplug device watcher.
- **Built-in Official ISO Downloader (Fido-style)**
  - Fetch official Ubuntu, Debian, Fedora, and Windows ISOs directly with automatic upstream SHA-256 verification.
- **Packaging & Releases**
  - Homebrew formula (`macOS`), `.deb` / `.rpm` / AppImage (`Linux`), and shell completions (`bash`, `zsh`, `fish`).
