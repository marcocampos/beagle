# Beagle Roadmap & Proposed Features

A backlog of proposed features and enhancements to build on top of the current `beagle-core` / `beagle-cli` / `beagle-ffi` foundation.

---

## 1. Windows Bootable USB Enhancements
- [x] **Windows 11 Unattended & Bypass Options (`autounattend.xml`)** — Implemented via `WindowsUnattendOptions` and CLI flags (`--win-bypass-hw`, `--win-bypass-msa`, `--win-local-user`, `--win-disable-privacy`, `--win-disable-bitlocker`, `--win-defaults`).
- [ ] **`exFAT + UEFI:NTFS` Dual-Partition Mode**
  - Optional secondary layout (large exFAT data partition + 1 MiB FAT12/16 `UEFI:NTFS` bootloader partition carrying an exFAT/NTFS UEFI driver) for unmodified `>4 GiB` files or solid LZMS `.esd` images that cannot be split without recompression.
- [ ] **Extended WIM Decompression (`wim_extract.rs`)**
  - Add XPRESS and LZMS chunk decompression alongside the existing pure-Rust LZX decompressor for extracting `bootmgfw.efi` or inspecting arbitrary WIM/ESD archives.
- [ ] **Windows XP USB Boot Hardening**
  - Optional `migrate.inf` generation (drive-letter preservation so XP installs to the internal disk cleanly) and USB boot-start registry tweaks to avoid `STOP 0x7B` across diverse USB host controllers.

## 2. Linux & Utility Image Enhancements
- [ ] **Live Linux Persistent Storage (`--persist-mib`)**
  - Rufus-style persistent partition (`writable` / `casper-rw` ext4) appended after flashing Ubuntu/Debian live ISOs so settings and packages persist across reboots.
- [ ] **Non-Hybrid Legacy BIOS Linux ISOs**
  - Support Syslinux/ISOLINUX installation onto FAT32 for older non-hybrid Linux ISOs.
- [ ] **FreeDOS Bootable USB Mode**
  - Create minimal Legacy BIOS FreeDOS USB sticks for motherboard/firmware flashing tools.

## 3. Verification, Diagnostics & Platform Hardening
- [x] **ISO-Mode File Verification** — Implemented full read-back SHA-256 verification of all extracted/generated/staged files and `.swm` split WIM parts on the target FAT32 volume (enabled by default; `--no-verify` to opt out).
- [ ] **USB Bad-Block / Fake-Capacity Check**
  - Optional read/write pattern verification pass to detect counterfeit or failing flash drives before flashing.
- [ ] **Direct macOS IOKit / DiskArbitration Backend (Optional)**
  - Replace `diskutil` CLI calls with native IOKit/DiskArbitration bindings for faster device hotplug events in GUI apps.
- [x] **Linux Cross-Compilation & CI Pipeline** — Verified `x86_64-unknown-linux-gnu` compilation and clippy cleanliness (plus `BLKFLSBUF` cache invalidation in `LinuxBackend::open_ro`), and added `.github/workflows/ci.yml` covering macOS & Linux clippy, tests, release builds, and C FFI header checks.

## 4. Cross-Platform GUI & Distribution
- [ ] **Cross-Platform Desktop GUI**
  - Build a GUI directly on `beagle-core` (e.g. **Tauri** with TypeScript UI, or native Rust **Slint / Iced / egui**) or via `beagle-ffi` (`include/beagle.h`) for Swift/Qt/Flutter.
  - Add clean privilege elevation helpers (`pkexec`/polkit on Linux, privileged helper/XPC on macOS) leveraging `beagle-core`'s read/write API boundary.
  - Real-time USB hotplug device watcher.
- [ ] **Built-in Official ISO Downloader (Fido-style)**
  - Fetch official Ubuntu, Debian, Fedora, and Windows ISOs directly with automatic upstream SHA-256 verification.
- [ ] **Packaging & Releases**
  - Homebrew formula (`macOS`), `.deb` / `.rpm` / AppImage (`Linux`), and shell completions (`bash`, `zsh`, `fish`).
