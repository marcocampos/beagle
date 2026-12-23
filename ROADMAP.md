# Beagle Roadmap & Proposed Features

A backlog of proposed features and enhancements to build on top of the current `beagle-core` / `beagle-cli` / `beagle-ffi` foundation.

---

## 1. Windows Bootable USB Enhancements
- [x] **Windows 11 Unattended & Bypass Options (`autounattend.xml`)** — Implemented via `WindowsUnattendOptions` and CLI flags (`--win-bypass-hw`, `--win-bypass-msa`, `--win-local-user`, `--win-disable-privacy`, `--win-disable-bitlocker`, `--win-defaults`).
- [x] **`exFAT + UEFI:EXFAT` Dual-Partition Mode** — Implemented pure-Rust exFAT formatter/writer/verifier (`partition/exfat.rs`), GPT/MBR dual-partition layout (`create_dual_exfat_uefi_partitions`), standalone 9 KiB `#![no_std]` pure-Rust UEFI `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` exFAT driver & chainloader (`uefi-exfat/`), `--fs exfat` / auto-upgrade for `>4 GiB` `.esd`/non-WIM files, and optional `--uefi-esp-efi` custom override. Verified booting Windows 11 25H2 with an unsplit 6.8 GiB `install.wim` live in QEMU/OVMF.
- [x] **Extended WIM Decompression (`wim_extract.rs`)** — Added pure-Rust XPRESS (MS-XCA LZ77+Huffman), LZMS (range decoder + adaptive Huffman + LZ77/delta + x86 filter), and solid `.esd` container extraction alongside LZX.
- [x] **Windows XP USB Boot Hardening** — Implemented `migrate.inf` drive-letter pinning (`\DosDevices\U:` via exact 12-byte MBR signature + partition byte offset so internal disk keeps `C:`) and USB boot-start driver injection (`usbehci`, `usbohci`, `usbuhci`, `usbhub`, `usbstor`) into `[BootBusExtenders.Load]` / `[BootBusExtenders]` in `TXTSETUP.SIF`. Verified live in QEMU Legacy BIOS.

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
