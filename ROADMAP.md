# Beagle Roadmap & Proposed Features

A backlog of proposed features and enhancements to build on top of the current `beagle-core` / `beagle-cli` / `beagle-ffi` foundation.

---

## 1. Windows Bootable USB Enhancements
- [x] **Windows 11 Unattended & Bypass Options (`autounattend.xml`)** — Implemented via `WindowsUnattendOptions` and CLI flags (`--win-bypass-hw`, `--win-bypass-msa`, `--win-local-user`, `--win-disable-privacy`, `--win-disable-bitlocker`, `--win-defaults`).
- [x] **`exFAT + UEFI:EXFAT` Dual-Partition Mode** — Implemented pure-Rust exFAT formatter/writer/verifier (`partition/exfat.rs`), GPT/MBR dual-partition layout (`create_dual_exfat_uefi_partitions`), standalone 9 KiB `#![no_std]` pure-Rust UEFI `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` exFAT driver & chainloader (`uefi-exfat/`), `--fs exfat` / auto-upgrade for `>4 GiB` `.esd`/non-WIM files, and optional `--uefi-esp-efi` custom override. Verified booting Windows 11 25H2 with an unsplit 6.8 GiB `install.wim` live in QEMU/OVMF.
- [x] **Extended WIM Decompression (`wim_extract.rs`)** — Added pure-Rust XPRESS (MS-XCA LZ77+Huffman), LZMS (range decoder + adaptive Huffman + LZ77/delta + x86 filter), and solid `.esd` container extraction alongside LZX.
- [x] **Windows XP USB Boot Hardening** — Implemented `migrate.inf` drive-letter pinning (`\DosDevices\U:` via exact 12-byte MBR signature + partition byte offset so internal disk keeps `C:`) and USB boot-start driver injection (`usbehci`, `usbohci`, `usbuhci`, `usbhub`, `usbstor`) into `[BootBusExtenders.Load]` / `[BootBusExtenders]` in `TXTSETUP.SIF`. Verified live in QEMU Legacy BIOS.

## 2. Linux & Utility Image Enhancements
- [x] **Live Linux Persistent Storage (`--persist-mib`)** — Implemented pure-Rust `ext4` formatter (`partition/ext4.rs`) and hybrid MBR/GPT persistence partition appender (`--persist-mib`, `--persist-label`, auto-creating `writable` for Ubuntu or `persistence` with `/persistence.conf` for Debian/Kali). Verified live in QEMU UEFI.
- [x] **Non-Hybrid Legacy BIOS Linux ISOs** — Implemented ISOLINUX/SYSLINUX config parser (`linux_boot.rs`) and a pure-x86 1.4 KiB FAT32 Linux `bzImage` + `initrd` bootloader (`BGLINUX.SYS` via BIOS `INT 15h AH=87h`) loaded by Beagle's Stage-2 VBR. Verified live in QEMU Legacy BIOS.
- [x] **FreeDOS Bootable USB Mode** — Implemented `beagle freedos` (`freedos.rs`), FreeDOS-compatible Stage-2 FAT32 VBR (`KERNEL.SYS @ 0060:0000`, `BL=drive`, `BP=0x7C00`), built-in pure-x86 interactive DOS utility shell (`freedos_stub.S`), `--freedos-dir` support for upstream FreeDOS, and `--copy` for BIOS/firmware flashers. Verified live in QEMU Legacy BIOS.

## 3. Verification, Diagnostics & Platform Hardening
- [x] **ISO-Mode File Verification** — Implemented full read-back SHA-256 verification of all extracted/generated/staged files and `.swm` split WIM parts on the target FAT32/exFAT volume (enabled by default; `--no-verify` to opt out).
- [x] **USB Bad-Block / Fake-Capacity Check** — Implemented `DiskChecker` (`diagnostics.rs`) and `beagle check` CLI supporting both quick fake-capacity / wrap-around probes (`--mode quick`) and multi-pass full-surface bad-block scans (`--mode full --passes 1..4`) with read/write MiB/s reporting.
- [x] **Direct macOS IOKit / DiskArbitration Backend** — Implemented native zero-dependency `CoreFoundation`/`IOKit`/`DiskArbitration` + `getfsstat` enumeration (~9 ms, 50–80x faster than `diskutil`), native `DADiskUnmount`/`DADiskEject`, and real-time `DARegisterDiskAppearedCallback`/`Disappeared` hotplug watcher (`DeviceBackend::watch_devices` + `beagle watch`), with graceful `diskutil` fallback.
- [x] **Linux Cross-Compilation & CI Pipeline** — Verified `x86_64-unknown-linux-gnu` compilation and clippy cleanliness (plus `BLKFLSBUF` cache invalidation in `LinuxBackend::open_ro`), and added `.github/workflows/ci.yml` covering macOS & Linux clippy, tests, release builds, UEFI chainloader builds, and C FFI header checks.

## 4. Cross-Platform GUI & Distribution
- [x] **Cross-Platform Desktop GUI (`beagle-gui`)** — Built a compact Rufus-style native pure-Rust desktop GUI on `beagle-core` using `egui`/`eframe` + `rfd` (`crates/beagle-gui`) with real-time USB hotplug detection (`watch_devices`), drag-and-drop image inspection, Flash (Windows 11 bypasses, exFAT+UEFI, Linux ext4 persistence), Disk Check, and FreeDOS tabs, plus OS-native privilege elevation (`osascript` on macOS with live NDJSON progress streaming, `pkexec`/Polkit on Linux).
- [ ] **Built-in Official ISO Downloader (Fido-style)**
  - Fetch official Ubuntu, Debian, Fedora, and Windows ISOs directly with automatic upstream SHA-256 verification.
- [x] **Packaging & Releases** — Added `beagle completions <shell>` (`bash`, `zsh`, `fish`, `elvish`, `powershell`), man page (`packaging/man/beagle.1`), SVG + pure-Python PNG/ICNS icon generator, macOS `.app` bundle + `.dmg` + tarball builder and Homebrew Formula/Cask (`packaging/homebrew/`), Linux `.deb` + `.rpm` + `.AppImage` + Polkit policy + `.desktop`/AppStream packaging (`packaging/linux/`, `packaging/scripts/`), and automated `.github/workflows/release.yml` release pipeline.
