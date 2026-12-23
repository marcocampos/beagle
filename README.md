# Beagle

A cross-platform, Rufus-inspired bootable USB creator for **macOS** and **Linux**, written in **Rust** with a GUI-agnostic library architecture.

## Workspace Layout

- **`crates/beagle-core`** — Pure Rust library with zero terminal/UI coupling:
  - **Device discovery & safety guardrails** (`macOS` via `diskutil -plist` + `/dev/rdiskN` + `F_NOCACHE`; `Linux` via `/sys/block` + `/proc/mounts` + `umount2`/`BLKRRPART`; plus `MockBackend` for safe testing).
  - **Image inspection & transparent decompression** — Detects raw MBR/GPT `.img`, hybrid Linux ISOs, Windows 10/11 UDF ISOs (including `>4 GiB install.wim`), and streams `.gz`, `.xz`, and `.zst` compressed images on the fly.
  - **Raw / DD flashing & read-back verification** — Sector-aligned 4 MiB streaming I/O with live SHA-256 verification, throughput events, and cooperative cancellation.
  - **Windows 10/11 bootable USB mode (zero external tools)** — Pure-Rust GPT/MBR partitioning, direct block-level FAT32 formatting (`fatfs` over a sector-aligned write-back cache), pure-Rust ISO9660/Joliet + UDF 1.02 reader, and pure-Rust WIM splitter (`install.wim` → `install.swm`, `install2.swm`, …) for 100% native UEFI Secure Boot compatibility on macOS and Linux.
- **`crates/beagle-cli`** — Thin CLI binary (`beagle`) with progress bars, safety confirmation prompts, and `--json` / NDJSON output.
- **`crates/beagle-ffi`** — C-ABI dynamic/static library + [`include/beagle.h`](crates/beagle-ffi/include/beagle.h) for embedding in future cross-platform GUIs (Swift, Qt/C++, Electron, Flutter, or Tauri).

## Usage

```bash
# Build
cargo build --release

# List removable USB/SD drives (--all includes internal/system disks)
./target/release/beagle list
./target/release/beagle list --all --json

# Inspect an ISO or compressed disk image
./target/release/beagle inspect ~/Downloads/Win11_24H2_English_x64.iso
./target/release/beagle inspect ~/Downloads/ubuntu-24.04.iso --json

# Flash a Linux hybrid ISO or .img.xz (auto-selects raw mode + SHA-256 verify)
sudo ./target/release/beagle flash ubuntu-24.04.iso /dev/disk4 --eject

# Flash a Windows 10/11 ISO (auto-selects GPT + FAT32 + UDF extract + WIM split)
sudo ./target/release/beagle flash Win11_24H2.iso /dev/disk4
```

## Running Tests

All integration tests run safely against file-backed `MockDevice` images without touching real disks:

```bash
cargo test --workspace
```
