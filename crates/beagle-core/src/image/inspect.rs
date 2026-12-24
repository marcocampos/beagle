use crate::fd_broker::{file_metadata, open_read};
use crate::image::archive::IsoArchive;
use crate::image::stream::open_image_stream;
use crate::windows::{WimEditionInfo, inspect_wim_editions};
use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};

/// FAT32 single-file size limit (4 GiB - 1 byte).
pub const FAT32_MAX_FILE_SIZE: u64 = 0xFFFF_FFFF;

/// Compression wrapper around a disk or ISO image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionFormat {
    None,
    Gzip,
    Xz,
    Zstd,
}

impl std::fmt::Display for CompressionFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        };
        f.write_str(s)
    }
}

/// High-level classification of an image file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    /// Raw disk image with MBR/GPT partition table (e.g., Raspberry Pi OS, `.img`).
    RawDisk,
    /// Hybrid ISO9660/UDF image that also carries an MBR/GPT boot sector (e.g., Ubuntu, Fedora, Arch).
    HybridIso,
    /// Windows 10/11/7 installation ISO (UDF/ISO9660 containing `sources/boot.wim` & `sources/install.wim|esd`).
    WindowsIso,
    /// Windows XP / Server 2003 Legacy BIOS installation ISO (`I386/TXTSETUP.SIF` & `I386/SETUPLDR.BIN`).
    WindowsXpIso,
    /// Standard ISO9660/UDF image without a hybrid MBR/GPT boot header.
    StandardIso,
    /// Unrecognized raw binary image.
    Unknown,
}

impl std::fmt::Display for ImageKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::RawDisk => "Raw Disk Image",
            Self::HybridIso => "Hybrid Bootable ISO",
            Self::WindowsIso => "Windows Installation ISO",
            Self::WindowsXpIso => "Windows XP/2003 Legacy BIOS ISO",
            Self::StandardIso => "Standard ISO",
            Self::Unknown => "Raw Binary Image",
        };
        f.write_str(s)
    }
}

/// Recommended flashing strategy inferred from inspecting the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedFlashMode {
    /// Direct raw/DD sector-by-sector write (fastest & standard for Linux hybrid ISOs and `.img`).
    Raw,
    /// Partition GPT + FAT32, extract Windows ISO contents, and split `install.wim` if > 4 GiB.
    WindowsUefi,
    /// Partition MBR + FAT32, extract Windows XP/2003 ISO contents, and install Legacy BIOS NTLDR bootcode.
    WindowsBios,
    /// Partition GPT + FAT32 and extract ISO contents.
    IsoExtract,
}

/// Metadata discovered by inspecting an image file without mutating any disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInfo {
    pub path: PathBuf,
    pub file_size: u64,
    pub uncompressed_size: Option<u64>,
    pub compression: CompressionFormat,
    pub kind: ImageKind,
    pub volume_label: Option<String>,
    pub has_mbr: bool,
    pub has_gpt: bool,
    pub has_iso9660: bool,
    pub has_udf: bool,
    pub has_large_wim: bool,
    pub install_wim_size: Option<u64>,
    #[serde(default)]
    pub windows_editions: Vec<WimEditionInfo>,
    pub recommended_mode: RecommendedFlashMode,
}

/// Detects compression format from magic bytes.
pub fn detect_compression(magic: &[u8]) -> CompressionFormat {
    if magic.len() >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        CompressionFormat::Gzip
    } else if magic.len() >= 6 && magic[..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        CompressionFormat::Xz
    } else if magic.len() >= 4 && magic[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        CompressionFormat::Zstd
    } else {
        CompressionFormat::None
    }
}

/// Inspects an image file (uncompressed or `.gz`/`.xz`/`.zst`) to determine its format and recommended flash mode.
pub fn inspect_image(path: impl AsRef<Path>) -> Result<ImageInfo> {
    let path = path.as_ref();
    let meta = file_metadata(path).map_err(|e| BeagleError::InvalidImage {
        path: path.to_path_buf(),
        reason: format!("cannot stat image: {e}"),
    })?;
    if !meta.is_file() {
        return Err(BeagleError::InvalidImage {
            path: path.to_path_buf(),
            reason: "path is not a regular file".into(),
        });
    }
    let file_size = meta.len();

    let mut magic = [0u8; 16];
    {
        let mut f = open_read(path)?;
        let _ = f.read(&mut magic)?;
    }
    let compression = detect_compression(&magic);

    // Read the first 64 KiB of the (decompressed) image to inspect MBR, GPT, ISO9660 PVD, and UDF VRS.
    let mut header_buf = vec![0u8; 64 * 1024];
    let header_len = {
        let mut stream = open_image_stream(path, compression)?;
        read_up_to(&mut *stream, &mut header_buf)?
    };
    header_buf.truncate(header_len);

    // MBR signature at offset 510..512 (0x55, 0xAA), and ensure at least one non-zero partition entry
    // or boot code so we don't confuse arbitrary data.
    let has_mbr = header_buf.len() >= 512
        && header_buf[510] == 0x55
        && header_buf[511] == 0xAA
        && has_nonzero_mbr_partition_or_boot(&header_buf[..512]);

    // GPT header magic "EFI PART" at LBA 1 (512-byte, 2048-byte CD/hybrid, or 4096-byte sectors).
    let has_gpt = (header_buf.len() >= 520 && &header_buf[512..520] == b"EFI PART")
        || (header_buf.len() >= 2056 && &header_buf[2048..2056] == b"EFI PART")
        || (header_buf.len() >= 4104 && &header_buf[4096..4104] == b"EFI PART");

    // ISO9660 Primary Volume Descriptor at sector 16 (offset 32768): [0x01, 'C', 'D', '0', '0', '1']
    let (has_iso9660, iso_label) = detect_iso9660_pvd(&header_buf);

    // UDF Volume Recognition Sequence starts at offset 32768 (2048-byte descriptors):
    // looks for "BEA01" and "NSR02" or "NSR03".
    let has_udf = detect_udf_vrs(&header_buf);

    let uncompressed_size = match compression {
        CompressionFormat::None => Some(file_size),
        _ => None,
    };

    // For uncompressed ISO/UDF images, inspect internal file tree to detect Windows ISOs and >4GiB install.wim.
    let mut is_windows_iso = false;
    let mut is_windows_xp = false;
    let mut has_windows_efi_files = false;
    let mut volume_label = iso_label;
    let mut install_wim_size: Option<u64> = None;
    let mut windows_editions: Vec<WimEditionInfo> = Vec::new();

    if compression == CompressionFormat::None
        && (has_iso9660 || has_udf)
        && let Ok(archive) = IsoArchive::open(path)
    {
        if (volume_label.is_none() || archive.is_udf())
            && let Some(lbl) = archive.volume_label()
            && !lbl.is_empty()
        {
            volume_label = Some(lbl.to_string());
        }
        if let Ok(entries) = archive.list_entries() {
            let mut has_boot_wim = false;
            let mut install_image_path: Option<String> = None;
            let mut has_efi_boot = false;
            let mut has_xp_txtsetup = false;
            let mut has_xp_setupldr = false;

            for entry in &entries {
                let lower = entry.path.to_ascii_lowercase();
                if lower == "sources/boot.wim" {
                    has_boot_wim = true;
                } else if lower == "sources/install.wim" || lower == "sources/install.esd" {
                    install_image_path = Some(entry.path.clone());
                    install_wim_size = Some(entry.size);
                } else if lower == "efi/boot/bootx64.efi"
                    || lower == "efi/boot/bootaa64.efi"
                    || lower == "bootmgr.efi"
                {
                    has_efi_boot = true;
                } else if lower == "i386/txtsetup.sif" {
                    has_xp_txtsetup = true;
                } else if lower == "i386/setupldr.bin" {
                    has_xp_setupldr = true;
                }
            }

            if has_boot_wim && (install_image_path.is_some() || has_efi_boot) {
                is_windows_iso = true;
                has_windows_efi_files = has_efi_boot;
                if let Some(ref wim_path) = install_image_path
                    && let Ok(mut reader) = archive.open_entry_reader(wim_path)
                    && let Ok(editions) = inspect_wim_editions(&mut reader)
                {
                    windows_editions = editions;
                }
            } else if has_xp_txtsetup && has_xp_setupldr {
                is_windows_xp = true;
            }
        }
    }

    let has_large_wim = install_wim_size
        .map(|sz| sz > FAT32_MAX_FILE_SIZE)
        .unwrap_or(false);

    let kind = if is_windows_iso {
        ImageKind::WindowsIso
    } else if is_windows_xp {
        ImageKind::WindowsXpIso
    } else if (has_iso9660 || has_udf) && (has_mbr || has_gpt) {
        ImageKind::HybridIso
    } else if has_iso9660 || has_udf {
        ImageKind::StandardIso
    } else if has_mbr || has_gpt {
        ImageKind::RawDisk
    } else {
        ImageKind::Unknown
    };

    // Windows Vista RTM (6.0.6000) lacks UEFI 2.x x64 boot support — even though the official
    // Vista RTM x64 DVD includes a pre-SP1 `bootmgr.efi`, it fails on UEFI 2.x firmware with
    // `BlInitializeLibrary failed 0xc0000225` (UEFI x64 support was added in Vista SP1 6.0.6001).
    // 32-bit (x86) Windows ISOs without EFI files also require Legacy BIOS (MBR + BOOTMGR).
    let is_vista_rtm = !windows_editions.is_empty()
        && windows_editions.iter().all(|e| {
            e.build
                .as_deref()
                .is_some_and(|b| b.starts_with("6.0.6000"))
        });
    let is_x86_without_efi = !has_windows_efi_files
        && !windows_editions.is_empty()
        && windows_editions
            .iter()
            .all(|e| e.architecture.as_deref() == Some("x86"));
    let windows_legacy_bios_only = is_windows_iso && (is_vista_rtm || is_x86_without_efi);

    let recommended_mode = match kind {
        ImageKind::WindowsIso if windows_legacy_bios_only => RecommendedFlashMode::WindowsBios,
        ImageKind::WindowsIso => RecommendedFlashMode::WindowsUefi,
        ImageKind::WindowsXpIso => RecommendedFlashMode::WindowsBios,
        ImageKind::StandardIso => RecommendedFlashMode::IsoExtract,
        ImageKind::HybridIso | ImageKind::RawDisk | ImageKind::Unknown => RecommendedFlashMode::Raw,
    };

    Ok(ImageInfo {
        path: path.to_path_buf(),
        file_size,
        uncompressed_size,
        compression,
        kind,
        volume_label,
        has_mbr,
        has_gpt,
        has_iso9660,
        has_udf,
        has_large_wim,
        install_wim_size,
        windows_editions,
        recommended_mode,
    })
}

fn read_up_to(reader: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn has_nonzero_mbr_partition_or_boot(mbr: &[u8]) -> bool {
    // Partition table is bytes 446..510 (four 16-byte entries).
    mbr[446..510].iter().any(|&b| b != 0)
}

fn detect_iso9660_pvd(buf: &[u8]) -> (bool, Option<String>) {
    let mut offset = 32768usize;
    while offset + 2048 <= buf.len() {
        let sector = &buf[offset..offset + 2048];
        if &sector[1..6] == b"CD001" {
            if sector[0] == 1 {
                // Primary Volume Descriptor: Volume Identifier is bytes 40..72
                let raw_label = String::from_utf8_lossy(&sector[40..72]);
                let trimmed = raw_label
                    .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                    .to_string();
                let label = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
                return (true, label);
            }
            if sector[0] == 255 {
                // Volume Descriptor Set Terminator
                return (true, None);
            }
        }
        offset += 2048;
    }
    (false, None)
}

fn detect_udf_vrs(buf: &[u8]) -> bool {
    let mut saw_bea = false;
    let mut saw_nsr = false;
    let mut offset = 32768usize;
    while offset + 2048 <= buf.len() {
        let id = &buf[offset + 1..offset + 6];
        if id == b"BEA01" {
            saw_bea = true;
        } else if id == b"NSR02" || id == b"NSR03" {
            saw_nsr = true;
        }
        offset += 2048;
    }
    saw_bea && saw_nsr
}
