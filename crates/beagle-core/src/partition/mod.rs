pub mod bios;
pub mod exfat;
pub mod ext4;
pub mod fat32;

pub use bios::{
    BGLINUX_LOADER_BIN, BiosBootTarget, FREEDOS_STUB_KERNEL_BIN, install_fat32_bios_vbr,
};

use crate::device::DeviceHandle;
use crate::{BeagleError, Result};
use serde::{Deserialize, Serialize};
use std::io::SeekFrom;
use uuid::Uuid;

/// Microsoft Basic Data Partition GUID (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`).
/// Recognized by UEFI firmware for removable media booting and natively mounted by Windows/macOS/Linux.
pub const MICROSOFT_BASIC_DATA_GUID: Uuid = Uuid::from_u128(0xEBD0A0A2_B9E5_4433_87C0_68B6B72699C7);

/// EFI System Partition GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const EFI_SYSTEM_PARTITION_GUID: Uuid = Uuid::from_u128(0xC12A7328_F81F_11D2_BA4B_00A0C93EC93B);

/// Embedded pure-Rust x86_64 UEFI read-only exFAT driver + chainloader (`\EFI\BOOT\BOOTX64.EFI`).
/// Built reproducibly from `uefi-exfat/` via `cargo build --target x86_64-unknown-uefi --release`.
pub const UEFI_EXFAT_BOOTX64_EFI: &[u8] = include_bytes!("uefi_exfat_bootx64.efi");

/// Embedded pure-Rust AArch64 UEFI read-only exFAT driver + chainloader (`\EFI\BOOT\BOOTAA64.EFI`).
/// Built reproducibly from `uefi-exfat/` via `cargo build --target aarch64-unknown-uefi --release`.
pub const UEFI_EXFAT_BOOTAA64_EFI: &[u8] = include_bytes!("uefi_exfat_bootaa64.efi");

/// Embedded pure-Rust x86_64 UEFI Multi-Boot Menu + Virtual ISO chainloader (`\EFI\BOOT\BOOTX64.EFI`).
/// Built reproducibly from `uefi-exfat/` with `--features multiboot --target x86_64-unknown-uefi --release`.
pub const UEFI_MULTIBOOT_BOOTX64_EFI: &[u8] = include_bytes!("uefi_multiboot_bootx64.efi");

/// Embedded pure-Rust AArch64 UEFI Multi-Boot Menu + Virtual ISO chainloader (`\EFI\BOOT\BOOTAA64.EFI`).
/// Built reproducibly from `uefi-exfat/` with `--features multiboot --target aarch64-unknown-uefi --release`.
pub const UEFI_MULTIBOOT_BOOTAA64_EFI: &[u8] = include_bytes!("uefi_multiboot_bootaa64.efi");

/// Target filesystem for partitioned `Iso` mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsoFilesystem {
    /// Automatically select FAT32 (with WIM splitting for `>4 GiB` `.wim` files), or upgrade to
    /// `exFAT + UEFI ESP` dual-partition mode when the ISO contains a non-splittable `>4 GiB` file
    /// (such as a solid `.esd` image).
    #[default]
    Auto,
    /// Single FAT32 partition (splits `>4 GiB` `.wim` into `.swm`; supports UEFI & Legacy BIOS).
    Fat32,
    /// Dual-partition layout: exFAT data partition (no 4 GiB file limit, no WIM splitting) +
    /// trailing 2 MiB FAT12 UEFI ESP carrying Beagle's pure-Rust UEFI exFAT chainloader.
    Exfat,
}

/// Partition table layout to write in ISO/Windows mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionScheme {
    #[default]
    Gpt,
    Mbr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionSpec {
    pub name: String,
    pub start_lba: u64,
    pub sector_count: u64,
}

/// Resulting byte geometry of the created data partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionLayout {
    pub scheme: PartitionScheme,
    pub sector_size: u32,
    pub start_lba: u64,
    pub sector_count: u64,
    pub byte_offset: u64,
    pub byte_length: u64,
    /// 4-byte MBR disk signature (bytes 440..444) when `scheme == PartitionScheme::Mbr`.
    pub mbr_disk_signature: Option<[u8; 4]>,
}

/// Resulting dual-partition geometry for `exFAT + UEFI:EXFAT` mode:
/// - `data`: large Microsoft Basic Data partition (Partition 1, exFAT)
/// - `esp`: trailing 2 MiB FAT12/FAT16 EFI System Partition (Partition 2, holds `\EFI\BOOT\BOOTX64.EFI`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualPartitionLayout {
    pub data: PartitionLayout,
    pub esp: PartitionLayout,
}

/// Writes a Rufus-style dual-partition table (GPT or MBR) onto `handle`:
/// - Partition 1: 1 MiB-aligned exFAT data partition spanning almost the entire disk
/// - Partition 2: 2 MiB FAT12/FAT16 EFI System Partition at the end of the disk
pub fn create_dual_exfat_uefi_partitions(
    handle: &mut dyn DeviceHandle,
    scheme: PartitionScheme,
    partition_name: &str,
) -> Result<DualPartitionLayout> {
    let total_bytes = handle.size_bytes();
    let sector_size = handle.sector_size().max(512) as u64;
    let total_lbas = total_bytes / sector_size;

    // Require at least 32 MiB so both exFAT data partition and 2 MiB ESP fit comfortably.
    let min_lbas = (32 * 1024 * 1024) / sector_size;
    if total_lbas < min_lbas {
        return Err(BeagleError::PartitionError(format!(
            "device too small ({total_bytes} bytes) for exFAT + UEFI ESP partitioning (minimum 32 MiB)"
        )));
    }

    let align_lbas = (1024 * 1024) / sector_size;
    let esp_lbas = (2 * 1024 * 1024) / sector_size; // 2 MiB FAT12/FAT16 ESP

    let dual = match scheme {
        PartitionScheme::Gpt => write_gpt_dual(
            handle,
            total_lbas,
            sector_size,
            align_lbas,
            esp_lbas,
            partition_name,
        )?,
        PartitionScheme::Mbr => {
            write_mbr_dual(handle, total_lbas, sector_size, align_lbas, esp_lbas)?
        }
    };

    // Wipe the first 1 MiB of Partition 1 and the entire 2 MiB Partition 2 so stale FS headers are cleared.
    let wipe_data = (1024 * 1024u64).min(dual.data.byte_length) as usize;
    handle.seek(SeekFrom::Start(dual.data.byte_offset))?;
    handle.write_all(&vec![0u8; wipe_data])?;

    let wipe_esp = dual.esp.byte_length as usize;
    handle.seek(SeekFrom::Start(dual.esp.byte_offset))?;
    handle.write_all(&vec![0u8; wipe_esp])?;

    Ok(dual)
}

fn write_gpt_dual(
    handle: &mut dyn DeviceHandle,
    total_lbas: u64,
    sector_size: u64,
    align_lbas: u64,
    esp_lbas: u64,
    partition_name: &str,
) -> Result<DualPartitionLayout> {
    const NUM_ENTRIES: u32 = 128;
    const ENTRY_SIZE: u32 = 128;
    let entries_bytes = (NUM_ENTRIES * ENTRY_SIZE) as usize;
    let entries_sectors = (entries_bytes as u64).div_ceil(sector_size);

    let first_usable_lba = 2 + entries_sectors;
    let backup_entries_lba = total_lbas
        .checked_sub(1 + entries_sectors)
        .ok_or_else(|| BeagleError::PartitionError("disk too small for GPT".into()))?;
    let last_usable_lba = backup_entries_lba
        .checked_sub(1)
        .ok_or_else(|| BeagleError::PartitionError("disk too small for GPT".into()))?;

    let data_start = align_lbas.max(first_usable_lba);
    // Align ESP start down to 1 MiB boundary so ESP sits cleanly at the tail of the disk
    let esp_end = last_usable_lba;
    let esp_start = (esp_end + 1)
        .checked_sub(esp_lbas)
        .map(|lba| (lba / align_lbas) * align_lbas)
        .ok_or_else(|| BeagleError::PartitionError("disk too small for dual GPT + ESP".into()))?;
    if esp_start <= data_start + align_lbas {
        return Err(BeagleError::PartitionError(
            "insufficient space for dual exFAT + UEFI ESP partitions".into(),
        ));
    }
    let data_end = esp_start - 1;
    let data_sectors = data_end - data_start + 1;
    let esp_sectors = esp_end - esp_start + 1;

    let mut pmbr = vec![0u8; sector_size as usize];
    pmbr[448] = 0x02;
    pmbr[450] = 0xEE;
    pmbr[451] = 0xFF;
    pmbr[452] = 0xFF;
    pmbr[453] = 0xFF;
    pmbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    let pmbr_size = (total_lbas - 1).min(u32::MAX as u64) as u32;
    pmbr[458..462].copy_from_slice(&pmbr_size.to_le_bytes());
    pmbr[510] = 0x55;
    pmbr[511] = 0xAA;

    let mut entries_buf = vec![0u8; (entries_sectors * sector_size) as usize];

    // Entry 0: exFAT Basic Data Partition
    {
        let e = &mut entries_buf[0..128];
        e[0..16].copy_from_slice(&MICROSOFT_BASIC_DATA_GUID.to_bytes_le());
        e[16..32].copy_from_slice(&Uuid::new_v4().to_bytes_le());
        e[32..40].copy_from_slice(&data_start.to_le_bytes());
        e[40..48].copy_from_slice(&data_end.to_le_bytes());
        for (i, unit) in partition_name.encode_utf16().take(35).enumerate() {
            let off = 56 + i * 2;
            e[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }

    // Entry 1: EFI System Partition (UEFI:EXFAT chainloader)
    {
        let e = &mut entries_buf[128..256];
        e[0..16].copy_from_slice(&EFI_SYSTEM_PARTITION_GUID.to_bytes_le());
        e[16..32].copy_from_slice(&Uuid::new_v4().to_bytes_le());
        e[32..40].copy_from_slice(&esp_start.to_le_bytes());
        e[40..48].copy_from_slice(&esp_end.to_le_bytes());
        for (i, unit) in "UEFI_EXFAT".encode_utf16().take(35).enumerate() {
            let off = 56 + i * 2;
            e[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }

    let entries_crc = crc32fast::hash(&entries_buf[..entries_bytes]);
    let disk_guid = Uuid::new_v4();
    let primary_hdr = build_gpt_header(
        sector_size as usize,
        1,
        total_lbas - 1,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        2,
        NUM_ENTRIES,
        ENTRY_SIZE,
        entries_crc,
    );
    let backup_hdr = build_gpt_header(
        sector_size as usize,
        total_lbas - 1,
        1,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        backup_entries_lba,
        NUM_ENTRIES,
        ENTRY_SIZE,
        entries_crc,
    );

    handle.seek(SeekFrom::Start(0))?;
    handle.write_all(&pmbr)?;
    handle.write_all(&primary_hdr)?;
    handle.write_all(&entries_buf)?;

    handle.seek(SeekFrom::Start(backup_entries_lba * sector_size))?;
    handle.write_all(&entries_buf)?;
    handle.write_all(&backup_hdr)?;

    Ok(DualPartitionLayout {
        data: PartitionLayout {
            scheme: PartitionScheme::Gpt,
            sector_size: sector_size as u32,
            start_lba: data_start,
            sector_count: data_sectors,
            byte_offset: data_start * sector_size,
            byte_length: data_sectors * sector_size,
            mbr_disk_signature: None,
        },
        esp: PartitionLayout {
            scheme: PartitionScheme::Gpt,
            sector_size: sector_size as u32,
            start_lba: esp_start,
            sector_count: esp_sectors,
            byte_offset: esp_start * sector_size,
            byte_length: esp_sectors * sector_size,
            mbr_disk_signature: None,
        },
    })
}

fn write_mbr_dual(
    handle: &mut dyn DeviceHandle,
    total_lbas: u64,
    sector_size: u64,
    align_lbas: u64,
    esp_lbas: u64,
) -> Result<DualPartitionLayout> {
    let data_start = align_lbas;
    let usable_end = total_lbas.min(u32::MAX as u64);
    let esp_start = usable_end
        .checked_sub(esp_lbas)
        .map(|lba| (lba / align_lbas) * align_lbas)
        .ok_or_else(|| BeagleError::PartitionError("device too small for dual MBR + ESP".into()))?;
    if esp_start <= data_start + align_lbas {
        return Err(BeagleError::PartitionError(
            "insufficient space for dual MBR exFAT + ESP partitions".into(),
        ));
    }
    let data_sectors = esp_start - data_start;
    let esp_sectors = usable_end - esp_start;

    let mut mbr = vec![0u8; sector_size as usize];
    mbr[..bios::MBR_BOOT_CODE.len()].copy_from_slice(bios::MBR_BOOT_CODE);

    let sig = Uuid::new_v4();
    let mut disk_sig = [0u8; 4];
    disk_sig.copy_from_slice(&sig.as_bytes()[..4]);
    if disk_sig == [0, 0, 0, 0] {
        disk_sig = [0x42, 0x45, 0x41, 0x47];
    }
    mbr[440..444].copy_from_slice(&disk_sig);

    // Partition 0: exFAT (type 0x07)
    mbr[446] = 0x80;
    mbr[447] = 0xFE;
    mbr[448] = 0xFF;
    mbr[449] = 0xFF;
    mbr[450] = 0x07; // IFS / exFAT / NTFS
    mbr[451] = 0xFE;
    mbr[452] = 0xFF;
    mbr[453] = 0xFF;
    mbr[454..458].copy_from_slice(&(data_start as u32).to_le_bytes());
    mbr[458..462].copy_from_slice(&(data_sectors as u32).to_le_bytes());

    // Partition 1: EFI System Partition (type 0xEF)
    mbr[462] = 0x00;
    mbr[463] = 0xFE;
    mbr[464] = 0xFF;
    mbr[465] = 0xFF;
    mbr[466] = 0xEF; // EFI System Partition
    mbr[467] = 0xFE;
    mbr[468] = 0xFF;
    mbr[469] = 0xFF;
    mbr[470..474].copy_from_slice(&(esp_start as u32).to_le_bytes());
    mbr[474..478].copy_from_slice(&(esp_sectors as u32).to_le_bytes());

    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let zero_lba1 = vec![0u8; sector_size as usize];
    handle.seek(SeekFrom::Start(0))?;
    handle.write_all(&mbr)?;
    handle.write_all(&zero_lba1)?;
    if total_lbas > 2 {
        handle.seek(SeekFrom::Start((total_lbas - 1) * sector_size))?;
        handle.write_all(&zero_lba1)?;
    }

    Ok(DualPartitionLayout {
        data: PartitionLayout {
            scheme: PartitionScheme::Mbr,
            sector_size: sector_size as u32,
            start_lba: data_start,
            sector_count: data_sectors,
            byte_offset: data_start * sector_size,
            byte_length: data_sectors * sector_size,
            mbr_disk_signature: Some(disk_sig),
        },
        esp: PartitionLayout {
            scheme: PartitionScheme::Mbr,
            sector_size: sector_size as u32,
            start_lba: esp_start,
            sector_count: esp_sectors,
            byte_offset: esp_start * sector_size,
            byte_length: esp_sectors * sector_size,
            mbr_disk_signature: Some(disk_sig),
        },
    })
}

/// Writes a single 1 MiB-aligned FAT32-ready partition table (GPT or MBR) onto `handle`.
/// Also zeroes the first 1 MiB of the new partition to wipe stale filesystem signatures.
pub fn create_single_partition(
    handle: &mut dyn DeviceHandle,
    scheme: PartitionScheme,
    partition_name: &str,
) -> Result<PartitionLayout> {
    let total_bytes = handle.size_bytes();
    let sector_size = handle.sector_size().max(512) as u64;
    let total_lbas = total_bytes / sector_size;

    // Require at least 40 MiB for a valid FAT32 volume (~65,525 clusters minimum).
    let min_lbas = (40 * 1024 * 1024) / sector_size;
    if total_lbas < min_lbas {
        return Err(BeagleError::PartitionError(format!(
            "device too small ({total_bytes} bytes) for FAT32 partitioning (minimum 40 MiB)"
        )));
    }

    // 1 MiB alignment
    let align_lbas = (1024 * 1024) / sector_size;

    let layout = match scheme {
        PartitionScheme::Gpt => {
            write_gpt(handle, total_lbas, sector_size, align_lbas, partition_name)?
        }
        PartitionScheme::Mbr => write_mbr(handle, total_lbas, sector_size, align_lbas)?,
    };

    // Wipe the first 1 MiB of the partition (or less if somehow smaller) so stale superblocks/FATs are cleared.
    let wipe_len = (1024 * 1024u64).min(layout.byte_length) as usize;
    let zeros = vec![0u8; wipe_len];
    handle.seek(SeekFrom::Start(layout.byte_offset))?;
    handle.write_all(&zeros)?;

    Ok(layout)
}

fn write_gpt(
    handle: &mut dyn DeviceHandle,
    total_lbas: u64,
    sector_size: u64,
    align_lbas: u64,
    partition_name: &str,
) -> Result<PartitionLayout> {
    const NUM_ENTRIES: u32 = 128;
    const ENTRY_SIZE: u32 = 128;
    let entries_bytes = (NUM_ENTRIES * ENTRY_SIZE) as usize; // 16,384 bytes
    let entries_sectors = (entries_bytes as u64).div_ceil(sector_size);

    let first_usable_lba = 2 + entries_sectors;
    let backup_entries_lba = total_lbas
        .checked_sub(1 + entries_sectors)
        .ok_or_else(|| BeagleError::PartitionError("disk too small for GPT".into()))?;
    let last_usable_lba = backup_entries_lba
        .checked_sub(1)
        .ok_or_else(|| BeagleError::PartitionError("disk too small for GPT".into()))?;

    let start_lba = align_lbas.max(first_usable_lba);
    if start_lba >= last_usable_lba {
        return Err(BeagleError::PartitionError(
            "no usable sectors available between GPT headers".into(),
        ));
    }
    let end_lba = last_usable_lba;
    let sector_count = end_lba - start_lba + 1;

    // 1. Protective MBR at LBA 0
    let mut pmbr = vec![0u8; sector_size as usize];
    pmbr[446] = 0x00; // non-bootable
    pmbr[447] = 0x00;
    pmbr[448] = 0x02;
    pmbr[449] = 0x00;
    pmbr[450] = 0xEE; // GPT Protective
    pmbr[451] = 0xFF;
    pmbr[452] = 0xFF;
    pmbr[453] = 0xFF;
    pmbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    let pmbr_size = (total_lbas - 1).min(u32::MAX as u64) as u32;
    pmbr[458..462].copy_from_slice(&pmbr_size.to_le_bytes());
    pmbr[510] = 0x55;
    pmbr[511] = 0xAA;

    // 2. Partition Entry Array (128 * 128 bytes)
    let mut entries_buf = vec![0u8; (entries_sectors * sector_size) as usize];
    let part_guid = Uuid::new_v4();
    let e = &mut entries_buf[0..128];
    e[0..16].copy_from_slice(&MICROSOFT_BASIC_DATA_GUID.to_bytes_le());
    e[16..32].copy_from_slice(&part_guid.to_bytes_le());
    e[32..40].copy_from_slice(&start_lba.to_le_bytes());
    e[40..48].copy_from_slice(&end_lba.to_le_bytes());
    e[48..56].copy_from_slice(&0u64.to_le_bytes()); // attributes
    // UTF-16LE partition name (max 36 UTF-16 code units = 72 bytes)
    for (i, unit) in partition_name.encode_utf16().take(35).enumerate() {
        let off = 56 + i * 2;
        e[off..off + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let entries_crc = crc32fast::hash(&entries_buf[..entries_bytes]);

    // 3. Primary & Backup GPT Headers
    let disk_guid = Uuid::new_v4();
    let primary_hdr = build_gpt_header(
        sector_size as usize,
        1,
        total_lbas - 1,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        2,
        NUM_ENTRIES,
        ENTRY_SIZE,
        entries_crc,
    );
    let backup_hdr = build_gpt_header(
        sector_size as usize,
        total_lbas - 1,
        1,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        backup_entries_lba,
        NUM_ENTRIES,
        ENTRY_SIZE,
        entries_crc,
    );

    // Write PMBR + Primary GPT Header + Primary Entries sequentially starting at LBA 0
    handle.seek(SeekFrom::Start(0))?;
    handle.write_all(&pmbr)?;
    handle.write_all(&primary_hdr)?;
    handle.write_all(&entries_buf)?;

    // Write Backup Entries + Backup GPT Header at end of disk
    handle.seek(SeekFrom::Start(backup_entries_lba * sector_size))?;
    handle.write_all(&entries_buf)?;
    handle.write_all(&backup_hdr)?;

    Ok(PartitionLayout {
        scheme: PartitionScheme::Gpt,
        sector_size: sector_size as u32,
        start_lba,
        sector_count,
        byte_offset: start_lba * sector_size,
        byte_length: sector_count * sector_size,
        mbr_disk_signature: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_gpt_header(
    sector_size: usize,
    current_lba: u64,
    backup_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: Uuid,
    entries_lba: u64,
    num_entries: u32,
    entry_size: u32,
    entries_crc: u32,
) -> Vec<u8> {
    let mut hdr = vec![0u8; sector_size];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // Revision 1.0
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes()); // Header size
    // hdr[16..20] = header CRC32 (computed below)
    // hdr[20..24] = reserved (0)
    hdr[24..32].copy_from_slice(&current_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&backup_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(&disk_guid.to_bytes_le());
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
    hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());

    let hdr_crc = crc32fast::hash(&hdr[..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    hdr
}

fn write_mbr(
    handle: &mut dyn DeviceHandle,
    total_lbas: u64,
    sector_size: u64,
    align_lbas: u64,
) -> Result<PartitionLayout> {
    let start_lba = align_lbas;
    let usable_sectors = total_lbas.saturating_sub(start_lba).min(u32::MAX as u64);
    if usable_sectors == 0 {
        return Err(BeagleError::PartitionError(
            "device too small for MBR partition".into(),
        ));
    }

    let mut mbr = vec![0u8; sector_size as usize];
    // Install Stage-0 Legacy BIOS LBA MBR bootloader in bytes 0..440
    mbr[..bios::MBR_BOOT_CODE.len()].copy_from_slice(bios::MBR_BOOT_CODE);

    // Random 4-byte disk signature at 440..444
    let sig = Uuid::new_v4();
    let mut disk_sig = [0u8; 4];
    disk_sig.copy_from_slice(&sig.as_bytes()[..4]);
    // Avoid an all-zero signature (Windows ignores zero MBR signatures in MountedDevices)
    if disk_sig == [0, 0, 0, 0] {
        disk_sig = [0x42, 0x45, 0x41, 0x47];
    }
    mbr[440..444].copy_from_slice(&disk_sig);

    // Partition entry 0 at offset 446
    mbr[446] = 0x80; // Active / bootable
    mbr[447] = 0xFE; // CHS start (LBA mode)
    mbr[448] = 0xFF;
    mbr[449] = 0xFF;
    mbr[450] = 0x0C; // W95 FAT32 (LBA)
    mbr[451] = 0xFE; // CHS end
    mbr[452] = 0xFF;
    mbr[453] = 0xFF;
    mbr[454..458].copy_from_slice(&(start_lba as u32).to_le_bytes());
    mbr[458..462].copy_from_slice(&(usable_sectors as u32).to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    // Clear LBA 1 (so any old GPT primary header doesn't confuse firmware/OS)
    let zero_lba1 = vec![0u8; sector_size as usize];
    handle.seek(SeekFrom::Start(0))?;
    handle.write_all(&mbr)?;
    handle.write_all(&zero_lba1)?;

    // Also clear backup GPT header at last LBA if present
    if total_lbas > 2 {
        handle.seek(SeekFrom::Start((total_lbas - 1) * sector_size))?;
        handle.write_all(&zero_lba1)?;
    }

    Ok(PartitionLayout {
        scheme: PartitionScheme::Mbr,
        sector_size: sector_size as u32,
        start_lba,
        sector_count: usable_sectors,
        byte_offset: start_lba * sector_size,
        byte_length: usable_sectors * sector_size,
        mbr_disk_signature: Some(disk_sig),
    })
}
