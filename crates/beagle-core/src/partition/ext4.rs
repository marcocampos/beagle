use super::PartitionLayout;
use super::fat32::AlignedPartitionIo;
use crate::device::DeviceHandle;
use crate::{BeagleError, Result};
use std::io::{Seek, SeekFrom, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const EXT4_BLOCK_SIZE: u32 = 4096;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_DYNAMIC_REV: u32 = 1;
const EXT4_INODE_SIZE: u16 = 256;
const EXT4_FIRST_INO: u32 = 11;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

const EXT4_FEATURE_COMPAT_EXT_ATTR: u32 = 0x0008;
const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
const EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const EXT4_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
const EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;

const EXT4_FT_REG_FILE: u8 = 1;
const EXT4_FT_DIR: u8 = 2;

/// Linux Filesystem Data Partition Type GUID (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const LINUX_FILESYSTEM_DATA_GUID: Uuid =
    Uuid::from_u128(0x0FC63DAF_8483_4772_8E79_3D69D8477DE4);

/// Formats a partition as a clean, Linux-kernel & `e2fsck`-compatible `ext4` filesystem
/// (4 KiB blocks, extents, sparse superblocks, 256-byte inodes, `lost+found`).
///
/// If `initial_file` is `Some((name, content))` (for example `("persistence.conf", b"/ union\n")`
/// for Debian Live persistence), that file is created directly in the root directory.
pub fn format_ext4(
    handle: &mut dyn DeviceHandle,
    layout: &PartitionLayout,
    volume_label: &str,
    initial_file: Option<(&str, &[u8])>,
) -> Result<()> {
    let total_blocks = layout.byte_length / EXT4_BLOCK_SIZE as u64;
    if total_blocks < 2048 {
        return Err(BeagleError::FilesystemError(format!(
            "ext4 partition too small ({} bytes; minimum 8 MiB)",
            layout.byte_length
        )));
    }
    if total_blocks > u32::MAX as u64 {
        return Err(BeagleError::FilesystemError(
            "ext4 partition exceeds 16 TiB 32-bit block limit".into(),
        ));
    }
    let total_blocks = total_blocks as u32;

    if let Some((name, content)) = initial_file
        && (name.is_empty() || name.len() > 255 || content.len() > EXT4_BLOCK_SIZE as usize)
    {
        return Err(BeagleError::FilesystemError(
            "initial ext4 file must be <= 4 KiB with a valid filename".into(),
        ));
    }

    let blocks_per_group: u32 = 32768.min(total_blocks);
    let num_groups = total_blocks.div_ceil(blocks_per_group);
    // Avoid a tiny final group that cannot hold its metadata blocks
    let (total_blocks, num_groups) = {
        let last_blocks = total_blocks - (num_groups - 1) * blocks_per_group;
        if num_groups > 1 && last_blocks < 1024 {
            ((num_groups - 1) * blocks_per_group, num_groups - 1)
        } else {
            (total_blocks, num_groups)
        }
    };

    let inodes_per_group: u32 = if blocks_per_group >= 32768 {
        8192
    } else {
        // Must be a multiple of 16 (16 * 256 B = 4096 B per inode table block)
        let raw = (blocks_per_group / 4).clamp(128, 8192);
        (raw / 16) * 16
    };
    let inode_table_blocks = (inodes_per_group * EXT4_INODE_SIZE as u32) / EXT4_BLOCK_SIZE;
    let total_inodes = inodes_per_group * num_groups;

    // Group Descriptor Table: 32 bytes per group
    let gdt_bytes = (num_groups as usize) * 32;
    let gdt_blocks = (gdt_bytes as u32).div_ceil(EXT4_BLOCK_SIZE);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(1_767_225_600);
    let fs_uuid = Uuid::new_v4();

    struct GroupMeta {
        has_super: bool,
        start_block: u32,
        group_blocks: u32,
        block_bitmap: u32,
        inode_bitmap: u32,
        inode_table: u32,
        first_data_block: u32,
        free_blocks: u32,
        free_inodes: u32,
        used_dirs: u16,
    }

    let mut groups = Vec::with_capacity(num_groups as usize);
    let mut total_free_blocks = 0u32;
    let mut total_free_inodes = 0u32;

    let extra_data_blocks_g0 = if initial_file.is_some() { 3u32 } else { 2u32 }; // root, lost+found, [initial_file]
    let used_inodes_g0 = if initial_file.is_some() { 12u32 } else { 11u32 };

    for g in 0..num_groups {
        let start_block = g * blocks_per_group;
        let group_blocks = if g + 1 == num_groups {
            total_blocks - start_block
        } else {
            blocks_per_group
        };
        let has_super = is_sparse_super_group(g);
        let overhead_prefix = if has_super { 1 + gdt_blocks } else { 0 };
        let block_bitmap = start_block + overhead_prefix;
        let inode_bitmap = block_bitmap + 1;
        let inode_table = inode_bitmap + 1;
        let first_data_block = inode_table + inode_table_blocks;

        let metadata_blocks = first_data_block - start_block;
        let used_blocks = metadata_blocks + if g == 0 { extra_data_blocks_g0 } else { 0 };
        if used_blocks >= group_blocks {
            return Err(BeagleError::FilesystemError(
                "ext4 group too small for metadata".into(),
            ));
        }

        let free_blocks = group_blocks - used_blocks;
        let free_inodes = inodes_per_group - if g == 0 { used_inodes_g0 } else { 0 };
        let used_dirs = if g == 0 { 2 } else { 0 };

        total_free_blocks += free_blocks;
        total_free_inodes += free_inodes;

        groups.push(GroupMeta {
            has_super,
            start_block,
            group_blocks,
            block_bitmap,
            inode_bitmap,
            inode_table,
            first_data_block,
            free_blocks,
            free_inodes,
            used_dirs,
        });
    }

    // Build 1024-byte ext4 superblock
    let mut sb = [0u8; 1024];
    put_u32(&mut sb, 0x00, total_inodes); // s_inodes_count
    put_u32(&mut sb, 0x04, total_blocks); // s_blocks_count_lo
    put_u32(&mut sb, 0x08, total_blocks / 20); // s_r_blocks_count_lo (5%)
    put_u32(&mut sb, 0x0C, total_free_blocks); // s_free_blocks_count_lo
    put_u32(&mut sb, 0x10, total_free_inodes); // s_free_inodes_count
    put_u32(&mut sb, 0x14, 0); // s_first_data_block (0 for 4 KiB blocks)
    put_u32(&mut sb, 0x18, 2); // s_log_block_size (1024 << 2 = 4096)
    put_u32(&mut sb, 0x1C, 2); // s_log_cluster_size
    put_u32(&mut sb, 0x20, blocks_per_group); // s_blocks_per_group
    put_u32(&mut sb, 0x24, blocks_per_group); // s_clusters_per_group
    put_u32(&mut sb, 0x28, inodes_per_group); // s_inodes_per_group
    put_u32(&mut sb, 0x2C, 0); // s_mtime
    put_u32(&mut sb, 0x30, now_secs); // s_wtime
    put_u16(&mut sb, 0x34, 0); // s_mnt_count
    put_u16(&mut sb, 0x36, 0xFFFF); // s_max_mnt_count (unlimited)
    put_u16(&mut sb, 0x38, EXT4_SUPER_MAGIC); // s_magic
    put_u16(&mut sb, 0x3A, 1); // s_state (EXT4_VALID_FS)
    put_u16(&mut sb, 0x3C, 1); // s_errors (CONTINUE)
    put_u16(&mut sb, 0x3E, 0); // s_minor_rev_level
    put_u32(&mut sb, 0x40, now_secs); // s_lastcheck
    put_u32(&mut sb, 0x44, 0); // s_checkinterval
    put_u32(&mut sb, 0x48, 0); // s_creator_os (Linux)
    put_u32(&mut sb, 0x4C, EXT4_DYNAMIC_REV); // s_rev_level
    put_u16(&mut sb, 0x50, 0); // s_def_resuid
    put_u16(&mut sb, 0x52, 0); // s_def_resgid
    put_u32(&mut sb, 0x54, EXT4_FIRST_INO); // s_first_ino
    put_u16(&mut sb, 0x58, EXT4_INODE_SIZE); // s_inode_size
    put_u16(&mut sb, 0x5A, 0); // s_block_group_nr (updated per backup copy)
    put_u32(&mut sb, 0x5C, EXT4_FEATURE_COMPAT_EXT_ATTR); // s_feature_compat
    put_u32(
        &mut sb,
        0x60,
        EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS,
    ); // s_feature_incompat
    put_u32(
        &mut sb,
        0x64,
        EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER
            | EXT4_FEATURE_RO_COMPAT_LARGE_FILE
            | EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE,
    ); // s_feature_ro_compat
    sb[0x68..0x78].copy_from_slice(fs_uuid.as_bytes()); // s_uuid
    let label_bytes = volume_label.as_bytes();
    let label_len = label_bytes.len().min(16);
    sb[0x78..0x78 + label_len].copy_from_slice(&label_bytes[..label_len]); // s_volume_name
    put_u16(&mut sb, 0xFE, 32); // s_desc_size (32-byte group descriptors)
    put_u32(&mut sb, 0x108, now_secs); // s_mkfs_time
    put_u16(&mut sb, 0x15C, 32); // s_min_extra_isize
    put_u16(&mut sb, 0x15E, 32); // s_want_extra_isize

    // Build Group Descriptor Table buffer
    let mut gdt = vec![0u8; (gdt_blocks * EXT4_BLOCK_SIZE) as usize];
    for (idx, gm) in groups.iter().enumerate() {
        let d = &mut gdt[idx * 32..(idx + 1) * 32];
        put_u32(d, 0x00, gm.block_bitmap);
        put_u32(d, 0x04, gm.inode_bitmap);
        put_u32(d, 0x08, gm.inode_table);
        put_u16(d, 0x0C, gm.free_blocks as u16);
        put_u16(d, 0x0E, gm.free_inodes as u16);
        put_u16(d, 0x10, gm.used_dirs);
    }

    let mut io = AlignedPartitionIo::new(handle, layout);
    let zero_block = vec![0u8; EXT4_BLOCK_SIZE as usize];

    // Write every block group's superblock (if sparse), GDT, bitmaps, and zeroed inode table
    for (g_idx, gm) in groups.iter().enumerate() {
        if gm.has_super {
            let mut sb_copy = sb;
            put_u16(&mut sb_copy, 0x5A, g_idx as u16);

            let mut blk0 = vec![0u8; EXT4_BLOCK_SIZE as usize];
            if g_idx == 0 {
                blk0[1024..2048].copy_from_slice(&sb_copy);
            } else {
                blk0[0..1024].copy_from_slice(&sb_copy);
            }
            write_block(&mut io, gm.start_block, &blk0)?;

            io.seek(SeekFrom::Start(
                (gm.start_block as u64 + 1) * EXT4_BLOCK_SIZE as u64,
            ))?;
            io.write_all(&gdt)?;
        }

        // Block bitmap
        let mut bmap = vec![0u8; EXT4_BLOCK_SIZE as usize];
        let used_in_grp = (gm.first_data_block - gm.start_block)
            + if g_idx == 0 { extra_data_blocks_g0 } else { 0 };
        for b in 0..used_in_grp as usize {
            set_bit(&mut bmap, b);
        }
        // Mark out-of-range tail bits as allocated per ext4 spec / e2fsck
        for b in gm.group_blocks as usize..(EXT4_BLOCK_SIZE as usize * 8) {
            set_bit(&mut bmap, b);
        }
        write_block(&mut io, gm.block_bitmap, &bmap)?;

        // Inode bitmap
        let mut imap = vec![0u8; EXT4_BLOCK_SIZE as usize];
        if g_idx == 0 {
            for ino in 0..used_inodes_g0 as usize {
                set_bit(&mut imap, ino);
            }
        }
        for ino in inodes_per_group as usize..(EXT4_BLOCK_SIZE as usize * 8) {
            set_bit(&mut imap, ino);
        }
        write_block(&mut io, gm.inode_bitmap, &imap)?;

        // Zero inode table blocks
        io.seek(SeekFrom::Start(
            gm.inode_table as u64 * EXT4_BLOCK_SIZE as u64,
        ))?;
        for _ in 0..inode_table_blocks {
            io.write_all(&zero_block)?;
        }
    }

    // Write Group 0 root directory, lost+found, optional initial_file, and their inodes
    let g0 = &groups[0];
    let root_dir_blk = g0.first_data_block;
    let lost_found_blk = g0.first_data_block + 1;
    let init_file_blk = g0.first_data_block + 2;

    // 1. Root directory block
    let mut root_blk = vec![0u8; EXT4_BLOCK_SIZE as usize];
    let mut pos = 0usize;
    pos = write_dir_entry(&mut root_blk, pos, 2, ".", EXT4_FT_DIR, false);
    pos = write_dir_entry(&mut root_blk, pos, 2, "..", EXT4_FT_DIR, false);
    if let Some((fname, _)) = initial_file {
        pos = write_dir_entry(&mut root_blk, pos, 11, "lost+found", EXT4_FT_DIR, false);
        write_dir_entry(&mut root_blk, pos, 12, fname, EXT4_FT_REG_FILE, true);
    } else {
        write_dir_entry(&mut root_blk, pos, 11, "lost+found", EXT4_FT_DIR, true);
    }
    write_block(&mut io, root_dir_blk, &root_blk)?;

    // 2. lost+found directory block
    let mut lf_blk = vec![0u8; EXT4_BLOCK_SIZE as usize];
    let lf_pos = write_dir_entry(&mut lf_blk, 0, 11, ".", EXT4_FT_DIR, false);
    write_dir_entry(&mut lf_blk, lf_pos, 2, "..", EXT4_FT_DIR, true);
    write_block(&mut io, lost_found_blk, &lf_blk)?;

    // 3. Optional initial file data block (e.g. `persistence.conf`)
    if let Some((_, content)) = initial_file {
        let mut fblk = vec![0u8; EXT4_BLOCK_SIZE as usize];
        fblk[..content.len()].copy_from_slice(content);
        write_block(&mut io, init_file_blk, &fblk)?;
    }

    // 4. Write inodes 2, 11, [12] in the first inode table block of group 0
    //    (16 inodes of 256 bytes fit in block 0 of the inode table: inodes 1..=16!)
    let mut itable_blk0 = vec![0u8; EXT4_BLOCK_SIZE as usize];
    write_ext4_inode(
        &mut itable_blk0[256..512],
        0x41ED, // S_IFDIR | 0755
        EXT4_BLOCK_SIZE,
        3,
        now_secs,
        root_dir_blk,
    );
    write_ext4_inode(
        &mut itable_blk0[(11 - 1) * 256..11 * 256],
        0x41C0, // S_IFDIR | 0700
        EXT4_BLOCK_SIZE,
        2,
        now_secs,
        lost_found_blk,
    );
    if let Some((_, content)) = initial_file {
        write_ext4_inode(
            &mut itable_blk0[(12 - 1) * 256..12 * 256],
            0x81A4, // S_IFREG | 0644
            content.len() as u32,
            1,
            now_secs,
            init_file_blk,
        );
    }
    write_block(&mut io, g0.inode_table, &itable_blk0)?;

    io.flush_cache()?;
    Ok(())
}

/// Appends a Linux persistence `ext4` partition in the free space after a raw-flashed hybrid Linux ISO,
/// updating MBR and/or GPT partition tables cleanly (relocating backup GPT to end of disk if present).
///
/// - `requested_mib`: desired persistence size in MiB, or `0` to use all remaining free space.
/// - `label`: ext4 volume label (`"writable"` for Ubuntu, `"persistence"` for Debian Live).
/// - `debian_persistence_conf`: if `true`, creates `/persistence.conf` containing `"/ union\n"`.
pub fn append_linux_persistence_partition(
    handle: &mut dyn DeviceHandle,
    image_bytes_written: u64,
    requested_mib: u64,
    label: &str,
    debian_persistence_conf: bool,
) -> Result<PartitionLayout> {
    let total_bytes = handle.size_bytes();
    let sector_size = handle.sector_size().max(512) as u64;
    let total_lbas = total_bytes / sector_size;
    let align_lbas = (1024 * 1024) / sector_size; // 1 MiB alignment

    // Read LBA 0 (MBR) and LBA 1 (potential GPT primary header)
    let mut mbr = vec![0u8; sector_size as usize];
    let mut lba1 = vec![0u8; sector_size as usize];
    handle.seek(SeekFrom::Start(0))?;
    handle.read_exact(&mut mbr)?;
    handle.read_exact(&mut lba1)?;

    let has_mbr_sig = mbr[510] == 0x55 && mbr[511] == 0xAA;
    if !has_mbr_sig {
        return Err(BeagleError::PartitionError(
            "flashed image has no MBR boot signature; cannot append persistence partition".into(),
        ));
    }

    let has_gpt = &lba1[0..8] == b"EFI PART";

    // Compute highest occupied LBA across both the written image size and existing MBR/GPT entries
    let mut highest_end_lba = image_bytes_written.div_ceil(sector_size).saturating_sub(1);
    let mut is_pure_protective_mbr = false;
    let mut first_free_mbr_slot: Option<usize> = None;

    for slot in 0..4 {
        let off = 446 + slot * 16;
        let ptype = mbr[off + 4];
        let pstart = u32::from_le_bytes(mbr[off + 8..off + 12].try_into().unwrap()) as u64;
        let pcount = u32::from_le_bytes(mbr[off + 12..off + 16].try_into().unwrap()) as u64;
        if ptype == 0x00 || pcount == 0 {
            if first_free_mbr_slot.is_none() {
                first_free_mbr_slot = Some(slot);
            }
        } else if ptype == 0xEE && slot == 0 {
            is_pure_protective_mbr = true;
        } else {
            let pend = pstart.saturating_add(pcount).saturating_sub(1);
            highest_end_lba = highest_end_lba.max(pend);
        }
    }

    // Reserve space at end of disk for backup GPT if GPT is present
    let gpt_reserve_lbas: u64 = if has_gpt {
        let num_entries = u32::from_le_bytes(lba1[80..84].try_into().unwrap()) as u64;
        let entry_size = u32::from_le_bytes(lba1[84..88].try_into().unwrap()) as u64;
        let entries_secs = (num_entries * entry_size).div_ceil(sector_size);
        entries_secs + 1
    } else {
        0
    };

    let last_usable_lba = total_lbas
        .checked_sub(1 + gpt_reserve_lbas)
        .ok_or_else(|| BeagleError::PartitionError("disk too small for persistence partition".into()))?;

    // Check GPT entries too if GPT is present (and locate a free GPT slot)
    let mut gpt_entries_buf: Vec<u8> = Vec::new();
    let mut gpt_num_entries = 0u32;
    let mut gpt_entry_size = 0u32;
    let mut gpt_entries_lba = 2u64;
    let mut free_gpt_slot: Option<usize> = None;

    if has_gpt {
        gpt_entries_lba = u64::from_le_bytes(lba1[72..80].try_into().unwrap());
        gpt_num_entries = u32::from_le_bytes(lba1[80..84].try_into().unwrap());
        gpt_entry_size = u32::from_le_bytes(lba1[84..88].try_into().unwrap());
        if gpt_entry_size < 128 || gpt_num_entries == 0 || gpt_num_entries > 1024 {
            return Err(BeagleError::PartitionError(
                "unsupported GPT entry geometry in hybrid ISO".into(),
            ));
        }
        let entries_bytes = (gpt_num_entries as usize) * (gpt_entry_size as usize);
        let entries_secs = (entries_bytes as u64).div_ceil(sector_size);
        gpt_entries_buf = vec![0u8; (entries_secs * sector_size) as usize];
        handle.seek(SeekFrom::Start(gpt_entries_lba * sector_size))?;
        handle.read_exact(&mut gpt_entries_buf)?;

        for i in 0..gpt_num_entries as usize {
            let e = &gpt_entries_buf[i * gpt_entry_size as usize..(i + 1) * gpt_entry_size as usize];
            if e[0..16].iter().all(|&b| b == 0) {
                if free_gpt_slot.is_none() {
                    free_gpt_slot = Some(i);
                }
            } else {
                let end_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
                highest_end_lba = highest_end_lba.max(end_lba);
            }
        }
    }

    // Align persistence partition start up to 1 MiB boundary after the image
    let start_lba = (highest_end_lba + 1).div_ceil(align_lbas) * align_lbas;
    let avail_lbas = last_usable_lba.saturating_sub(start_lba).saturating_add(1);
    let min_lbas = (16 * 1024 * 1024) / sector_size;
    if start_lba > last_usable_lba || avail_lbas < min_lbas {
        return Err(BeagleError::PartitionError(format!(
            "insufficient free space after ISO for persistence partition (available {} MiB, need >= 16 MiB)",
            (avail_lbas * sector_size) / (1024 * 1024)
        )));
    }

    let desired_lbas = if requested_mib == 0 {
        avail_lbas
    } else {
        let req = (requested_mib * 1024 * 1024) / sector_size;
        if req < min_lbas {
            return Err(BeagleError::PartitionError(
                "persistence partition size must be at least 16 MiB".into(),
            ));
        }
        if req > avail_lbas {
            return Err(BeagleError::PartitionError(format!(
                "requested persistence size ({requested_mib} MiB) exceeds free space after ISO ({} MiB)",
                (avail_lbas * sector_size) / (1024 * 1024)
            )));
        }
        req
    };

    // Keep within 32-bit MBR LBA range if using non-protective MBR
    let sector_count = if !is_pure_protective_mbr {
        desired_lbas.min(u32::MAX as u64 - start_lba.min(u32::MAX as u64))
    } else {
        desired_lbas
    };
    let end_lba = start_lba + sector_count - 1;

    // 1. Update GPT if present
    if has_gpt {
        let slot = free_gpt_slot.ok_or_else(|| {
            BeagleError::PartitionError("no free GPT partition slot for persistence".into())
        })?;
        let esz = gpt_entry_size as usize;
        let e = &mut gpt_entries_buf[slot * esz..(slot + 1) * esz];
        e.fill(0);
        e[0..16].copy_from_slice(&LINUX_FILESYSTEM_DATA_GUID.to_bytes_le());
        e[16..32].copy_from_slice(&Uuid::new_v4().to_bytes_le());
        e[32..40].copy_from_slice(&start_lba.to_le_bytes());
        e[40..48].copy_from_slice(&end_lba.to_le_bytes());
        for (i, unit) in label.encode_utf16().take(35).enumerate() {
            let off = 56 + i * 2;
            e[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }

        let entries_bytes = (gpt_num_entries as usize) * esz;
        let entries_crc = crc32fast::hash(&gpt_entries_buf[..entries_bytes]);
        let entries_secs = (entries_bytes as u64).div_ceil(sector_size);
        let backup_entries_lba = total_lbas - 1 - entries_secs;
        let hdr_size = u32::from_le_bytes(lba1[12..16].try_into().unwrap()) as usize;

        // Update Primary GPT Header
        let mut prim = lba1.clone();
        prim[24..32].copy_from_slice(&1u64.to_le_bytes()); // my_lba
        prim[32..40].copy_from_slice(&(total_lbas - 1).to_le_bytes()); // alternate_lba
        prim[48..56].copy_from_slice(&last_usable_lba.to_le_bytes()); // last_usable_lba
        prim[72..80].copy_from_slice(&gpt_entries_lba.to_le_bytes());
        prim[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        prim[16..20].fill(0);
        let prim_crc = crc32fast::hash(&prim[..hdr_size.min(sector_size as usize)]);
        prim[16..20].copy_from_slice(&prim_crc.to_le_bytes());

        // Build Backup GPT Header at last LBA of disk
        let mut back = prim.clone();
        back[24..32].copy_from_slice(&(total_lbas - 1).to_le_bytes());
        back[32..40].copy_from_slice(&1u64.to_le_bytes());
        back[72..80].copy_from_slice(&backup_entries_lba.to_le_bytes());
        back[16..20].fill(0);
        let back_crc = crc32fast::hash(&back[..hdr_size.min(sector_size as usize)]);
        back[16..20].copy_from_slice(&back_crc.to_le_bytes());

        // Write Primary GPT Header + Entries and Backup Entries + Backup Header
        handle.seek(SeekFrom::Start(sector_size))?;
        handle.write_all(&prim)?;
        handle.seek(SeekFrom::Start(gpt_entries_lba * sector_size))?;
        handle.write_all(&gpt_entries_buf)?;

        handle.seek(SeekFrom::Start(backup_entries_lba * sector_size))?;
        handle.write_all(&gpt_entries_buf)?;
        handle.write_all(&back)?;

        // Update Protective MBR size if pure protective MBR
        if is_pure_protective_mbr {
            let pmbr_size = (total_lbas - 1).min(u32::MAX as u64) as u32;
            mbr[458..462].copy_from_slice(&pmbr_size.to_le_bytes());
            handle.seek(SeekFrom::Start(0))?;
            handle.write_all(&mbr)?;
        }
    }

    // 2. Update MBR partition entry (for hybrid MBR / pure MBR Linux ISOs)
    if !is_pure_protective_mbr {
        let Some(slot) = first_free_mbr_slot else {
            if !has_gpt {
                return Err(BeagleError::PartitionError(
                    "all 4 MBR primary partition slots are occupied".into(),
                ));
            }
            // GPT already updated cleanly
            let layout = PartitionLayout {
                scheme: super::PartitionScheme::Gpt,
                sector_size: sector_size as u32,
                start_lba,
                sector_count,
                byte_offset: start_lba * sector_size,
                byte_length: sector_count * sector_size,
                mbr_disk_signature: None,
            };
            let init = debian_persistence_conf.then_some(("persistence.conf", b"/ union\n".as_slice()));
            format_ext4(handle, &layout, label, init)?;
            return Ok(layout);
        };

        if start_lba <= u32::MAX as u64 && sector_count <= u32::MAX as u64 {
            let off = 446 + slot * 16;
            mbr[off] = 0x00; // non-bootable
            mbr[off + 1] = 0xFE;
            mbr[off + 2] = 0xFF;
            mbr[off + 3] = 0xFF;
            mbr[off + 4] = 0x83; // Linux native filesystem
            mbr[off + 5] = 0xFE;
            mbr[off + 6] = 0xFF;
            mbr[off + 7] = 0xFF;
            mbr[off + 8..off + 12].copy_from_slice(&(start_lba as u32).to_le_bytes());
            mbr[off + 12..off + 16].copy_from_slice(&(sector_count as u32).to_le_bytes());
            handle.seek(SeekFrom::Start(0))?;
            handle.write_all(&mbr)?;
        }
    }

    let layout = PartitionLayout {
        scheme: if has_gpt {
            super::PartitionScheme::Gpt
        } else {
            super::PartitionScheme::Mbr
        },
        sector_size: sector_size as u32,
        start_lba,
        sector_count,
        byte_offset: start_lba * sector_size,
        byte_length: sector_count * sector_size,
        mbr_disk_signature: None,
    };

    let init = debian_persistence_conf.then_some(("persistence.conf", b"/ union\n".as_slice()));
    format_ext4(handle, &layout, label, init)?;

    Ok(layout)
}

fn is_sparse_super_group(g: u32) -> bool {
    if g <= 1 {
        return true;
    }
    for base in [3u32, 5, 7] {
        let mut p = base;
        while p < g {
            match p.checked_mul(base) {
                Some(next) => p = next,
                None => break,
            }
        }
        if p == g {
            return true;
        }
    }
    false
}

fn write_block(io: &mut AlignedPartitionIo<'_>, block_idx: u32, data: &[u8]) -> Result<()> {
    io.seek(SeekFrom::Start(block_idx as u64 * EXT4_BLOCK_SIZE as u64))?;
    io.write_all(data)?;
    Ok(())
}

fn write_dir_entry(
    blk: &mut [u8],
    pos: usize,
    inode: u32,
    name: &str,
    file_type: u8,
    is_last: bool,
) -> usize {
    let name_bytes = name.as_bytes();
    let min_len = (8 + name_bytes.len()).div_ceil(4) * 4;
    let rec_len = if is_last { blk.len() - pos } else { min_len };

    put_u32(blk, pos, inode);
    put_u16(blk, pos + 4, rec_len as u16);
    blk[pos + 6] = name_bytes.len() as u8;
    blk[pos + 7] = file_type;
    blk[pos + 8..pos + 8 + name_bytes.len()].copy_from_slice(name_bytes);
    pos + rec_len
}

fn write_ext4_inode(
    buf: &mut [u8],
    mode: u16,
    size_bytes: u32,
    links: u16,
    now_secs: u32,
    data_block: u32,
) {
    buf.fill(0);
    put_u16(buf, 0x00, mode); // i_mode
    put_u16(buf, 0x02, 0); // i_uid
    put_u32(buf, 0x04, size_bytes); // i_size_lo
    put_u32(buf, 0x08, now_secs); // i_atime
    put_u32(buf, 0x0C, now_secs); // i_ctime
    put_u32(buf, 0x10, now_secs); // i_mtime
    put_u16(buf, 0x1A, links); // i_links_count
    put_u32(buf, 0x1C, EXT4_BLOCK_SIZE / 512); // i_blocks_lo (512-byte sectors)
    put_u32(buf, 0x20, EXT4_EXTENTS_FL); // i_flags

    // Extent header at offset 0x28 (i_block[0..12])
    put_u16(buf, 0x28, EXT4_EXTENT_MAGIC); // eh_magic
    put_u16(buf, 0x2A, 1); // eh_entries
    put_u16(buf, 0x2C, 4); // eh_max
    put_u16(buf, 0x2E, 0); // eh_depth
    put_u32(buf, 0x30, 0); // eh_generation

    // Single leaf extent at offset 0x34 (i_block[12..24])
    put_u32(buf, 0x34, 0); // ee_block (logical block 0)
    put_u16(buf, 0x38, 1); // ee_len (1 block)
    put_u16(buf, 0x3A, 0); // ee_start_hi
    put_u32(buf, 0x3C, data_block); // ee_start_lo

    // Extra inode size (offset 0x80 = 128)
    put_u16(buf, 0x80, 32); // i_extra_isize
    put_u32(buf, 0x90, now_secs); // i_crtime
}

#[inline]
fn set_bit(bitmap: &mut [u8], bit: usize) {
    bitmap[bit / 8] |= 1u8 << (bit % 8);
}

#[inline]
fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
