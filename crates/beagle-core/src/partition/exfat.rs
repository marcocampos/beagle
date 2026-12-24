use super::PartitionLayout;
use super::fat32::AlignedPartitionIo;
use crate::device::DeviceHandle;
use crate::{BeagleError, Result};
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom, Write};
use uuid::Uuid;

const EXFAT_OEM_NAME: &[u8; 8] = b"EXFAT   ";
const EXFAT_EOC: u32 = 0xFFFF_FFFF;
const EXFAT_MEDIA_FAT0: u32 = 0xFFFF_FFF8;

const ENTRY_TYPE_ALLOC_BITMAP: u8 = 0x81;
const ENTRY_TYPE_UPCASE_TABLE: u8 = 0x82;
const ENTRY_TYPE_VOLUME_LABEL: u8 = 0x83;
const ENTRY_TYPE_FILE: u8 = 0x85;
const ENTRY_TYPE_STREAM_EXT: u8 = 0xC0;
const ENTRY_TYPE_FILE_NAME: u8 = 0xC1;

const ATTR_DIRECTORY: u16 = 0x0010;
const ATTR_ARCHIVE: u16 = 0x0020;

/// Fixed valid DOS timestamp: 2026-01-01 00:00:00 (matches Microsoft exFAT Timestamp format).
const DEFAULT_EXFAT_TIMESTAMP: u32 = ((2026 - 1980) << 25) | (1 << 21) | (1 << 16);

/// Selects Microsoft-recommended exFAT cluster size based on partition capacity.
pub fn recommended_exfat_cluster_size(partition_bytes: u64, sector_size: u32) -> u32 {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    let target = if partition_bytes < 256 * MIB {
        4 * 1024
    } else if partition_bytes < 32 * GIB {
        32 * 1024
    } else {
        128 * 1024
    };
    target.max(sector_size)
}

#[derive(Debug, Clone)]
pub struct ExFatGeometry {
    pub sector_size: u32,
    pub sector_shift: u8,
    pub sectors_per_cluster: u32,
    pub spc_shift: u8,
    pub cluster_size: u32,
    pub partition_offset_lba: u64,
    pub volume_length_sectors: u64,
    pub fat_offset_sectors: u32,
    pub fat_length_sectors: u32,
    pub cluster_heap_offset_sectors: u32,
    pub cluster_count: u32,
}

impl ExFatGeometry {
    pub fn compute(layout: &PartitionLayout) -> Result<Self> {
        let sector_size = layout.sector_size.max(512);
        if !sector_size.is_power_of_two() {
            return Err(BeagleError::FilesystemError(format!(
                "exFAT requires power-of-two sector size, got {sector_size}"
            )));
        }
        let sector_shift = sector_size.trailing_zeros() as u8;
        let cluster_size = recommended_exfat_cluster_size(layout.byte_length, sector_size);
        let sectors_per_cluster = (cluster_size / sector_size).max(1);
        let spc_shift = sectors_per_cluster.trailing_zeros() as u8;

        let volume_length_sectors = layout.sector_count;
        // Main (12 sectors) + Backup (12 sectors) = 24 sectors; align FAT start to cluster boundary
        let fat_offset_sectors = 24u32.max(sectors_per_cluster);
        if volume_length_sectors <= (fat_offset_sectors as u64) + (sectors_per_cluster as u64) * 16 {
            return Err(BeagleError::FilesystemError(
                "partition too small for exFAT volume".into(),
            ));
        }

        // Compute FAT length and cluster count iteratively until exact
        let mut cluster_count = ((volume_length_sectors - fat_offset_sectors as u64)
            / sectors_per_cluster as u64)
            .min(u32::MAX as u64 - 16) as u32;
        let mut fat_length_sectors: u32;
        let mut cluster_heap_offset_sectors: u32;
        loop {
            let fat_bytes = (cluster_count as u64 + 2) * 4;
            fat_length_sectors = fat_bytes.div_ceil(sector_size as u64) as u32;
            let raw_heap = fat_offset_sectors + fat_length_sectors;
            // Align ClusterHeapOffset to cluster boundary for optimal flash alignment
            cluster_heap_offset_sectors = raw_heap.div_ceil(sectors_per_cluster) * sectors_per_cluster;
            let avail_sectors = volume_length_sectors
                .checked_sub(cluster_heap_offset_sectors as u64)
                .ok_or_else(|| {
                    BeagleError::FilesystemError("partition too small for exFAT cluster heap".into())
                })?;
            let new_clusters = (avail_sectors / sectors_per_cluster as u64) as u32;
            if new_clusters >= cluster_count {
                cluster_count = new_clusters;
                break;
            }
            cluster_count = new_clusters;
        }

        if cluster_count < 16 {
            return Err(BeagleError::FilesystemError(
                "exFAT partition has fewer than 16 clusters".into(),
            ));
        }

        Ok(Self {
            sector_size,
            sector_shift,
            sectors_per_cluster,
            spc_shift,
            cluster_size,
            partition_offset_lba: layout.start_lba,
            volume_length_sectors,
            fat_offset_sectors,
            fat_length_sectors,
            cluster_heap_offset_sectors,
            cluster_count,
        })
    }

    #[inline]
    pub fn cluster_byte_offset(&self, cluster: u32) -> u64 {
        let heap_off = self.cluster_heap_offset_sectors as u64 * self.sector_size as u64;
        heap_off + (cluster as u64 - 2) * self.cluster_size as u64
    }
}

#[derive(Debug, Default)]
struct DirNode {
    /// Original-case name -> child entry (keyed by ASCII/UTF-16 uppercase for case-insensitive dedup)
    children: BTreeMap<String, NodeEntry>,
}

#[derive(Debug)]
enum NodeEntry {
    Dir {
        name: String,
        node: DirNode,
    },
    File {
        name: String,
        first_cluster: u32,
        size: u64,
    },
}

/// Streaming pure-Rust exFAT volume formatter & writer.
///
/// Writes file payloads sequentially directly to the underlying block device via
/// `AlignedPartitionIo` (supporting arbitrarily large `>4 GiB` files with constant RAM),
/// then finalizes the directory tree, Allocation Bitmap, Up-Case Table, FAT, and
/// Main + Backup Boot Regions on [`ExFatBuilder::finish`].
pub struct ExFatBuilder<'a> {
    io: AlignedPartitionIo<'a>,
    geom: ExFatGeometry,
    volume_label: String,
    serial: u32,
    upcase: Vec<u16>,
    upcase_bytes: Vec<u8>,
    upcase_checksum: u32,
    bitmap_first_cluster: u32,
    bitmap_bytes_len: u64,
    upcase_first_cluster: u32,
    /// Next free cluster index (`>= 2`).
    next_cluster: u32,
    /// Allocated FAT entries: `fat[c - 2]` holds the next cluster or `EXFAT_EOC` (`0` = free).
    fat_entries: Vec<u32>,
    /// In-memory directory hierarchy (metadata only; file payloads are streamed straight to disk).
    root: DirNode,
}

impl<'a> ExFatBuilder<'a> {
    pub fn create(
        handle: &'a mut dyn DeviceHandle,
        layout: &PartitionLayout,
        volume_label: &str,
    ) -> Result<Self> {
        let geom = ExFatGeometry::compute(layout)?;
        let mut io = AlignedPartitionIo::new(handle, layout);
        let heap_byte_off = geom.cluster_heap_offset_sectors as u64 * geom.sector_size as u64;
        io.align_to_data_offset(heap_byte_off)?;

        let (upcase, upcase_bytes, upcase_checksum) = build_upcase_table();

        let bitmap_bytes_len = (geom.cluster_count as u64).div_ceil(8);
        let bitmap_clusters = bitmap_bytes_len.div_ceil(geom.cluster_size as u64) as u32;
        let upcase_clusters = (upcase_bytes.len() as u64).div_ceil(geom.cluster_size as u64) as u32;

        let mut fat_entries = Vec::with_capacity((bitmap_clusters + upcase_clusters + 1024) as usize);
        let mut next_cluster = 2u32;

        // Reserve Allocation Bitmap clusters starting at cluster 2
        let bitmap_first_cluster = next_cluster;
        allocate_chain_in_vec(&mut fat_entries, &mut next_cluster, bitmap_clusters, geom.cluster_count)?;

        // Reserve Up-Case Table clusters immediately after bitmap
        let upcase_first_cluster = next_cluster;
        allocate_chain_in_vec(&mut fat_entries, &mut next_cluster, upcase_clusters, geom.cluster_count)?;

        let serial_uuid = Uuid::new_v4();
        let serial = u32::from_le_bytes(serial_uuid.as_bytes()[0..4].try_into().unwrap());

        Ok(Self {
            io,
            geom,
            volume_label: sanitize_exfat_label(volume_label),
            serial,
            upcase,
            upcase_bytes,
            upcase_checksum,
            bitmap_first_cluster,
            bitmap_bytes_len,
            upcase_first_cluster,
            next_cluster,
            fat_entries,
            root: DirNode::default(),
        })
    }

    pub fn geometry(&self) -> &ExFatGeometry {
        &self.geom
    }

    pub fn ensure_dir_all(&mut self, rel_dir: &str) -> Result<()> {
        let mut cur = &mut self.root;
        for comp in rel_dir.split('/').filter(|s| !s.is_empty()) {
            let key = comp.to_ascii_uppercase();
            let entry = cur.children.entry(key).or_insert_with(|| NodeEntry::Dir {
                name: comp.to_string(),
                node: DirNode::default(),
            });
            match entry {
                NodeEntry::Dir { node, .. } => cur = node,
                NodeEntry::File { .. } => {
                    return Err(BeagleError::FilesystemError(format!(
                        "exFAT path conflict: '{comp}' in '{rel_dir}' is already a file"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Streams a file of arbitrary size (including `>4 GiB`) directly into sequential exFAT clusters
    /// while invoking `on_chunk(chunk_bytes)` for hashing and progress reporting.
    pub fn write_file_from_reader<R: Read, F: FnMut(&[u8]) -> Result<()>>(
        &mut self,
        rel_path: &str,
        reader: &mut R,
        buf: &mut [u8],
        mut on_chunk: F,
    ) -> Result<u64> {
        let (parent_parts, file_name) = split_rel_path(rel_path)?;
        let cluster_size = self.geom.cluster_size as usize;

        // Ensure parent directories exist in tree
        if !parent_parts.is_empty() {
            self.ensure_dir_all(&parent_parts.join("/"))?;
        }

        let start_cluster = self.next_cluster;
        let mut total_written: u64 = 0;
        let mut clusters_used: u32 = 0;
        let mut cluster_fill: usize = 0;

        // Seek to start of next free cluster
        if start_cluster < self.geom.cluster_count + 2 {
            let off = self.geom.cluster_byte_offset(start_cluster);
            self.io.seek(SeekFrom::Start(off))?;
        }

        loop {
            let n = reader.read(buf)?;
            if n == 0 {
                break;
            }
            on_chunk(&buf[..n])?;

            let new_total = total_written + n as u64;
            let needed_clusters = new_total.div_ceil(cluster_size as u64) as u32;
            if needed_clusters > clusters_used {
                let extra = needed_clusters - clusters_used;
                if (self.next_cluster as u64 - 2) + extra as u64 > self.geom.cluster_count as u64 {
                    return Err(BeagleError::FilesystemError(format!(
                        "exFAT volume out of space while writing '{rel_path}'"
                    )));
                }
                clusters_used = needed_clusters;
            }

            self.io.write_all(&buf[..n])?;
            total_written = new_total;
            cluster_fill = (cluster_fill + n) % cluster_size;
        }

        // Zero-pad the tail of the final cluster cleanly
        if total_written > 0 && cluster_fill > 0 {
            let pad = cluster_size - cluster_fill;
            let zeros = vec![0u8; pad.min(64 * 1024)];
            let mut rem = pad;
            while rem > 0 {
                let take = rem.min(zeros.len());
                self.io.write_all(&zeros[..take])?;
                rem -= take;
            }
        }

        let first_cluster = if total_written == 0 {
            0
        } else {
            allocate_chain_in_vec(
                &mut self.fat_entries,
                &mut self.next_cluster,
                clusters_used,
                self.geom.cluster_count,
            )?;
            start_cluster
        };

        self.insert_file_entry(&parent_parts, file_name, first_cluster, total_written)?;
        Ok(total_written)
    }

    /// Convenience helper for writing an in-memory buffer as an exFAT file.
    pub fn write_file_bytes(&mut self, rel_path: &str, data: &[u8]) -> Result<u64> {
        let mut cursor = io::Cursor::new(data);
        let mut buf = vec![0u8; 64 * 1024];
        self.write_file_from_reader(rel_path, &mut cursor, &mut buf, |_| Ok(()))
    }

    fn insert_file_entry(
        &mut self,
        parent_parts: &[&str],
        file_name: &str,
        first_cluster: u32,
        size: u64,
    ) -> Result<()> {
        let mut cur = &mut self.root;
        for &comp in parent_parts {
            let key = comp.to_ascii_uppercase();
            let entry = cur.children.entry(key).or_insert_with(|| NodeEntry::Dir {
                name: comp.to_string(),
                node: DirNode::default(),
            });
            match entry {
                NodeEntry::Dir { node, .. } => cur = node,
                NodeEntry::File { .. } => {
                    return Err(BeagleError::FilesystemError(format!(
                        "exFAT parent '{comp}' is a file"
                    )));
                }
            }
        }
        cur.children.insert(
            file_name.to_ascii_uppercase(),
            NodeEntry::File {
                name: file_name.to_string(),
                first_cluster,
                size,
            },
        );
        Ok(())
    }

    /// Finalizes all directory clusters, Allocation Bitmap, Up-Case Table, FAT, and Main + Backup
    /// Boot Regions, then flushes the underlying `AlignedPartitionIo`.
    pub fn finish(mut self) -> Result<()> {
        // 1. Write directory tree bottom-up so every parent directory knows its children's
        //    exact first cluster and byte length!
        let root_node = std::mem::take(&mut self.root);
        let (root_first_cluster, _root_size) = self.write_dir_recursive(&root_node, true)?;

        // 2. Write Allocation Bitmap at `bitmap_first_cluster`
        let total_allocated = self.next_cluster - 2;
        let mut bitmap = vec![0u8; self.bitmap_bytes_len as usize];
        for c_idx in 0..total_allocated as usize {
            bitmap[c_idx / 8] |= 1u8 << (c_idx % 8);
        }
        let bitmap_padded_len =
            align_up_u64(bitmap.len() as u64, self.geom.cluster_size as u64) as usize;
        bitmap.resize(bitmap_padded_len, 0);
        let bitmap_off = self.geom.cluster_byte_offset(self.bitmap_first_cluster);
        self.io.seek(SeekFrom::Start(bitmap_off))?;
        self.io.write_all(&bitmap)?;

        // 3. Write Up-Case Table at `upcase_first_cluster`
        let upcase_off = self.geom.cluster_byte_offset(self.upcase_first_cluster);
        self.io.seek(SeekFrom::Start(upcase_off))?;
        self.io.write_all(&self.upcase_bytes)?;
        let upcase_rem = self.upcase_bytes.len() % self.geom.cluster_size as usize;
        if upcase_rem > 0 {
            let pad = vec![0u8; self.geom.cluster_size as usize - upcase_rem];
            self.io.write_all(&pad)?;
        }

        // 4. Write FAT Region (`FAT[0]`, `FAT[1]`, then `fat_entries`, zero-padded to `FatLength`)
        let fat_off = self.geom.fat_offset_sectors as u64 * self.geom.sector_size as u64;
        let fat_total_bytes = self.geom.fat_length_sectors as u64 * self.geom.sector_size as u64;
        self.io.seek(SeekFrom::Start(fat_off))?;
        let mut fat_buf = Vec::with_capacity(1024 * 1024);
        fat_buf.extend_from_slice(&EXFAT_MEDIA_FAT0.to_le_bytes());
        fat_buf.extend_from_slice(&EXFAT_EOC.to_le_bytes());
        let mut written_fat_bytes = 8u64;

        for &val in &self.fat_entries {
            fat_buf.extend_from_slice(&val.to_le_bytes());
            if fat_buf.len() >= 1024 * 1024 {
                self.io.write_all(&fat_buf)?;
                written_fat_bytes += fat_buf.len() as u64;
                fat_buf.clear();
            }
        }
        if !fat_buf.is_empty() {
            self.io.write_all(&fat_buf)?;
            written_fat_bytes += fat_buf.len() as u64;
            fat_buf.clear();
        }
        // Zero remaining FAT bytes so no stale clusters appear allocated
        let zero_chunk = vec![0u8; 64 * 1024];
        while written_fat_bytes < fat_total_bytes {
            let take = ((fat_total_bytes - written_fat_bytes) as usize).min(zero_chunk.len());
            self.io.write_all(&zero_chunk[..take])?;
            written_fat_bytes += take as u64;
        }

        // 5. Write Main Boot Region (sectors 0..12) and Backup Boot Region (sectors 12..24)
        let percent_in_use =
            ((total_allocated as u64 * 100) / self.geom.cluster_count as u64).min(100) as u8;
        let boot_region = build_exfat_boot_region(
            &self.geom,
            root_first_cluster,
            self.serial,
            percent_in_use,
        );
        self.io.seek(SeekFrom::Start(0))?;
        self.io.write_all(&boot_region)?; // Main boot region (sectors 0..12)
        self.io.write_all(&boot_region)?; // Backup boot region (sectors 12..24)

        self.io.flush_cache()?;
        Ok(())
    }

    fn write_dir_recursive(&mut self, dir: &DirNode, is_root: bool) -> Result<(u32, u64)> {
        // First recurse into child directories so their cluster locations are finalized
        let mut serialized_entries: Vec<u8> = Vec::new();

        if is_root {
            // 1. Volume Label entry (0x83)
            let mut label_entry = [0u8; 32];
            label_entry[0] = ENTRY_TYPE_VOLUME_LABEL;
            let utf16_label: Vec<u16> = self.volume_label.encode_utf16().take(11).collect();
            label_entry[1] = utf16_label.len() as u8;
            for (i, &u) in utf16_label.iter().enumerate() {
                label_entry[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            serialized_entries.extend_from_slice(&label_entry);

            // 2. Allocation Bitmap entry (0x81)
            let mut bm_entry = [0u8; 32];
            bm_entry[0] = ENTRY_TYPE_ALLOC_BITMAP;
            bm_entry[1] = 0x00; // First Allocation Bitmap
            bm_entry[20..24].copy_from_slice(&self.bitmap_first_cluster.to_le_bytes());
            bm_entry[24..32].copy_from_slice(&self.bitmap_bytes_len.to_le_bytes());
            serialized_entries.extend_from_slice(&bm_entry);

            // 3. Up-Case Table entry (0x82)
            let mut uc_entry = [0u8; 32];
            uc_entry[0] = ENTRY_TYPE_UPCASE_TABLE;
            uc_entry[4..8].copy_from_slice(&self.upcase_checksum.to_le_bytes());
            uc_entry[20..24].copy_from_slice(&self.upcase_first_cluster.to_le_bytes());
            uc_entry[24..32].copy_from_slice(&(self.upcase_bytes.len() as u64).to_le_bytes());
            serialized_entries.extend_from_slice(&uc_entry);
        }

        for entry in dir.children.values() {
            match entry {
                NodeEntry::Dir { name, node } => {
                    let (child_cluster, child_len) = self.write_dir_recursive(node, false)?;
                    let set = encode_entry_set(
                        name,
                        ATTR_DIRECTORY,
                        child_cluster,
                        child_len,
                        &self.upcase,
                    )?;
                    serialized_entries.extend_from_slice(&set);
                }
                NodeEntry::File {
                    name,
                    first_cluster,
                    size,
                } => {
                    let set = encode_entry_set(
                        name,
                        ATTR_ARCHIVE,
                        *first_cluster,
                        *size,
                        &self.upcase,
                    )?;
                    serialized_entries.extend_from_slice(&set);
                }
            }
        }

        // Pad directory stream to a whole number of clusters (at least 1 cluster even if empty)
        let cluster_size = self.geom.cluster_size as usize;
        let dir_clusters = (serialized_entries.len().max(1)).div_ceil(cluster_size) as u32;
        let dir_byte_len = dir_clusters as usize * cluster_size;
        serialized_entries.resize(dir_byte_len, 0);

        let first_cluster = self.next_cluster;
        allocate_chain_in_vec(
            &mut self.fat_entries,
            &mut self.next_cluster,
            dir_clusters,
            self.geom.cluster_count,
        )?;

        let dir_off = self.geom.cluster_byte_offset(first_cluster);
        self.io.seek(SeekFrom::Start(dir_off))?;
        self.io.write_all(&serialized_entries)?;

        Ok((first_cluster, dir_byte_len as u64))
    }
}

fn allocate_chain_in_vec(
    fat: &mut Vec<u32>,
    next_cluster: &mut u32,
    count: u32,
    cluster_count: u32,
) -> Result<()> {
    if count == 0 {
        return Ok(());
    }
    let start = *next_cluster;
    let end = start
        .checked_add(count)
        .ok_or_else(|| BeagleError::FilesystemError("exFAT cluster overflow".into()))?;
    if end - 2 > cluster_count {
        return Err(BeagleError::FilesystemError(
            "exFAT partition out of free clusters".into(),
        ));
    }
    for c in start..end {
        let next = if c + 1 == end { EXFAT_EOC } else { c + 1 };
        fat.push(next);
    }
    *next_cluster = end;
    Ok(())
}

fn encode_entry_set(
    name: &str,
    attributes: u16,
    first_cluster: u32,
    data_length: u64,
    upcase: &[u16],
) -> Result<Vec<u8>> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    if utf16.is_empty() || utf16.len() > 255 {
        return Err(BeagleError::FilesystemError(format!(
            "invalid exFAT filename length ({}) for '{name}'",
            utf16.len()
        )));
    }
    let name_entries = utf16.len().div_ceil(15);
    let secondary_count = (1 + name_entries) as u8;
    let total_entries = 1 + secondary_count as usize;
    let mut buf = vec![0u8; total_entries * 32];

    // Entry 0: File Directory Entry (0x85)
    buf[0] = ENTRY_TYPE_FILE;
    buf[1] = secondary_count;
    // buf[2..4] = SetChecksum (computed at end)
    buf[4..6].copy_from_slice(&attributes.to_le_bytes());
    buf[8..12].copy_from_slice(&DEFAULT_EXFAT_TIMESTAMP.to_le_bytes());
    buf[12..16].copy_from_slice(&DEFAULT_EXFAT_TIMESTAMP.to_le_bytes());
    buf[16..20].copy_from_slice(&DEFAULT_EXFAT_TIMESTAMP.to_le_bytes());

    // Entry 1: Stream Extension Entry (0xC0)
    let s = &mut buf[32..64];
    s[0] = ENTRY_TYPE_STREAM_EXT;
    s[1] = 0x01; // AllocationPossible = 1, NoFatChain = 0 (FAT chain valid)
    s[3] = utf16.len() as u8;
    let name_hash = exfat_name_hash(&utf16, upcase);
    s[4..6].copy_from_slice(&name_hash.to_le_bytes());
    s[8..16].copy_from_slice(&data_length.to_le_bytes()); // ValidDataLength
    s[20..24].copy_from_slice(&first_cluster.to_le_bytes());
    s[24..32].copy_from_slice(&data_length.to_le_bytes()); // DataLength

    // Entries 2..: File Name Entries (0xC1)
    for (i, chunk) in utf16.chunks(15).enumerate() {
        let e = &mut buf[(2 + i) * 32..(3 + i) * 32];
        e[0] = ENTRY_TYPE_FILE_NAME;
        e[1] = 0x00; // Must be zero per exFAT spec
        for (j, &u) in chunk.iter().enumerate() {
            e[2 + j * 2..4 + j * 2].copy_from_slice(&u.to_le_bytes());
        }
    }

    // Compute 16-bit entry set checksum (skipping bytes 2 and 3)
    let checksum = exfat_entry_set_checksum(&buf);
    buf[2..4].copy_from_slice(&checksum.to_le_bytes());

    Ok(buf)
}

pub fn exfat_entry_set_checksum(set_bytes: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for (i, &b) in set_bytes.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(b as u16);
    }
    sum
}

pub fn exfat_name_hash(utf16_name: &[u16], upcase: &[u16]) -> u16 {
    let mut hash: u16 = 0;
    for &unit in utf16_name {
        let up = upcase[unit as usize];
        for b in up.to_le_bytes() {
            hash = hash.rotate_right(1).wrapping_add(b as u16);
        }
    }
    hash
}

pub fn exfat_boot_checksum(sectors_0_to_10: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for (i, &b) in sectors_0_to_10.iter().enumerate() {
        if i == 106 || i == 107 || i == 112 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(b as u32);
    }
    sum
}

fn build_upcase_table() -> (Vec<u16>, Vec<u8>, u32) {
    let mut table = vec![0u16; 65536];
    for (cp, slot) in table.iter_mut().enumerate() {
        let up = if (0x61..=0x7A).contains(&cp) {
            (cp - 0x20) as u16
        } else if let Some(ch) = char::from_u32(cp as u32) {
            let mut it = ch.to_uppercase();
            if let (Some(u), None) = (it.next(), it.next())
                && (u as u32) <= 0xFFFF
            {
                u as u16
            } else {
                cp as u16
            }
        } else {
            cp as u16
        };
        *slot = up;
    }

    let mut bytes = Vec::with_capacity(65536 * 2);
    let mut checksum: u32 = 0;
    for &u in &table {
        let le = u.to_le_bytes();
        bytes.extend_from_slice(&le);
        checksum = checksum.rotate_right(1).wrapping_add(le[0] as u32);
        checksum = checksum.rotate_right(1).wrapping_add(le[1] as u32);
    }

    (table, bytes, checksum)
}

fn build_exfat_boot_region(
    geom: &ExFatGeometry,
    root_first_cluster: u32,
    serial: u32,
    percent_in_use: u8,
) -> Vec<u8> {
    let sec = geom.sector_size as usize;
    let mut region = vec![0u8; 12 * sec];

    // Sector 0: Main Boot Sector
    let vbr = &mut region[0..sec];
    vbr[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    vbr[3..11].copy_from_slice(EXFAT_OEM_NAME);
    vbr[64..72].copy_from_slice(&geom.partition_offset_lba.to_le_bytes());
    vbr[72..80].copy_from_slice(&geom.volume_length_sectors.to_le_bytes());
    vbr[80..84].copy_from_slice(&geom.fat_offset_sectors.to_le_bytes());
    vbr[84..88].copy_from_slice(&geom.fat_length_sectors.to_le_bytes());
    vbr[88..92].copy_from_slice(&geom.cluster_heap_offset_sectors.to_le_bytes());
    vbr[92..96].copy_from_slice(&geom.cluster_count.to_le_bytes());
    vbr[96..100].copy_from_slice(&root_first_cluster.to_le_bytes());
    vbr[100..104].copy_from_slice(&serial.to_le_bytes());
    vbr[104..106].copy_from_slice(&0x0100u16.to_le_bytes()); // Revision 1.00
    vbr[106..108].copy_from_slice(&0x0000u16.to_le_bytes()); // VolumeFlags
    vbr[108] = geom.sector_shift;
    vbr[109] = geom.spc_shift;
    vbr[110] = 1; // NumberOfFats
    vbr[111] = 0x80; // DriveSelect
    vbr[112] = percent_in_use;
    vbr[510] = 0x55;
    vbr[511] = 0xAA;

    // Sectors 1..8: Extended Boot Sectors (trailing signature 0xAA550000 in last 4 bytes)
    for s in 1..=8 {
        let base = s * sec;
        region[base + sec - 2] = 0x55;
        region[base + sec - 1] = 0xAA;
    }

    // Sectors 9 & 10: OEM Parameters & Reserved (already zero)

    // Sector 11: Boot Checksum Sector (checksum over sectors 0..11 repeated across sector)
    let csum = exfat_boot_checksum(&region[0..11 * sec]).to_le_bytes();
    let csum_sec = &mut region[11 * sec..12 * sec];
    for chunk in csum_sec.as_chunks_mut::<4>().0 {
        chunk.copy_from_slice(&csum);
    }

    region
}

pub fn sanitize_exfat_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .filter(|&c| {
            !c.is_control() && !matches!(c, '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|')
        })
        .take(11)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "BEAGLE_USB".to_string()
    } else {
        trimmed.to_string()
    }
}

fn split_rel_path(rel_path: &str) -> Result<(Vec<&str>, &str)> {
    let parts: Vec<&str> = rel_path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(BeagleError::FilesystemError("empty exFAT file path".into()));
    }
    let (&file_name, parents) = parts.split_last().unwrap();
    Ok((parents.to_vec(), file_name))
}

fn align_up_u64(val: u64, align: u64) -> u64 {
    val.div_ceil(align) * align
}

// ============================================================================
// Pure-Rust exFAT Reader (used for read-back verification and tests)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ExFatDirEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub first_cluster: u32,
    pub data_length: u64,
    pub no_fat_chain: bool,
}

/// Read-only pure-Rust exFAT reader operating directly over an [`AlignedPartitionIo`].
pub struct ExFatReader<'a> {
    io: AlignedPartitionIo<'a>,
    geom: ExFatGeometry,
    root_first_cluster: u32,
}

impl<'a> ExFatReader<'a> {
    pub fn open(handle: &'a mut dyn DeviceHandle, layout: &PartitionLayout) -> Result<Self> {
        let mut io = AlignedPartitionIo::new(handle, layout);
        io.seek(SeekFrom::Start(0))?;
        let mut vbr = [0u8; 512];
        io.read_exact(&mut vbr)?;

        if &vbr[3..11] != EXFAT_OEM_NAME || vbr[510] != 0x55 || vbr[511] != 0xAA {
            return Err(BeagleError::FilesystemError(
                "invalid exFAT boot sector signature".into(),
            ));
        }

        let sector_shift = vbr[108];
        let spc_shift = vbr[109];
        if !(9..=12).contains(&sector_shift) || (sector_shift as u32 + spc_shift as u32) > 25 {
            return Err(BeagleError::FilesystemError(
                "invalid exFAT sector/cluster shift".into(),
            ));
        }
        let sector_size = 1u32 << sector_shift;
        let sectors_per_cluster = 1u32 << spc_shift;
        let cluster_size = sector_size * sectors_per_cluster;

        // Verify Boot Checksum Sector (sector 11)
        let mut boot12 = vec![0u8; 12 * sector_size as usize];
        io.seek(SeekFrom::Start(0))?;
        io.read_exact(&mut boot12)?;
        let expected_csum = exfat_boot_checksum(&boot12[..11 * sector_size as usize]);
        let stored_csum = u32::from_le_bytes(
            boot12[11 * sector_size as usize..11 * sector_size as usize + 4]
                .try_into()
                .unwrap(),
        );
        if expected_csum != stored_csum {
            return Err(BeagleError::FilesystemError(format!(
                "exFAT boot checksum mismatch (expected 0x{expected_csum:08x}, got 0x{stored_csum:08x})"
            )));
        }

        let geom = ExFatGeometry {
            sector_size,
            sector_shift,
            sectors_per_cluster,
            spc_shift,
            cluster_size,
            partition_offset_lba: u64::from_le_bytes(vbr[64..72].try_into().unwrap()),
            volume_length_sectors: u64::from_le_bytes(vbr[72..80].try_into().unwrap()),
            fat_offset_sectors: u32::from_le_bytes(vbr[80..84].try_into().unwrap()),
            fat_length_sectors: u32::from_le_bytes(vbr[84..88].try_into().unwrap()),
            cluster_heap_offset_sectors: u32::from_le_bytes(vbr[88..92].try_into().unwrap()),
            cluster_count: u32::from_le_bytes(vbr[92..96].try_into().unwrap()),
        };
        let root_first_cluster = u32::from_le_bytes(vbr[96..100].try_into().unwrap());

        let heap_byte_off = geom.cluster_heap_offset_sectors as u64 * geom.sector_size as u64;
        io.align_to_data_offset(heap_byte_off)?;

        Ok(Self {
            io,
            geom,
            root_first_cluster,
        })
    }

    pub fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>> {
        if cluster < 2 || cluster >= self.geom.cluster_count + 2 {
            return Ok(None);
        }
        let fat_byte_off =
            self.geom.fat_offset_sectors as u64 * self.geom.sector_size as u64 + cluster as u64 * 4;
        self.io.seek(SeekFrom::Start(fat_byte_off))?;
        let mut raw = [0u8; 4];
        self.io.read_exact(&mut raw)?;
        let val = u32::from_le_bytes(raw);
        if !(2..0xFFFF_FFF8).contains(&val) || val >= self.geom.cluster_count + 2 {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }

    fn read_chain_all(
        &mut self,
        first_cluster: u32,
        max_bytes: Option<u64>,
        no_fat_chain: bool,
    ) -> Result<Vec<u8>> {
        if first_cluster < 2 {
            return Ok(Vec::new());
        }
        let max_valid_cluster = self.geom.cluster_count.saturating_add(2);
        let cluster_size = self.geom.cluster_size as usize;
        // Directory chains read into memory should never exceed 64 MiB (prevents OOM on corrupt volumes).
        const MAX_DIR_CHAIN_BYTES: u64 = 64 * 1024 * 1024;
        let cap_bytes = max_bytes
            .unwrap_or(MAX_DIR_CHAIN_BYTES)
            .min(MAX_DIR_CHAIN_BYTES);
        let mut out = Vec::new();
        let mut cur = first_cluster;
        let mut remaining = cap_bytes;
        let mut buf = vec![0u8; cluster_size];
        let mut visited: HashSet<u32> = HashSet::new();

        while remaining > 0 {
            if cur < 2 || cur >= max_valid_cluster {
                return Err(BeagleError::FilesystemError(format!(
                    "exFAT cluster index {cur} out of bounds (max {})",
                    max_valid_cluster.saturating_sub(1)
                )));
            }
            if !visited.insert(cur) {
                return Err(BeagleError::FilesystemError(format!(
                    "corrupt exFAT FAT cluster cycle detected at cluster {cur}"
                )));
            }

            let off = self.geom.cluster_byte_offset(cur);
            self.io.seek(SeekFrom::Start(off))?;
            let to_read = (remaining as usize).min(cluster_size);
            self.io.read_exact(&mut buf[..to_read])?;
            out.extend_from_slice(&buf[..to_read]);
            remaining -= to_read as u64;
            if remaining == 0 {
                break;
            }
            if no_fat_chain {
                cur = cur.checked_add(1).ok_or_else(|| {
                    BeagleError::FilesystemError("exFAT cluster index overflow".into())
                })?;
            } else if let Some(next) = self.next_cluster(cur)? {
                cur = next;
            } else {
                break;
            }
        }
        Ok(out)
    }

    pub fn list_dir_cluster(&mut self, first_cluster: u32, no_fat_chain: bool, dir_len: Option<u64>) -> Result<Vec<ExFatDirEntryInfo>> {
        let raw = self.read_chain_all(first_cluster, dir_len, no_fat_chain)?;
        let mut entries = Vec::new();
        let mut i = 0usize;

        while i + 32 <= raw.len() {
            let etype = raw[i];
            if etype == 0x00 {
                break; // End of directory
            }
            if etype == ENTRY_TYPE_FILE {
                let secondary_count = raw[i + 1] as usize;
                let set_bytes = (1 + secondary_count) * 32;
                if secondary_count < 2 || i + set_bytes > raw.len() {
                    break;
                }
                let attrs = u16::from_le_bytes([raw[i + 4], raw[i + 5]]);
                let stream = &raw[i + 32..i + 64];
                if stream[0] == ENTRY_TYPE_STREAM_EXT {
                    let flags = stream[1];
                    let name_len = stream[3] as usize;
                    let first_cl = u32::from_le_bytes(stream[20..24].try_into().unwrap());
                    let data_len = u64::from_le_bytes(stream[24..32].try_into().unwrap());
                    let mut utf16 = Vec::with_capacity(name_len);
                    for s_idx in 1..secondary_count {
                        let ne = &raw[i + (1 + s_idx) * 32..i + (2 + s_idx) * 32];
                        if ne[0] != ENTRY_TYPE_FILE_NAME {
                            break;
                        }
                        for j in 0..15 {
                            if utf16.len() >= name_len {
                                break;
                            }
                            let u = u16::from_le_bytes([ne[2 + j * 2], ne[3 + j * 2]]);
                            utf16.push(u);
                        }
                    }
                    let name = String::from_utf16_lossy(&utf16);
                    entries.push(ExFatDirEntryInfo {
                        name,
                        is_dir: (attrs & ATTR_DIRECTORY) != 0,
                        first_cluster: first_cl,
                        data_length: data_len,
                        no_fat_chain: (flags & 0x02) != 0,
                    });
                }
                i += set_bytes;
            } else {
                i += 32;
            }
        }
        Ok(entries)
    }

    pub fn lookup(&mut self, rel_path: &str) -> Result<ExFatDirEntryInfo> {
        let parts: Vec<&str> = rel_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            return Err(BeagleError::FilesystemError("empty exFAT lookup path".into()));
        }

        let mut dir_cluster = self.root_first_cluster;
        let mut dir_no_fat = false;
        let mut dir_len = None;

        for (idx, &comp) in parts.iter().enumerate() {
            let entries = self.list_dir_cluster(dir_cluster, dir_no_fat, dir_len)?;
            let found = entries
                .into_iter()
                .find(|e| e.name.eq_ignore_ascii_case(comp))
                .ok_or_else(|| {
                    BeagleError::FilesystemError(format!("path '{rel_path}' not found on exFAT"))
                })?;
            if idx + 1 == parts.len() {
                return Ok(found);
            }
            if !found.is_dir {
                return Err(BeagleError::FilesystemError(format!(
                    "'{comp}' in '{rel_path}' is not a directory"
                )));
            }
            dir_cluster = found.first_cluster;
            dir_no_fat = found.no_fat_chain;
            dir_len = Some(found.data_length);
        }
        unreachable!()
    }

    /// Streams the file's entire payload through `on_chunk` without buffering the whole file in RAM.
    pub fn stream_file<F: FnMut(&[u8]) -> Result<()>>(
        &mut self,
        entry: &ExFatDirEntryInfo,
        mut on_chunk: F,
    ) -> Result<u64> {
        if entry.data_length == 0 || entry.first_cluster < 2 {
            return Ok(0);
        }
        let max_valid_cluster = self.geom.cluster_count.saturating_add(2);
        let cluster_size = self.geom.cluster_size as usize;
        let mut buf = vec![0u8; cluster_size];
        let mut cur = entry.first_cluster;
        let mut remaining = entry.data_length;
        let mut total = 0u64;
        let mut clusters_visited = 0u32;

        while remaining > 0 {
            if cur < 2 || cur >= max_valid_cluster {
                return Err(BeagleError::FilesystemError(format!(
                    "exFAT cluster index {cur} out of bounds while reading '{}'",
                    entry.name
                )));
            }
            clusters_visited = clusters_visited.saturating_add(1);
            if clusters_visited > self.geom.cluster_count {
                return Err(BeagleError::FilesystemError(format!(
                    "corrupt exFAT cluster chain cycle while streaming '{}'",
                    entry.name
                )));
            }

            let off = self.geom.cluster_byte_offset(cur);
            self.io.seek(SeekFrom::Start(off))?;
            let to_read = (remaining as usize).min(cluster_size);
            self.io.read_exact(&mut buf[..to_read])?;
            on_chunk(&buf[..to_read])?;
            remaining -= to_read as u64;
            total += to_read as u64;

            if remaining == 0 {
                break;
            }
            if entry.no_fat_chain {
                cur = cur.checked_add(1).ok_or_else(|| {
                    BeagleError::FilesystemError("exFAT cluster index overflow".into())
                })?;
            } else if let Some(next) = self.next_cluster(cur)? {
                cur = next;
            } else {
                return Err(BeagleError::FilesystemError(format!(
                    "truncated exFAT cluster chain for '{}'",
                    entry.name
                )));
            }
        }
        Ok(total)
    }

    pub fn read_file_to_vec(&mut self, rel_path: &str) -> Result<Vec<u8>> {
        let entry = self.lookup(rel_path)?;
        let mut out = Vec::with_capacity(entry.data_length as usize);
        self.stream_file(&entry, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(out)
    }

    /// Lists entries inside `rel_path` (empty string or `"/"` lists the root directory).
    pub fn list_dir(&mut self, rel_path: &str) -> Result<Vec<ExFatDirEntryInfo>> {
        let trimmed = rel_path.trim().trim_matches('/');
        if trimmed.is_empty() {
            return self.list_dir_cluster(self.root_first_cluster, false, None);
        }
        let dir = self.lookup(trimmed)?;
        if !dir.is_dir {
            return Err(BeagleError::FilesystemError(format!(
                "'{rel_path}' is not a directory on exFAT"
            )));
        }
        self.list_dir_cluster(dir.first_cluster, dir.no_fat_chain, Some(dir.data_length))
    }

    /// Reads the exFAT Volume Label (`0x83`) and Allocation Bitmap (`0x81`) to report
    /// `(volume_label, total_bytes, free_bytes)`.
    pub fn volume_stats(&mut self) -> Result<(Option<String>, u64, u64)> {
        let raw = self.read_chain_all(self.root_first_cluster, None, false)?;
        let mut label: Option<String> = None;
        let mut bm_info: Option<(u32, u64)> = None;

        let mut i = 0usize;
        while i + 32 <= raw.len() {
            let etype = raw[i];
            if etype == 0x00 {
                break;
            }
            if etype == ENTRY_TYPE_VOLUME_LABEL {
                let len = (raw[i + 1] as usize).min(11);
                let mut u16s = Vec::with_capacity(len);
                for j in 0..len {
                    u16s.push(u16::from_le_bytes([raw[i + 2 + j * 2], raw[i + 3 + j * 2]]));
                }
                let s = String::from_utf16_lossy(&u16s);
                if !s.is_empty() {
                    label = Some(s);
                }
            } else if etype == ENTRY_TYPE_ALLOC_BITMAP && (raw[i + 1] & 0x01) == 0 {
                let cl = u32::from_le_bytes(raw[i + 20..i + 24].try_into().unwrap());
                let sz = u64::from_le_bytes(raw[i + 24..i + 32].try_into().unwrap());
                bm_info = Some((cl, sz));
            }
            i += 32;
        }

        let total_bytes = self.geom.cluster_count as u64 * self.geom.cluster_size as u64;
        let free_bytes = if let Some((bm_cl, bm_sz)) = bm_info {
            let bm = self.read_chain_all(bm_cl, Some(bm_sz), false)?;
            let mut used: u64 = 0;
            for c in 0..self.geom.cluster_count as usize {
                let byte_idx = c / 8;
                let bit = c % 8;
                if byte_idx < bm.len() && (bm[byte_idx] & (1u8 << bit)) != 0 {
                    used += 1;
                }
            }
            (self.geom.cluster_count as u64).saturating_sub(used) * self.geom.cluster_size as u64
        } else {
            0
        };
        Ok((label, total_bytes, free_bytes))
    }
}

/// Appends a new file into an existing directory (e.g. `"isos"`) on an existing exFAT volume
/// in-place without erasing any existing files.
#[allow(clippy::too_many_arguments)]
pub fn exfat_append_file<R: Read, F: FnMut(&[u8]) -> Result<()>>(
    handle: &mut dyn DeviceHandle,
    layout: &PartitionLayout,
    dir_path: &str,
    filename: &str,
    file_size: u64,
    reader: &mut R,
    mut on_chunk: F,
) -> Result<u64> {
    if filename.is_empty() || filename.contains('/') || filename.contains('\\') {
        return Err(BeagleError::FilesystemError(format!(
            "invalid exFAT filename '{filename}'"
        )));
    }

    let mut io = AlignedPartitionIo::new(handle, layout);
    let mut vbr = [0u8; 512];
    io.seek(SeekFrom::Start(0))?;
    io.read_exact(&mut vbr)?;
    if &vbr[3..11] != EXFAT_OEM_NAME {
        return Err(BeagleError::FilesystemError(
            "target partition is not a valid exFAT volume".into(),
        ));
    }

    let sector_shift = vbr[108];
    let spc_shift = vbr[109];
    if !(9..=12).contains(&sector_shift) || (sector_shift as u32 + spc_shift as u32) > 25 {
        return Err(BeagleError::FilesystemError(format!(
            "invalid exFAT geometry shifts (sector_shift={sector_shift}, spc_shift={spc_shift})"
        )));
    }
    let sector_size = 1u32 << sector_shift;
    let sectors_per_cluster = 1u32 << spc_shift;
    let cluster_size = sector_size * sectors_per_cluster;
    let geom = ExFatGeometry {
        sector_size,
        sector_shift,
        sectors_per_cluster,
        spc_shift,
        cluster_size,
        partition_offset_lba: u64::from_le_bytes(vbr[64..72].try_into().unwrap()),
        volume_length_sectors: u64::from_le_bytes(vbr[72..80].try_into().unwrap()),
        fat_offset_sectors: u32::from_le_bytes(vbr[80..84].try_into().unwrap()),
        fat_length_sectors: u32::from_le_bytes(vbr[84..88].try_into().unwrap()),
        cluster_heap_offset_sectors: u32::from_le_bytes(vbr[88..92].try_into().unwrap()),
        cluster_count: u32::from_le_bytes(vbr[92..96].try_into().unwrap()),
    };
    let root_first_cluster = u32::from_le_bytes(vbr[96..100].try_into().unwrap());
    let heap_byte_off = geom.cluster_heap_offset_sectors as u64 * geom.sector_size as u64;
    io.align_to_data_offset(heap_byte_off)?;

    let fat_base = geom.fat_offset_sectors as u64 * geom.sector_size as u64;

    let read_fat_entry = |io: &mut AlignedPartitionIo<'_>, cl: u32| -> Result<u32> {
        io.seek(SeekFrom::Start(fat_base + cl as u64 * 4))?;
        let mut raw = [0u8; 4];
        io.read_exact(&mut raw)?;
        Ok(u32::from_le_bytes(raw))
    };
    let write_fat_entry = |io: &mut AlignedPartitionIo<'_>, cl: u32, val: u32| -> Result<()> {
        io.seek(SeekFrom::Start(fat_base + cl as u64 * 4))?;
        io.write_all(&val.to_le_bytes())?;
        Ok(())
    };
    let read_chain_clusters =
        |io: &mut AlignedPartitionIo<'_>, first: u32, no_fat: bool, byte_len: Option<u64>| -> Result<Vec<u32>> {
            if first < 2 {
                return Ok(Vec::new());
            }
            let max_valid_cluster = geom.cluster_count.saturating_add(2);
            let max_cls = byte_len
                .map(|b| b.div_ceil(cluster_size as u64) as usize)
                .unwrap_or(geom.cluster_count as usize);
            let mut cls = Vec::new();
            let mut visited: HashSet<u32> = HashSet::new();
            let mut cur = first;
            while cls.len() < max_cls {
                if cur < 2 || cur >= max_valid_cluster {
                    return Err(BeagleError::FilesystemError(format!(
                        "exFAT cluster index {cur} out of bounds"
                    )));
                }
                if !visited.insert(cur) {
                    return Err(BeagleError::FilesystemError(format!(
                        "corrupt exFAT FAT cluster cycle detected at cluster {cur}"
                    )));
                }
                cls.push(cur);
                if no_fat {
                    cur = cur.checked_add(1).ok_or_else(|| {
                        BeagleError::FilesystemError("exFAT cluster index overflow".into())
                    })?;
                } else {
                    let nxt = read_fat_entry(io, cur)?;
                    if !(2..0xFFFF_FFF8).contains(&nxt) || nxt >= max_valid_cluster {
                        break;
                    }
                    cur = nxt;
                }
            }
            Ok(cls)
        };
    let read_clusters_bytes = |io: &mut AlignedPartitionIo<'_>, cls: &[u32]| -> Result<Vec<u8>> {
        let mut out = vec![0u8; cls.len() * cluster_size as usize];
        for (idx, &cl) in cls.iter().enumerate() {
            io.seek(SeekFrom::Start(geom.cluster_byte_offset(cl)))?;
            let start = idx * cluster_size as usize;
            io.read_exact(&mut out[start..start + cluster_size as usize])?;
        }
        Ok(out)
    };

    // 1. Read root directory to find Allocation Bitmap (0x81) and target directory entry
    let root_cls = read_chain_clusters(&mut io, root_first_cluster, false, None)?;
    let root_raw = read_clusters_bytes(&mut io, &root_cls)?;

    let mut bm_first_cl: Option<u32> = None;
    let mut bm_len: u64 = 0;
    let mut target_dir_info: Option<(u32, u64, bool, usize)> = None; // (first_cl, data_len, no_fat, root_set_byte_off)
    let want_dir = dir_path.trim().trim_matches('/');

    let mut i = 0usize;
    while i + 32 <= root_raw.len() {
        let etype = root_raw[i];
        if etype == 0x00 {
            break;
        }
        if etype == ENTRY_TYPE_ALLOC_BITMAP && (root_raw[i + 1] & 0x01) == 0 {
            bm_first_cl = Some(u32::from_le_bytes(root_raw[i + 20..i + 24].try_into().unwrap()));
            bm_len = u64::from_le_bytes(root_raw[i + 24..i + 32].try_into().unwrap());
            i += 32;
            continue;
        }
        if etype == ENTRY_TYPE_FILE {
            let sc = root_raw[i + 1] as usize;
            let set_len = (1 + sc) * 32;
            if sc >= 2 && i + set_len <= root_raw.len() {
                let attrs = u16::from_le_bytes([root_raw[i + 4], root_raw[i + 5]]);
                let s = &root_raw[i + 32..i + 64];
                if s[0] == ENTRY_TYPE_STREAM_EXT && (attrs & ATTR_DIRECTORY) != 0 {
                    let nlen = s[3] as usize;
                    let mut utf16 = Vec::with_capacity(nlen);
                    for s_idx in 1..sc {
                        let ne = &root_raw[i + (1 + s_idx) * 32..i + (2 + s_idx) * 32];
                        if ne[0] != ENTRY_TYPE_FILE_NAME {
                            break;
                        }
                        for j in 0..15 {
                            if utf16.len() >= nlen {
                                break;
                            }
                            utf16.push(u16::from_le_bytes([ne[2 + j * 2], ne[3 + j * 2]]));
                        }
                    }
                    let name = String::from_utf16_lossy(&utf16);
                    if !want_dir.is_empty() && name.eq_ignore_ascii_case(want_dir) {
                        let cl = u32::from_le_bytes(s[20..24].try_into().unwrap());
                        let dlen = u64::from_le_bytes(s[24..32].try_into().unwrap());
                        let no_fat = (s[1] & 0x02) != 0;
                        target_dir_info = Some((cl, dlen, no_fat, i));
                    }
                }
                i += set_len;
                continue;
            }
        }
        i += 32;
    }

    let bm_cl = bm_first_cl.ok_or_else(|| {
        BeagleError::FilesystemError("exFAT Allocation Bitmap entry not found".into())
    })?;
    let bm_cls = read_chain_clusters(&mut io, bm_cl, false, Some(bm_len))?;
    let mut bm_bytes = read_clusters_bytes(&mut io, &bm_cls)?;
    bm_bytes.truncate(bm_len as usize);

    let (dir_cls, mut dir_raw, dir_is_root, dir_root_off) = if want_dir.is_empty() {
        (root_cls.clone(), root_raw.clone(), true, 0usize)
    } else {
        let (dcl, dlen, dnf, roff) = target_dir_info.ok_or_else(|| {
            BeagleError::FilesystemError(format!(
                "directory '/{want_dir}' not found on exFAT volume"
            ))
        })?;
        let cls = read_chain_clusters(&mut io, dcl, dnf, Some(dlen))?;
        let raw = read_clusters_bytes(&mut io, &cls)?;
        (cls, raw, false, roff)
    };

    // 2. Ensure no duplicate file with the same name exists in target dir & find end-of-directory offset
    let mut end_off = 0usize;
    let mut pos = 0usize;
    while pos + 32 <= dir_raw.len() {
        let etype = dir_raw[pos];
        if etype == 0x00 {
            end_off = pos;
            break;
        }
        if etype == ENTRY_TYPE_FILE {
            let sc = dir_raw[pos + 1] as usize;
            let set_len = (1 + sc) * 32;
            if sc >= 2 && pos + set_len <= dir_raw.len() {
                let s = &dir_raw[pos + 32..pos + 64];
                if s[0] == ENTRY_TYPE_STREAM_EXT {
                    let nlen = s[3] as usize;
                    let mut utf16 = Vec::with_capacity(nlen);
                    for s_idx in 1..sc {
                        let ne = &dir_raw[pos + (1 + s_idx) * 32..pos + (2 + s_idx) * 32];
                        if ne[0] != ENTRY_TYPE_FILE_NAME {
                            break;
                        }
                        for j in 0..15 {
                            if utf16.len() >= nlen {
                                break;
                            }
                            utf16.push(u16::from_le_bytes([ne[2 + j * 2], ne[3 + j * 2]]));
                        }
                    }
                    if String::from_utf16_lossy(&utf16).eq_ignore_ascii_case(filename) {
                        return Err(BeagleError::FilesystemError(format!(
                            "file '{filename}' already exists in '/{want_dir}' on exFAT volume"
                        )));
                    }
                }
                pos += set_len;
                end_off = pos;
                continue;
            }
        }
        pos += 32;
        end_off = pos;
    }

    // 3. Helper to allocate N free clusters from the Allocation Bitmap
    let alloc_free_clusters = |bm: &mut [u8], count: usize| -> Result<Vec<u32>> {
        let mut out = Vec::with_capacity(count);
        for c in 0..geom.cluster_count as usize {
            if out.len() == count {
                break;
            }
            let bi = c / 8;
            let bit = c % 8;
            if bi < bm.len() && (bm[bi] & (1u8 << bit)) == 0 {
                bm[bi] |= 1u8 << bit;
                out.push(c as u32 + 2);
            }
        }
        if out.len() < count {
            return Err(BeagleError::FilesystemError(format!(
                "insufficient free space on exFAT volume (need {count} clusters, found {})",
                out.len()
            )));
        }
        Ok(out)
    };

    let (upcase, _, _) = build_upcase_table();
    let needed_file_clusters = if file_size == 0 {
        0usize
    } else {
        file_size.div_ceil(cluster_size as u64) as usize
    };
    let file_clusters = alloc_free_clusters(&mut bm_bytes, needed_file_clusters)?;
    let first_file_cluster = file_clusters.first().copied().unwrap_or(0);

    // 4. Stream file payload directly into allocated clusters & write FAT chain
    let mut written: u64 = 0;
    let mut cl_buf = vec![0u8; cluster_size as usize];
    for (idx, &cl) in file_clusters.iter().enumerate() {
        let expect = ((file_size - written) as usize).min(cluster_size as usize);
        let mut filled = 0usize;
        while filled < expect {
            let n = reader.read(&mut cl_buf[filled..expect])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled < cluster_size as usize {
            cl_buf[filled..].fill(0);
        }
        if filled > 0 {
            on_chunk(&cl_buf[..filled])?;
        }
        io.seek(SeekFrom::Start(geom.cluster_byte_offset(cl)))?;
        io.write_all(&cl_buf)?;
        written += filled as u64;

        let fat_val = if idx + 1 < file_clusters.len() {
            file_clusters[idx + 1]
        } else {
            EXFAT_EOC
        };
        write_fat_entry(&mut io, cl, fat_val)?;
    }

    // 5. Encode new File Directory Entry Set and insert into target directory (growing dir if needed)
    let entry_set = encode_entry_set(filename, ATTR_ARCHIVE, first_file_cluster, written, &upcase)?;
    let mut final_dir_cls = dir_cls;
    if end_off + entry_set.len() + 32 > dir_raw.len() {
        let extra = alloc_free_clusters(&mut bm_bytes, 1)?[0];
        if let Some(&prev_last) = final_dir_cls.last() {
            write_fat_entry(&mut io, prev_last, extra)?;
        }
        write_fat_entry(&mut io, extra, EXFAT_EOC)?;
        final_dir_cls.push(extra);
        dir_raw.resize(final_dir_cls.len() * cluster_size as usize, 0);

        if !dir_is_root {
            // Update the parent directory's Stream Extension DataLength + ValidDataLength + SetChecksum
            let mut updated_root = root_raw;
            let sc = updated_root[dir_root_off + 1] as usize;
            let set_len = (1 + sc) * 32;
            let new_len = (final_dir_cls.len() as u64) * (cluster_size as u64);
            let s = &mut updated_root[dir_root_off + 32..dir_root_off + 64];
            s[1] = 0x01; // FAT chain valid
            s[8..16].copy_from_slice(&new_len.to_le_bytes());
            s[24..32].copy_from_slice(&new_len.to_le_bytes());
            let csum = exfat_entry_set_checksum(&updated_root[dir_root_off..dir_root_off + set_len]);
            updated_root[dir_root_off + 2..dir_root_off + 4].copy_from_slice(&csum.to_le_bytes());

            for (c_idx, &rcl) in root_cls.iter().enumerate() {
                let start = c_idx * cluster_size as usize;
                io.seek(SeekFrom::Start(geom.cluster_byte_offset(rcl)))?;
                io.write_all(&updated_root[start..start + cluster_size as usize])?;
            }
        }
    }

    dir_raw[end_off..end_off + entry_set.len()].copy_from_slice(&entry_set);
    for (c_idx, &dcl) in final_dir_cls.iter().enumerate() {
        let start = c_idx * cluster_size as usize;
        io.seek(SeekFrom::Start(geom.cluster_byte_offset(dcl)))?;
        io.write_all(&dir_raw[start..start + cluster_size as usize])?;
    }

    // 6. Write updated Allocation Bitmap back to disk
    let mut bm_padded = bm_bytes;
    bm_padded.resize(bm_cls.len() * cluster_size as usize, 0);
    for (c_idx, &bcl) in bm_cls.iter().enumerate() {
        let start = c_idx * cluster_size as usize;
        io.seek(SeekFrom::Start(geom.cluster_byte_offset(bcl)))?;
        io.write_all(&bm_padded[start..start + cluster_size as usize])?;
    }

    io.flush_cache()?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceHandle;
    use std::io::Cursor;

    struct MemDevice {
        inner: Cursor<Vec<u8>>,
        sector_size: u32,
    }

    impl MemDevice {
        fn new(size: usize) -> Self {
            Self {
                inner: Cursor::new(vec![0u8; size]),
                sector_size: 512,
            }
        }
    }

    impl Read for MemDevice {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Write for MemDevice {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    impl Seek for MemDevice {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl DeviceHandle for MemDevice {
        fn size_bytes(&self) -> u64 {
            self.inner.get_ref().len() as u64
        }

        fn sector_size(&self) -> u32 {
            self.sector_size
        }

        fn sync_all_data(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn exfat_reader_detects_corrupt_fat_cluster_cycle() {
        let mut dev = MemDevice::new(8 * 1024 * 1024);
        let layout = PartitionLayout {
            scheme: crate::partition::PartitionScheme::Gpt,
            start_lba: 2048,
            sector_count: (6 * 1024 * 1024) / 512,
            sector_size: 512,
            byte_offset: 2048 * 512,
            byte_length: 6 * 1024 * 1024,
            mbr_disk_signature: None,
        };

        let mut writer = ExFatBuilder::create(&mut dev, &layout, "CYCLE_TEST").unwrap();
        writer.write_file_bytes("hello.txt", b"hello world").unwrap();
        writer.finish().unwrap();

        // Corrupt the root directory's FAT entry so it points back to itself (a 1-cluster cycle).
        let (fat_offset, root_cl) = {
            let reader = ExFatReader::open(&mut dev, &layout).unwrap();
            (
                reader.geom.fat_offset_sectors as u64 * reader.geom.sector_size as u64,
                reader.root_first_cluster,
            )
        };
        let fat_entry_abs = layout.byte_offset + fat_offset + root_cl as u64 * 4;
        dev.seek(SeekFrom::Start(fat_entry_abs)).unwrap();
        dev.write_all(&root_cl.to_le_bytes()).unwrap();

        let mut reader = ExFatReader::open(&mut dev, &layout).unwrap();
        let err = reader.list_dir("/").unwrap_err();
        assert!(
            err.to_string().contains("cycle"),
            "expected FAT cycle error, got: {err}"
        );
    }
}
