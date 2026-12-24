use super::PartitionLayout;
use crate::device::DeviceHandle;
use crate::io_util::{align_up, read_exact_or_eof};
use crate::{BeagleError, Result};
use fatfs::{FatType, FileSystem, FormatVolumeOptions, FsOptions};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::io::{self, Read, Seek, SeekFrom, Write};

/// Block cache unit size (32 KiB — matches Microsoft FAT32 cluster size for >=32 GiB drives,
/// eliminating read-before-write amplification on full-cluster sequential writes).
const CACHE_BLOCK_SIZE: usize = 32 * 1024;
/// Maximum number of cached 32 KiB blocks (~32 MiB RAM) before flushing & evicting cold blocks.
const MAX_CACHED_BLOCKS: usize = 1024;
/// Maximum coalesced sequential write burst (4 MiB) flushed to the underlying raw block device.
const MAX_FLUSH_BURST_BYTES: usize = 4 * 1024 * 1024;

struct CachedBlock {
    data: Vec<u8>,
    dirty: bool,
    last_used: u64,
}

/// Sector-aligned, write-back cached slice over a partition region of a `DeviceHandle`.
///
/// Guarantees every underlying `read()`/`write()` is aligned to `sector_size` (critical for
/// macOS `/dev/rdiskN` raw character devices) while coalescing dirty blocks into large
/// sequential bursts (up to 4 MiB) and keeping hot FAT/directory blocks cached in RAM.
pub struct AlignedPartitionIo<'a> {
    handle: &'a mut dyn DeviceHandle,
    base_offset: u64,
    length: u64,
    sector_size: usize,
    /// Byte phase (`0..CACHE_BLOCK_SIZE`, multiple of `sector_size`) aligning cache blocks
    /// to FAT32 cluster boundaries so sequential 32 KiB cluster writes avoid read-before-write.
    phase: usize,
    pos: u64,
    tick: u64,
    cache: BTreeMap<u64, CachedBlock>,
    /// Pool of recycled 32 KiB block buffers to eliminate heap churn across evictions.
    free_bufs: Vec<Vec<u8>>,
    flush_buf: Vec<u8>,
}

impl<'a> AlignedPartitionIo<'a> {
    pub fn new(handle: &'a mut dyn DeviceHandle, layout: &PartitionLayout) -> Self {
        Self {
            handle,
            base_offset: layout.byte_offset,
            length: layout.byte_length,
            sector_size: (layout.sector_size.max(512)) as usize,
            phase: 0,
            pos: 0,
            tick: 0,
            cache: BTreeMap::new(),
            free_bufs: Vec::new(),
            flush_buf: Vec::new(),
        }
    }

    fn take_buf(&mut self, len: usize) -> Vec<u8> {
        if let Some(mut buf) = self.free_bufs.pop() {
            buf.clear();
            buf.resize(len, 0);
            buf
        } else {
            vec![0u8; len]
        }
    }

    fn recycle_buf(&mut self, buf: Vec<u8>) {
        if self.free_bufs.len() < MAX_CACHED_BLOCKS && buf.capacity() >= CACHE_BLOCK_SIZE {
            self.free_bufs.push(buf);
        }
    }

    /// Re-aligns cache block boundaries to `data_start_offset % CACHE_BLOCK_SIZE` after formatting.
    pub fn align_to_data_offset(&mut self, data_start_offset: u64) -> io::Result<()> {
        let new_phase = (data_start_offset % CACHE_BLOCK_SIZE as u64) as usize;
        if new_phase == self.phase || !new_phase.is_multiple_of(self.sector_size) {
            return Ok(());
        }
        self.flush_cache()?;
        self.cache.clear();
        self.phase = new_phase;
        Ok(())
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn pos_to_block(&self, pos: u64) -> (u64, u64, usize) {
        if self.phase == 0 {
            let idx = pos / CACHE_BLOCK_SIZE as u64;
            let start = idx * CACHE_BLOCK_SIZE as u64;
            let len = self
                .length
                .saturating_sub(start)
                .min(CACHE_BLOCK_SIZE as u64) as usize;
            (idx, start, len)
        } else if pos < self.phase as u64 {
            let len = self.length.min(self.phase as u64) as usize;
            (0, 0, len)
        } else {
            let shifted = pos - self.phase as u64;
            let idx = 1 + shifted / CACHE_BLOCK_SIZE as u64;
            let start = self.phase as u64 + (idx - 1) * CACHE_BLOCK_SIZE as u64;
            let len = self
                .length
                .saturating_sub(start)
                .min(CACHE_BLOCK_SIZE as u64) as usize;
            (idx, start, len)
        }
    }

    fn block_bounds(&self, block_idx: u64) -> (u64, usize) {
        if self.phase == 0 {
            let start = block_idx * CACHE_BLOCK_SIZE as u64;
            let len = self
                .length
                .saturating_sub(start)
                .min(CACHE_BLOCK_SIZE as u64) as usize;
            (start, len)
        } else if block_idx == 0 {
            (0, self.length.min(self.phase as u64) as usize)
        } else {
            let start = self.phase as u64 + (block_idx - 1) * CACHE_BLOCK_SIZE as u64;
            let len = self
                .length
                .saturating_sub(start)
                .min(CACHE_BLOCK_SIZE as u64) as usize;
            (start, len)
        }
    }

    fn ensure_cache_capacity(&mut self) -> io::Result<()> {
        if self.cache.len() < MAX_CACHED_BLOCKS {
            return Ok(());
        }
        // Flush all dirty blocks in coalesced sequential runs, then evict the oldest half
        // so hot FAT1/FAT2/FSInfo/directory blocks remain resident in RAM.
        self.flush_cache()?;
        let mut entries: Vec<(u64, u64)> = self
            .cache
            .iter()
            .map(|(&idx, b)| (b.last_used, idx))
            .collect();
        entries.sort_unstable();
        let evict_count = entries.len() / 2;
        for &(_, idx) in &entries[..evict_count] {
            if let Some(removed) = self.cache.remove(&idx) {
                self.recycle_buf(removed.data);
            }
        }
        Ok(())
    }

    fn load_block(&mut self, block_idx: u64) -> io::Result<()> {
        if let Some(b) = self.cache.get_mut(&block_idx) {
            self.tick = self.tick.wrapping_add(1);
            b.last_used = self.tick;
            return Ok(());
        }
        self.ensure_cache_capacity()?;

        let (block_start, len) = self.block_bounds(block_idx);
        let aligned_len = align_up(len, self.sector_size);
        let mut buf = self.take_buf(aligned_len);

        let abs_offset = self.base_offset + block_start;
        self.handle.seek(SeekFrom::Start(abs_offset))?;
        read_exact_or_eof(self.handle, &mut buf)?;
        buf.truncate(len);

        let t = self.next_tick();
        self.cache.insert(
            block_idx,
            CachedBlock {
                data: buf,
                dirty: false,
                last_used: t,
            },
        );
        Ok(())
    }

    pub fn flush_cache(&mut self) -> io::Result<()> {
        // BTreeMap iterates keys in ascending block order automatically.
        let dirty_keys: Vec<u64> = self
            .cache
            .iter()
            .filter_map(|(&k, v)| if v.dirty { Some(k) } else { None })
            .collect();

        if dirty_keys.is_empty() {
            return Ok(());
        }

        let mut i = 0;
        while i < dirty_keys.len() {
            let start_idx = dirty_keys[i];
            let (start_off, _) = self.block_bounds(start_idx);
            let mut end_i = i + 1;
            let mut run_bytes = self.cache[&start_idx].data.len();

            // Coalesce contiguous dirty blocks up to MAX_FLUSH_BURST_BYTES (4 MiB)
            while end_i < dirty_keys.len()
                && dirty_keys[end_i] == dirty_keys[end_i - 1] + 1
                && run_bytes + self.cache[&dirty_keys[end_i]].data.len() <= MAX_FLUSH_BURST_BYTES
            {
                let (prev_off, prev_len) = self.block_bounds(dirty_keys[end_i - 1]);
                let (next_off, _) = self.block_bounds(dirty_keys[end_i]);
                if prev_off + prev_len as u64 != next_off {
                    break;
                }
                run_bytes += self.cache[&dirty_keys[end_i]].data.len();
                end_i += 1;
            }

            let abs_offset = self.base_offset + start_off;
            self.handle.seek(SeekFrom::Start(abs_offset))?;

            if end_i == i + 1 {
                if let Some(block) = self.cache.get_mut(&start_idx) {
                    let aligned_len = align_up(block.data.len(), self.sector_size);
                    if aligned_len == block.data.len() {
                        self.handle.write_all(&block.data)?;
                    } else {
                        self.flush_buf.clear();
                        self.flush_buf.extend_from_slice(&block.data);
                        self.flush_buf.resize(aligned_len, 0);
                        self.handle.write_all(&self.flush_buf)?;
                    }
                    block.dirty = false;
                }
            } else {
                let aligned_len = align_up(run_bytes, self.sector_size);
                self.flush_buf.clear();
                self.flush_buf.reserve(aligned_len);
                for &k in &dirty_keys[i..end_i] {
                    if let Some(block) = self.cache.get_mut(&k) {
                        self.flush_buf.extend_from_slice(&block.data);
                        block.dirty = false;
                    }
                }
                if self.flush_buf.len() < aligned_len {
                    self.flush_buf.resize(aligned_len, 0);
                }
                self.handle.write_all(&self.flush_buf)?;
            }

            i = end_i;
        }

        self.handle.flush()?;
        Ok(())
    }
}

impl Drop for AlignedPartitionIo<'_> {
    fn drop(&mut self) {
        let _ = self.flush_cache();
    }
}

impl Read for AlignedPartitionIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let max_read = (self.length - self.pos).min(buf.len() as u64) as usize;
        let mut done = 0;

        while done < max_read {
            let (block_idx, block_start, _) = self.pos_to_block(self.pos);
            let in_block = (self.pos - block_start) as usize;
            self.load_block(block_idx)?;

            let Some(block) = self.cache.get(&block_idx) else {
                break;
            };
            let avail = block.data.len().saturating_sub(in_block);
            if avail == 0 {
                break;
            }
            let take = avail.min(max_read - done);
            buf[done..done + take].copy_from_slice(&block.data[in_block..in_block + take]);
            done += take;
            self.pos += take as u64;
        }

        Ok(done)
    }
}

impl Write for AlignedPartitionIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.pos >= self.length {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write past end of partition",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }

        let max_write = (self.length - self.pos).min(buf.len() as u64) as usize;
        let mut done = 0;

        while done < max_write {
            let (block_idx, block_start, block_total) = self.pos_to_block(self.pos);
            let in_block = (self.pos - block_start) as usize;
            let take = (block_total - in_block).min(max_write - done);

            // Fast path: full-block overwrite avoids reading the block from USB first!
            if in_block == 0 && take == block_total {
                if let Entry::Occupied(mut occ) = self.cache.entry(block_idx) {
                    self.tick = self.tick.wrapping_add(1);
                    let block = occ.get_mut();
                    block.data[..take].copy_from_slice(&buf[done..done + take]);
                    block.dirty = true;
                    block.last_used = self.tick;
                } else {
                    self.ensure_cache_capacity()?;
                    let mut block_data = self.take_buf(take);
                    block_data.copy_from_slice(&buf[done..done + take]);
                    let t = self.next_tick();
                    self.cache.insert(
                        block_idx,
                        CachedBlock {
                            data: block_data,
                            dirty: true,
                            last_used: t,
                        },
                    );
                }
            } else {
                self.load_block(block_idx)?;
                let t = self.next_tick();
                if let Some(block) = self.cache.get_mut(&block_idx) {
                    block.data[in_block..in_block + take].copy_from_slice(&buf[done..done + take]);
                    block.dirty = true;
                    block.last_used = t;
                }
            }

            done += take;
            self.pos += take as u64;
        }

        Ok(done)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_cache()
    }
}

impl Seek for AlignedPartitionIo<'_> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.length as i128 + d as i128,
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of partition",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

/// Sanitizes an arbitrary label into a valid 11-byte FAT32 uppercase volume label.
pub fn sanitize_fat_label(label: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    let mut idx = 0;
    for ch in label.chars() {
        if idx >= 11 {
            break;
        }
        let upper = ch.to_ascii_uppercase();
        let valid = upper.is_ascii_alphanumeric() || matches!(upper, '_' | '-' | ' ');
        if valid {
            out[idx] = upper as u8;
            idx += 1;
        }
    }
    if idx == 0 {
        out[..6].copy_from_slice(b"BEAGLE");
    }
    out
}

/// Selects Microsoft-recommended FAT32 cluster size based on partition capacity.
/// Ensures at least 65,525 clusters so volumes >= 40 MiB format as true FAT32 (32 reserved sectors).
pub fn recommended_fat32_cluster_size(partition_bytes: u64, sector_size: u32) -> u32 {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    let target = if partition_bytes < 260 * MIB {
        512
    } else if partition_bytes < 8 * GIB {
        4 * 1024
    } else if partition_bytes < 16 * GIB {
        8 * 1024
    } else if partition_bytes < 32 * GIB {
        16 * 1024
    } else {
        // 32 KiB clusters for volumes >= 32 GiB (e.g. 64 GiB - 2 TiB USB drives)
        32 * 1024
    };
    target.max(sector_size)
}

/// Formats the partition region as FAT32 and returns a mounted pure-Rust `fatfs::FileSystem`.
pub fn format_and_open_fat32<'a>(
    handle: &'a mut dyn DeviceHandle,
    layout: &PartitionLayout,
    volume_label: &str,
) -> Result<FileSystem<AlignedPartitionIo<'a>>> {
    let mut io = AlignedPartitionIo::new(handle, layout);
    let label = sanitize_fat_label(volume_label);
    let cluster_size = recommended_fat32_cluster_size(layout.byte_length, layout.sector_size);

    let opts = FormatVolumeOptions::new()
        .fat_type(FatType::Fat32)
        .bytes_per_sector(layout.sector_size as u16)
        .bytes_per_cluster(cluster_size)
        .volume_label(label);

    fatfs::format_volume(&mut io, opts)
        .map_err(|e| BeagleError::FilesystemError(format!("FAT32 format failed: {e}")))?;

    io.flush_cache()?;

    // Align cache blocks to the exact FAT32 data-cluster start offset so sequential
    // 32 KiB cluster writes hit full-block overwrites with zero read-before-write.
    io.seek(SeekFrom::Start(0))?;
    let mut bpb = [0u8; 64];
    if io.read_exact(&mut bpb).is_ok() {
        let bytes_per_sec = u16::from_le_bytes([bpb[11], bpb[12]]) as u64;
        let rsvd_secs = u16::from_le_bytes([bpb[14], bpb[15]]) as u64;
        let num_fats = bpb[16] as u64;
        let fat_sz32 = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]) as u64;
        if bytes_per_sec >= 512 && fat_sz32 > 0 {
            let data_start = (rsvd_secs + num_fats * fat_sz32) * bytes_per_sec;
            io.align_to_data_offset(data_start)?;
        }
    }

    io.seek(SeekFrom::Start(0))?;

    FileSystem::new(io, FsOptions::new())
        .map_err(|e| BeagleError::FilesystemError(format!("failed to open FAT32 volume: {e}")))
}

/// Ensures every directory component in `rel_dir` (e.g., `"sources/en-us"`) exists on `fs`.
pub fn ensure_dir_all<T: Read + Write + Seek>(fs: &FileSystem<T>, rel_dir: &str) -> Result<()> {
    let mut dir = fs.root_dir();
    for comp in rel_dir.split('/').filter(|s| !s.is_empty()) {
        dir = dir.create_dir(comp).map_err(|e| {
            BeagleError::FilesystemError(format!("failed to create directory '{rel_dir}': {e}"))
        })?;
    }
    Ok(())
}

/// Creates (or truncates) a file at `rel_path` (e.g. `"efi/boot/bootx64.efi"`), creating parent dirs as needed.
pub fn create_fat_file<'a, T: Read + Write + Seek>(
    fs: &'a FileSystem<T>,
    rel_path: &str,
) -> Result<fatfs::File<'a, T>> {
    let trimmed = rel_path.trim_start_matches('/');
    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(BeagleError::FilesystemError("empty file path".into()));
    }

    let mut dir = fs.root_dir();
    for &parent in &parts[..parts.len() - 1] {
        dir = dir.create_dir(parent).map_err(|e| {
            BeagleError::FilesystemError(format!(
                "failed to create parent dir '{parent}' for '{rel_path}': {e}"
            ))
        })?;
    }

    let filename = parts[parts.len() - 1];
    let mut file = dir.create_file(filename).map_err(|e| {
        BeagleError::FilesystemError(format!("failed to create file '{rel_path}': {e}"))
    })?;
    file.truncate().map_err(|e| {
        BeagleError::FilesystemError(format!("failed to truncate file '{rel_path}': {e}"))
    })?;
    Ok(file)
}

/// Formats the small trailing EFI System Partition as FAT12 (2 MiB) and writes
/// `\EFI\BOOT\BOOTX64.EFI` and optionally `\EFI\BOOT\BOOTAA64.EFI`.
pub fn format_and_populate_uefi_esp(
    handle: &mut dyn DeviceHandle,
    esp_layout: &PartitionLayout,
    bootx64_efi: &[u8],
    bootaa64_efi: Option<&[u8]>,
    volume_label: &str,
) -> Result<()> {
    let mut io = AlignedPartitionIo::new(handle, esp_layout);
    let cluster_size = 1024u32.max(esp_layout.sector_size);
    let opts = FormatVolumeOptions::new()
        .fat_type(FatType::Fat12)
        .bytes_per_sector(esp_layout.sector_size as u16)
        .bytes_per_cluster(cluster_size)
        .volume_label(sanitize_fat_label(volume_label));

    fatfs::format_volume(&mut io, opts)
        .map_err(|e| BeagleError::FilesystemError(format!("UEFI ESP FAT12 format failed: {e}")))?;
    io.flush_cache()?;
    io.seek(SeekFrom::Start(0))?;

    let fs = FileSystem::new(io, FsOptions::new())
        .map_err(|e| BeagleError::FilesystemError(format!("failed to open UEFI ESP FAT12: {e}")))?;
    {
        let mut out = create_fat_file(&fs, "EFI/BOOT/BOOTX64.EFI")?;
        out.write_all(bootx64_efi)?;
        out.flush()?;
    }
    if let Some(aa64) = bootaa64_efi {
        let mut out = create_fat_file(&fs, "EFI/BOOT/BOOTAA64.EFI")?;
        out.write_all(aa64)?;
        out.flush()?;
    }
    fs.unmount()
        .map_err(|e| BeagleError::FilesystemError(format!("UEFI ESP unmount failed: {e}")))?;
    Ok(())
}
