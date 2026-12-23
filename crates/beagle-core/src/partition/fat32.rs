use super::PartitionLayout;
use crate::device::DeviceHandle;
use crate::{BeagleError, Result};
use fatfs::{FatType, FileSystem, FormatVolumeOptions, FsOptions};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};

/// Block cache unit size (64 KiB, always a multiple of 512 and 4096).
const CACHE_BLOCK_SIZE: usize = 64 * 1024;
/// Maximum number of cached 64 KiB blocks (~16 MiB RAM) before flushing dirty blocks.
const MAX_CACHED_BLOCKS: usize = 256;

struct CachedBlock {
    data: Vec<u8>,
    dirty: bool,
}

/// Sector-aligned, write-back cached slice over a partition region of a `DeviceHandle`.
///
/// Guarantees every underlying `read()`/`write()` is aligned to `sector_size` (critical for
/// macOS `/dev/rdiskN` raw character devices) while coalescing small `fatfs` metadata updates
/// into fast sequential block writes.
pub struct AlignedPartitionIo<'a> {
    handle: &'a mut dyn DeviceHandle,
    base_offset: u64,
    length: u64,
    sector_size: usize,
    pos: u64,
    cache: BTreeMap<u64, CachedBlock>,
}

impl<'a> AlignedPartitionIo<'a> {
    pub fn new(handle: &'a mut dyn DeviceHandle, layout: &PartitionLayout) -> Self {
        Self {
            handle,
            base_offset: layout.byte_offset,
            length: layout.byte_length,
            sector_size: (layout.sector_size.max(512)) as usize,
            pos: 0,
            cache: BTreeMap::new(),
        }
    }

    fn block_len(&self, block_idx: u64) -> usize {
        let block_start = block_idx * CACHE_BLOCK_SIZE as u64;
        let remaining = self.length.saturating_sub(block_start);
        (remaining as usize).min(CACHE_BLOCK_SIZE)
    }

    fn load_block(&mut self, block_idx: u64) -> io::Result<()> {
        if self.cache.contains_key(&block_idx) {
            return Ok(());
        }
        if self.cache.len() >= MAX_CACHED_BLOCKS {
            self.flush_cache()?;
            self.cache.clear();
        }

        let len = self.block_len(block_idx);
        let aligned_len = align_up(len, self.sector_size);
        let mut buf = vec![0u8; aligned_len];

        let abs_offset = self.base_offset + block_idx * CACHE_BLOCK_SIZE as u64;
        self.handle.seek(SeekFrom::Start(abs_offset))?;
        read_all_or_eof(self.handle, &mut buf)?;
        buf.truncate(len);

        self.cache.insert(
            block_idx,
            CachedBlock {
                data: buf,
                dirty: false,
            },
        );
        Ok(())
    }

    pub fn flush_cache(&mut self) -> io::Result<()> {
        let mut dirty_keys: Vec<u64> = self
            .cache
            .iter()
            .filter_map(|(&k, v)| if v.dirty { Some(k) } else { None })
            .collect();
        dirty_keys.sort_unstable();

        for block_idx in dirty_keys {
            if let Some(block) = self.cache.get_mut(&block_idx) {
                let abs_offset = self.base_offset + block_idx * CACHE_BLOCK_SIZE as u64;
                self.handle.seek(SeekFrom::Start(abs_offset))?;
                let aligned_len = align_up(block.data.len(), self.sector_size);
                if aligned_len == block.data.len() {
                    self.handle.write_all(&block.data)?;
                } else {
                    let mut padded = vec![0u8; aligned_len];
                    padded[..block.data.len()].copy_from_slice(&block.data);
                    self.handle.write_all(&padded)?;
                }
                block.dirty = false;
            }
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
            let block_idx = self.pos / CACHE_BLOCK_SIZE as u64;
            let in_block = (self.pos % CACHE_BLOCK_SIZE as u64) as usize;
            self.load_block(block_idx)?;

            let block = self.cache.get(&block_idx).unwrap();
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
            let block_idx = self.pos / CACHE_BLOCK_SIZE as u64;
            let in_block = (self.pos % CACHE_BLOCK_SIZE as u64) as usize;
            let block_total = self.block_len(block_idx);
            let take = (block_total - in_block).min(max_write - done);

            // Optimization: if overwriting the entire cached block, avoid reading it from disk first!
            if !self.cache.contains_key(&block_idx) && in_block == 0 && take == block_total {
                if self.cache.len() >= MAX_CACHED_BLOCKS {
                    self.flush_cache()?;
                    self.cache.clear();
                }
                self.cache.insert(
                    block_idx,
                    CachedBlock {
                        data: buf[done..done + take].to_vec(),
                        dirty: true,
                    },
                );
            } else {
                self.load_block(block_idx)?;
                let block = self.cache.get_mut(&block_idx).unwrap();
                block.data[in_block..in_block + take].copy_from_slice(&buf[done..done + take]);
                block.dirty = true;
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

fn align_up(len: usize, sector_size: usize) -> usize {
    let rem = len % sector_size;
    if rem == 0 {
        len
    } else {
        len + (sector_size - rem)
    }
}

fn read_all_or_eof(reader: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match reader.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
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
pub fn recommended_fat32_cluster_size(partition_bytes: u64, sector_size: u32) -> u32 {
    const GIB: u64 = 1024 * 1024 * 1024;
    let target = if partition_bytes < 8 * GIB {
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
    io.seek(SeekFrom::Start(0))?;

    FileSystem::new(io, FsOptions::new())
        .map_err(|e| BeagleError::FilesystemError(format!("failed to open FAT32 volume: {e}")))
}

/// Ensures every directory component in `rel_dir` (e.g., `"sources/en-us"`) exists on `fs`.
pub fn ensure_dir_all<T: Read + Write + Seek>(
    fs: &FileSystem<T>,
    rel_dir: &str,
) -> Result<()> {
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
