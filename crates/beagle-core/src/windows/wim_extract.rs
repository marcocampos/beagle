use super::wim::{
    RESHDR_DISK_SIZE, RESHDR_FLAG_FREE, RESHDR_FLAG_METADATA, WimHeader, WimLookupEntry,
};
use crate::io_util::{le_i32, le_u32, le_u64};
use crate::{BeagleError, Result};
use std::io::{Read, Seek, SeekFrom};

const FLAG_HEADER_COMPRESS_XPRESS: u32 = 0x0002_0000;
const FLAG_HEADER_COMPRESS_LZX: u32 = 0x0004_0000;
const FLAG_HEADER_COMPRESS_LZMS: u32 = 0x0008_0000;
const RESHDR_FLAG_COMPRESSED: u8 = 0x04;
const RESHDR_FLAG_SOLID: u8 = 0x10;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Supported WIM compression codecs for pure-Rust extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WimCompression {
    None,
    Xpress,
    Lzx,
    Lzms,
}

impl WimCompression {
    fn from_header_flags(flags: u32) -> Self {
        if (flags & FLAG_HEADER_COMPRESS_LZMS) != 0 {
            Self::Lzms
        } else if (flags & FLAG_HEADER_COMPRESS_LZX) != 0 {
            Self::Lzx
        } else if (flags & FLAG_HEADER_COMPRESS_XPRESS) != 0 {
            Self::Xpress
        } else {
            Self::None
        }
    }

    fn from_solid_type(raw: u32) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Xpress),
            2 => Ok(Self::Lzx),
            3 => Ok(Self::Lzms),
            other => Err(BeagleError::WimError(format!(
                "unsupported solid WIM compression type {other}"
            ))),
        }
    }
}

/// Extracts a single file by path (e.g., `"Windows/Boot/EFI/bootmgfw.efi"`, case-insensitive)
/// from a WIM/ESD image (`image_index` is 1-based, e.g. `1`) in pure Rust.
///
/// Supports uncompressed, XPRESS (MS-XCA LZ77+Huffman), LZX (32 KiB chunk), and LZMS
/// (including solid `.esd` resource containers) WIM 1.13 / 1.14 archives.
pub fn extract_file_from_wim<R: Read + Seek>(
    source: &mut R,
    image_index: usize,
    target_path: &str,
) -> Result<Vec<u8>> {
    // 1. Parse 208-byte WIM header
    source.seek(SeekFrom::Start(0))?;
    let mut hdr_buf = [0u8; 208];
    source.read_exact(&mut hdr_buf)?;
    let hdr = WimHeader::parse(&hdr_buf)?;

    let compression = WimCompression::from_header_flags(hdr.flags);
    let chunk_size = if hdr.compression_size == 0 {
        match compression {
            WimCompression::Lzms => 128 * 1024,
            _ => 32 * 1024,
        }
    } else {
        hdr.compression_size as usize
    };

    // 2. Parse Lookup Table
    let table_len = hdr.offset_table.size_in_wim as usize;
    if !table_len.is_multiple_of(RESHDR_DISK_SIZE) {
        return Err(BeagleError::WimError(
            "corrupt WIM lookup table size".into(),
        ));
    }
    let mut table_buf = vec![0u8; table_len];
    source.seek(SeekFrom::Start(hdr.offset_table.offset))?;
    source.read_exact(&mut table_buf)?;

    let mut metadata_entries = Vec::new();
    let mut data_entries = Vec::new();
    let mut solid_containers = Vec::new();
    for chunk in table_buf.as_chunks::<RESHDR_DISK_SIZE>().0 {
        let entry = WimLookupEntry::parse(chunk);
        if (entry.hdr.flags & RESHDR_FLAG_FREE) != 0 {
            continue;
        }
        let is_solid = (entry.hdr.flags & RESHDR_FLAG_SOLID) != 0;
        let is_comp = (entry.hdr.flags & RESHDR_FLAG_COMPRESSED) != 0;
        if is_solid && is_comp && entry.hdr.original_size > 0 {
            // Solid container block holding multiple packed sub-resources (e.g. ESD LZMS block)
            solid_containers.push(entry);
        } else if (entry.hdr.flags & RESHDR_FLAG_METADATA) != 0 {
            metadata_entries.push(entry);
        } else {
            data_entries.push(entry);
        }
    }

    if image_index == 0 || image_index > metadata_entries.len() {
        return Err(BeagleError::WimError(format!(
            "WIM image index {image_index} out of range (have {})",
            metadata_entries.len()
        )));
    }

    // 3. Decompress the requested image's metadata resource
    let meta_entry = &metadata_entries[image_index - 1];
    let meta_bytes = read_wim_resource(
        source,
        meta_entry,
        chunk_size,
        compression,
        &solid_containers,
    )?;

    // 4. Walk WIM DIRENTRY tree to find target_path's 20-byte SHA-1 hash
    let components: Vec<String> = target_path
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if components.is_empty() {
        return Err(BeagleError::WimError("empty target path".into()));
    }

    let target_hash = find_hash_in_metadata(&meta_bytes, &components).ok_or_else(|| {
        BeagleError::WimError(format!(
            "file '{target_path}' not found in WIM image {image_index}"
        ))
    })?;

    // 5. Locate matching resource in Lookup Table and decompress it
    let file_entry = data_entries
        .iter()
        .find(|e| e.hash == target_hash)
        .ok_or_else(|| {
            BeagleError::WimError(format!(
                "resource hash for '{target_path}' missing from WIM lookup table"
            ))
        })?;

    read_wim_resource(
        source,
        file_entry,
        chunk_size,
        compression,
        &solid_containers,
    )
}

/// Upper bound for a single WIM/ESD resource decompressed into memory (256 MiB).
/// Prevents OOM panics from malformed/corrupt WIM headers while leaving huge headroom for
/// Windows bootloaders, BCD hives, and WIM metadata resources.
const MAX_WIM_RESOURCE_BYTES: u64 = 256 * 1024 * 1024;
/// Upper bound for a solid WIM/ESD container's chunk table (at most 16M chunks -> 64 MiB table).
const MAX_SOLID_CHUNKS: usize = 16 * 1024 * 1024;

fn alloc_wim_buf(len: usize, label: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| {
        BeagleError::WimError(format!(
            "failed to allocate {len} bytes for WIM {label} (out of memory or corrupt header)"
        ))
    })?;
    buf.resize(len, 0);
    Ok(buf)
}

fn read_wim_resource<R: Read + Seek>(
    source: &mut R,
    entry: &WimLookupEntry,
    chunk_size: usize,
    compression: WimCompression,
    solid_containers: &[WimLookupEntry],
) -> Result<Vec<u8>> {
    // Solid sub-resource inside an ESD/WIM solid container block
    if (entry.hdr.flags & RESHDR_FLAG_SOLID) != 0 && (entry.hdr.flags & RESHDR_FLAG_COMPRESSED) == 0
    {
        return read_solid_sub_resource(source, entry, solid_containers);
    }

    if entry.hdr.size_in_wim > MAX_WIM_RESOURCE_BYTES
        || entry.hdr.original_size > MAX_WIM_RESOURCE_BYTES
    {
        return Err(BeagleError::WimError(format!(
            "WIM resource size exceeds safe in-memory limit (compressed={}, original={}, max={MAX_WIM_RESOURCE_BYTES})",
            entry.hdr.size_in_wim, entry.hdr.original_size
        )));
    }
    let raw_size = usize::try_from(entry.hdr.size_in_wim).map_err(|_| {
        BeagleError::WimError("WIM compressed resource size overflows usize".into())
    })?;
    let orig_size = usize::try_from(entry.hdr.original_size)
        .map_err(|_| BeagleError::WimError("WIM original resource size overflows usize".into()))?;

    source.seek(SeekFrom::Start(entry.hdr.offset))?;
    let mut raw = alloc_wim_buf(raw_size, "raw resource")?;
    source.read_exact(&mut raw)?;

    if (entry.hdr.flags & RESHDR_FLAG_COMPRESSED) == 0 {
        return Ok(raw);
    }
    if orig_size == 0 {
        return Ok(Vec::new());
    }
    if chunk_size == 0 {
        return Err(BeagleError::WimError("invalid WIM chunk size (0)".into()));
    }
    if compression == WimCompression::None {
        return Err(BeagleError::WimError(
            "WIM resource marked compressed but header specifies no compression codec".into(),
        ));
    }

    let num_chunks = orig_size.div_ceil(chunk_size);
    let offset_entry_size = if orig_size > u32::MAX as usize { 8 } else { 4 };
    let table_bytes = num_chunks
        .saturating_sub(1)
        .checked_mul(offset_entry_size)
        .ok_or_else(|| BeagleError::WimError("WIM chunk table size overflow".into()))?;
    if table_bytes > raw.len() {
        return Err(BeagleError::WimError(
            "truncated WIM chunk offset table".into(),
        ));
    }

    let mut chunk_ends = Vec::with_capacity(num_chunks);
    for i in 0..num_chunks.saturating_sub(1) {
        let pos = i * offset_entry_size;
        let end = if offset_entry_size == 4 {
            le_u32(&raw, pos) as usize
        } else {
            le_u64(&raw, pos) as usize
        };
        chunk_ends.push(end);
    }
    let data = &raw[table_bytes..];
    chunk_ends.push(data.len());

    let mut out = Vec::new();
    out.try_reserve_exact(orig_size).map_err(|_| {
        BeagleError::WimError(format!(
            "failed to allocate {orig_size} bytes for decompressed WIM resource"
        ))
    })?;
    let mut chunk_start = 0usize;
    for (idx, &chunk_end) in chunk_ends.iter().enumerate() {
        if chunk_end < chunk_start || chunk_end > data.len() {
            return Err(BeagleError::WimError(format!(
                "corrupt WIM chunk {idx} bounds ({chunk_start}..{chunk_end})"
            )));
        }
        let expected_len = chunk_size.min(orig_size - out.len());
        let comp_chunk = &data[chunk_start..chunk_end];
        chunk_start = chunk_end;

        decompress_wim_chunk(compression, comp_chunk, expected_len, &mut out)?;
    }

    Ok(out)
}

fn decompress_wim_chunk(
    compression: WimCompression,
    comp_chunk: &[u8],
    expected_len: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    if comp_chunk.len() == expected_len {
        out.extend_from_slice(comp_chunk);
        return Ok(());
    }
    let chunk_start_out = out.len();
    match compression {
        WimCompression::None => {
            return Err(BeagleError::WimError(
                "uncompressed chunk length mismatch".into(),
            ));
        }
        WimCompression::Xpress => {
            xpress_decompress_chunk(comp_chunk, expected_len, out)?;
        }
        WimCompression::Lzx => {
            lzx_decompress_wim_chunk(comp_chunk, expected_len, out)?;
            lzx_wim_undo_e8(&mut out[chunk_start_out..]);
        }
        WimCompression::Lzms => {
            lzms_decompress_chunk(comp_chunk, expected_len, out)?;
        }
    }
    Ok(())
}

/// Reads a single sub-resource stored inside a solid WIM/ESD container block by decompressing
/// only the solid chunk(s) overlapping `[sub_offset .. sub_offset + sub_len]`.
fn read_solid_sub_resource<R: Read + Seek>(
    source: &mut R,
    entry: &WimLookupEntry,
    solid_containers: &[WimLookupEntry],
) -> Result<Vec<u8>> {
    // In solid sub-resource entries, `entry.hdr.offset` is the byte offset within the solid
    // block and `entry.hdr.size_in_wim` is the sub-resource's uncompressed size.
    let sub_offset = entry.hdr.offset;
    let sub_len = entry.hdr.size_in_wim;
    if sub_len == 0 {
        return Ok(Vec::new());
    }
    if sub_len > MAX_WIM_RESOURCE_BYTES {
        return Err(BeagleError::WimError(format!(
            "solid WIM sub-resource size {sub_len} exceeds safe in-memory limit ({MAX_WIM_RESOURCE_BYTES})"
        )));
    }
    let sub_end = sub_offset
        .checked_add(sub_len)
        .ok_or_else(|| BeagleError::WimError("solid WIM sub-resource offset overflow".into()))?;

    // Match the solid container covering this sub-resource (in standard ESDs, lookup entries
    // reference the container via solid offset or the unique covering solid block).
    let container = solid_containers
        .iter()
        .find(|c| sub_end <= c.hdr.original_size)
        .ok_or_else(|| {
            BeagleError::WimError(format!(
                "no solid WIM container covers sub-resource offset {sub_offset}..{sub_end}"
            ))
        })?;

    source.seek(SeekFrom::Start(container.hdr.offset))?;
    let mut solid_hdr = [0u8; 16];
    source.read_exact(&mut solid_hdr)?;
    let solid_uncomp_size = le_u64(&solid_hdr, 0);
    let solid_chunk_size = le_u32(&solid_hdr, 8) as usize;
    let solid_comp = WimCompression::from_solid_type(le_u32(&solid_hdr, 12))?;
    if solid_chunk_size == 0 || sub_end > solid_uncomp_size {
        return Err(BeagleError::WimError(
            "invalid solid WIM block header".into(),
        ));
    }

    let num_chunks_u64 = solid_uncomp_size.div_ceil(solid_chunk_size as u64);
    let num_chunks = usize::try_from(num_chunks_u64)
        .ok()
        .filter(|&n| n > 0 && n <= MAX_SOLID_CHUNKS)
        .ok_or_else(|| {
            BeagleError::WimError(format!(
                "invalid solid WIM chunk count ({num_chunks_u64}, max {MAX_SOLID_CHUNKS})"
            ))
        })?;
    let table_bytes = num_chunks
        .checked_mul(4)
        .ok_or_else(|| BeagleError::WimError("solid WIM chunk table size overflow".into()))?;
    if (16u64).saturating_add(table_bytes as u64) > container.hdr.size_in_wim {
        return Err(BeagleError::WimError(
            "solid WIM chunk table exceeds container size".into(),
        ));
    }

    let mut chunk_sizes_raw = alloc_wim_buf(table_bytes, "solid chunk table")?;
    source.read_exact(&mut chunk_sizes_raw)?;
    let chunk_sizes: Vec<usize> = chunk_sizes_raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c) as usize)
        .collect();

    let first_chunk = usize::try_from(sub_offset / solid_chunk_size as u64)
        .map_err(|_| BeagleError::WimError("solid WIM first_chunk overflow".into()))?;
    let last_chunk = usize::try_from((sub_end - 1) / solid_chunk_size as u64)
        .map_err(|_| BeagleError::WimError("solid WIM last_chunk overflow".into()))?;
    if last_chunk >= chunk_sizes.len() {
        return Err(BeagleError::WimError(
            "solid WIM sub-resource chunk index out of bounds".into(),
        ));
    }
    let chunks_base_off = container.hdr.offset + 16 + (num_chunks as u64) * 4;

    let mut comp_off: u64 = chunks_base_off;
    for &sz in &chunk_sizes[..first_chunk] {
        comp_off = comp_off
            .checked_add(sz as u64)
            .ok_or_else(|| BeagleError::WimError("solid WIM chunk offset overflow".into()))?;
    }

    let sub_len_usize = usize::try_from(sub_len).map_err(|_| {
        BeagleError::WimError("solid WIM sub-resource length overflows usize".into())
    })?;
    let mut out = Vec::new();
    out.try_reserve_exact(sub_len_usize).map_err(|_| {
        BeagleError::WimError(format!(
            "failed to allocate {sub_len_usize} bytes for solid WIM sub-resource"
        ))
    })?;
    let mut chunk_buf = Vec::new();
    let mut decomp_buf = Vec::new();

    for (ci, &comp_sz) in chunk_sizes
        .iter()
        .enumerate()
        .take(last_chunk + 1)
        .skip(first_chunk)
    {
        let chunk_uncomp_start = (ci as u64) * (solid_chunk_size as u64);
        let chunk_uncomp_len =
            (solid_chunk_size as u64).min(solid_uncomp_size - chunk_uncomp_start) as usize;

        chunk_buf.resize(comp_sz, 0);
        source.seek(SeekFrom::Start(comp_off))?;
        source.read_exact(&mut chunk_buf)?;
        comp_off += comp_sz as u64;

        decomp_buf.clear();
        decompress_wim_chunk(solid_comp, &chunk_buf, chunk_uncomp_len, &mut decomp_buf)?;

        let slice_start = sub_offset.saturating_sub(chunk_uncomp_start) as usize;
        let slice_end = ((sub_offset + sub_len).min(chunk_uncomp_start + chunk_uncomp_len as u64)
            - chunk_uncomp_start) as usize;
        out.extend_from_slice(&decomp_buf[slice_start..slice_end]);
    }

    Ok(out)
}

// ============================================================================
// WIM Metadata DIRENTRY Tree Walker
// ============================================================================

fn find_hash_in_metadata(meta: &[u8], components: &[String]) -> Option<[u8; 20]> {
    if meta.len() < 8 {
        return None;
    }
    // WIM_SECURITY_DATA header at offset 0: total_length (u32), num_entries (u32)
    let sec_total = u32::from_le_bytes(meta[0..4].try_into().ok()?) as usize;
    let root_off = if sec_total == 0 {
        8
    } else {
        (sec_total + 7) & !7
    };

    // Root directory entry itself is a single entry representing the volume root whose
    // `subdir_offset` points to the top-level children.
    if root_off + 102 > meta.len() {
        return None;
    }
    let root_subdir =
        u64::from_le_bytes(meta[root_off + 16..root_off + 24].try_into().ok()?) as usize;
    if root_subdir == 0 {
        return None;
    }

    walk_wim_dir(meta, root_subdir, components)
}

fn walk_wim_dir(meta: &[u8], mut pos: usize, components: &[String]) -> Option<[u8; 20]> {
    let want = &components[0];
    let is_last = components.len() == 1;

    while pos + 8 <= meta.len() {
        let entry_len = u64::from_le_bytes(meta[pos..pos + 8].try_into().ok()?) as usize;
        if entry_len == 0 {
            break;
        }
        if entry_len < 102 || pos + entry_len > meta.len() {
            break;
        }

        let attrs = u32::from_le_bytes(meta[pos + 8..pos + 12].try_into().ok()?);
        let subdir_off = u64::from_le_bytes(meta[pos + 16..pos + 24].try_into().ok()?) as usize;
        let name_len = u16::from_le_bytes(meta[pos + 100..pos + 102].try_into().ok()?) as usize;

        if 102 + name_len <= entry_len {
            let name_bytes = &meta[pos + 102..pos + 102 + name_len];
            let units: Vec<u16> = name_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let name = String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .to_ascii_lowercase();

            if &name == want {
                if is_last {
                    let mut hash = [0u8; 20];
                    // WIM DIRENTRY: 40..64 are FILETIME timestamps; 64..84 is the 20-byte SHA-1 hash.
                    hash.copy_from_slice(&meta[pos + 64..pos + 84]);
                    return Some(hash);
                } else if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && subdir_off != 0 {
                    return walk_wim_dir(meta, subdir_off, &components[1..]);
                }
            }
        }

        pos += entry_len;
    }

    None
}

// ============================================================================
// Pure-Rust MS-WIM LZX Decompressor (32 KiB window, 30 position slots)
// ============================================================================

const LZX_NUM_CHARS: usize = 256;
const LZX_NUM_PRIMARY_LEN: usize = 7;
const LZX_NUM_SECONDARY_LEN: usize = 249;
const LZX_PRETREE_NUM_ELEMENTS: usize = 20;
const LZX_ALIGNED_NUM_ELEMENTS: usize = 8;
const LZX_NUM_POSITION_SLOTS: usize = 30; // For 32 KiB window (1 << 15)
const LZX_MAIN_TREE_ELEMENTS: usize = LZX_NUM_CHARS + LZX_NUM_POSITION_SLOTS * 8; // 496

const EXTRA_BITS: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const POSITION_BASE: [u32; 30] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576,
];

struct LzxBitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bits_left: u32,
}

impl<'a> LzxBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bits_left: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32) {
        while self.bits_left < n {
            let word = if self.byte_pos + 1 < self.data.len() {
                let w =
                    u16::from_le_bytes([self.data[self.byte_pos], self.data[self.byte_pos + 1]]);
                self.byte_pos += 2;
                w as u64
            } else if self.byte_pos < self.data.len() {
                let w = self.data[self.byte_pos] as u64;
                self.byte_pos += 1;
                w
            } else {
                0
            };
            self.bit_buf |= word << (48 - self.bits_left);
            self.bits_left += 16;
        }
    }

    #[inline]
    fn peek_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure_bits(n);
        (self.bit_buf >> (64 - n)) as u32
    }

    #[inline]
    fn drop_bits(&mut self, n: u32) {
        self.bit_buf <<= n;
        self.bits_left = self.bits_left.saturating_sub(n);
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = self.peek_bits(n);
        self.drop_bits(n);
        v
    }

    /// Rewinds buffered unused 16-bit words back into `byte_pos` for uncompressed LZX blocks.
    fn align_for_uncompressed(&mut self) -> Result<()> {
        // In LZX, an uncompressed block always skips 1..16 padding bits to the next 16-bit boundary.
        let skip = if self.bits_left.is_multiple_of(16) {
            16
        } else {
            self.bits_left % 16
        };
        self.ensure_bits(skip);
        self.drop_bits(skip);

        // Now `bits_left` is a multiple of 16; rewind those whole 16-bit words back to `byte_pos`.
        let rewind_bytes = (self.bits_left / 8) as usize;
        if rewind_bytes > self.byte_pos {
            return Err(BeagleError::WimError(
                "LZX uncompressed alignment underflow".into(),
            ));
        }
        self.byte_pos -= rewind_bytes;
        self.bit_buf = 0;
        self.bits_left = 0;
        Ok(())
    }

    fn read_raw_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.byte_pos + n > self.data.len() {
            return Err(BeagleError::WimError(
                "LZX uncompressed block truncated".into(),
            ));
        }
        let slice = &self.data[self.byte_pos..self.byte_pos + n];
        self.byte_pos += n;
        Ok(slice)
    }
}

struct HuffmanTable {
    max_bits: u32,
    /// Lookup entries `(symbol, bit_length)` indexed by `max_bits`-bit prefix.
    table: Vec<(u16, u8)>,
}

impl HuffmanTable {
    fn build(lengths: &[u8], max_bits: u32) -> Result<Self> {
        let size = 1usize << max_bits;
        let mut table = vec![(0u16, 0u8); size];

        let mut pos = 0usize;
        for bit_len in 1..=max_bits {
            let step = 1usize << (max_bits - bit_len);
            for (sym, &len) in lengths.iter().enumerate() {
                if len as u32 == bit_len {
                    if pos + step > size {
                        return Err(BeagleError::WimError(
                            "invalid LZX Huffman code lengths (overflow)".into(),
                        ));
                    }
                    for slot in &mut table[pos..pos + step] {
                        *slot = (sym as u16, len);
                    }
                    pos += step;
                }
            }
        }

        Ok(Self { max_bits, table })
    }

    #[inline]
    fn decode(&self, bits: &mut LzxBitReader<'_>) -> Result<usize> {
        let idx = bits.peek_bits(self.max_bits) as usize;
        let (sym, len) = self.table[idx];
        if len == 0 {
            return Err(BeagleError::WimError("invalid LZX Huffman code".into()));
        }
        bits.drop_bits(len as u32);
        Ok(sym as usize)
    }
}

fn read_lzx_lengths(bits: &mut LzxBitReader<'_>, lens: &mut [u8]) -> Result<()> {
    let mut pre_lens = [0u8; LZX_PRETREE_NUM_ELEMENTS];
    for slot in &mut pre_lens {
        *slot = bits.read_bits(4) as u8;
    }
    let pretree = HuffmanTable::build(&pre_lens, 16)?;

    let mut i = 0usize;
    while i < lens.len() {
        let sym = pretree.decode(bits)?;
        match sym {
            0..=16 => {
                let prev = lens[i] as i32;
                let mut val = prev - sym as i32;
                if val < 0 {
                    val += 17;
                }
                lens[i] = val as u8;
                i += 1;
            }
            17 => {
                let run = bits.read_bits(4) as usize + 4;
                let end = (i + run).min(lens.len());
                lens[i..end].fill(0);
                i = end;
            }
            18 => {
                let run = bits.read_bits(5) as usize + 20;
                let end = (i + run).min(lens.len());
                lens[i..end].fill(0);
                i = end;
            }
            19 => {
                let run = bits.read_bits(1) as usize + 4;
                let next_sym = pretree.decode(bits)?;
                let mut val = lens[i] as i32 - next_sym as i32;
                if val < 0 {
                    val += 17;
                }
                let end = (i + run).min(lens.len());
                lens[i..end].fill(val as u8);
                i = end;
            }
            _ => return Err(BeagleError::WimError("invalid LZX pretree symbol".into())),
        }
    }
    Ok(())
}

fn lzx_decompress_wim_chunk(comp: &[u8], expected_len: usize, out: &mut Vec<u8>) -> Result<()> {
    let start_out_len = out.len();
    let target_out_len = start_out_len + expected_len;

    let mut bits = LzxBitReader::new(comp);
    let mut r0: u32 = 1;
    let mut r1: u32 = 1;
    let mut r2: u32 = 1;

    let mut main_lens = [0u8; LZX_MAIN_TREE_ELEMENTS];
    let mut len_lens = [0u8; LZX_NUM_SECONDARY_LEN];
    let mut aligned_lens = [0u8; LZX_ALIGNED_NUM_ELEMENTS];

    while out.len() < target_out_len {
        let block_type = bits.read_bits(3);
        // WIM LZX block size: 1 bit flag (1 => 32768 bytes, 0 => 16-bit explicit length)
        let block_size = if bits.read_bits(1) == 1 {
            32768usize
        } else {
            bits.read_bits(16) as usize
        };

        let mut block_remaining = block_size.min(target_out_len - out.len());

        match block_type {
            1 | 2 => {
                let aligned_tree = if block_type == 2 {
                    for slot in &mut aligned_lens {
                        *slot = bits.read_bits(3) as u8;
                    }
                    Some(HuffmanTable::build(&aligned_lens, 7)?)
                } else {
                    None
                };

                read_lzx_lengths(&mut bits, &mut main_lens[0..LZX_NUM_CHARS])?;
                read_lzx_lengths(
                    &mut bits,
                    &mut main_lens[LZX_NUM_CHARS..LZX_MAIN_TREE_ELEMENTS],
                )?;
                read_lzx_lengths(&mut bits, &mut len_lens)?;

                let main_tree = HuffmanTable::build(&main_lens, 16)?;
                let len_tree = HuffmanTable::build(&len_lens, 16)?;

                while block_remaining > 0 {
                    let sym = main_tree.decode(&mut bits)?;
                    if sym < LZX_NUM_CHARS {
                        out.push(sym as u8);
                        block_remaining -= 1;
                    } else {
                        let m = sym - LZX_NUM_CHARS;
                        let len_header = m & 7;
                        let pos_slot = m >> 3;

                        let match_len = if len_header == LZX_NUM_PRIMARY_LEN {
                            LZX_NUM_PRIMARY_LEN + len_tree.decode(&mut bits)? + 2
                        } else {
                            len_header + 2
                        };

                        let match_offset: u32 = match pos_slot {
                            0 => r0,
                            1 => {
                                std::mem::swap(&mut r0, &mut r1);
                                r0
                            }
                            2 => {
                                std::mem::swap(&mut r0, &mut r2);
                                r0
                            }
                            _ => {
                                let footer_bits = EXTRA_BITS[pos_slot] as u32;
                                let base = POSITION_BASE[pos_slot];
                                let formatted = if let Some(ref atree) = aligned_tree
                                    && footer_bits >= 3
                                {
                                    let verbatim = bits.read_bits(footer_bits - 3) << 3;
                                    let aligned = atree.decode(&mut bits)? as u32;
                                    base + verbatim + aligned
                                } else {
                                    base + bits.read_bits(footer_bits)
                                };
                                let off = formatted.checked_sub(2).ok_or_else(|| {
                                    BeagleError::WimError("invalid LZX match offset".into())
                                })?;
                                r2 = r1;
                                r1 = r0;
                                r0 = off;
                                off
                            }
                        };

                        let off = match_offset as usize;
                        let chunk_written = out.len() - start_out_len;
                        if off == 0 || off > chunk_written {
                            return Err(BeagleError::WimError(format!(
                                "LZX match offset {off} out of window bounds ({chunk_written})"
                            )));
                        }
                        if match_len > block_remaining {
                            return Err(BeagleError::WimError(
                                "LZX match length exceeds remaining block size".into(),
                            ));
                        }
                        for _ in 0..match_len {
                            let b = out[out.len() - off];
                            out.push(b);
                        }
                        block_remaining -= match_len;
                    }
                }
            }
            3 => {
                // Uncompressed block
                bits.align_for_uncompressed()?;
                let r_bytes = bits.read_raw_bytes(12)?;
                r0 = le_u32(r_bytes, 0);
                r1 = le_u32(r_bytes, 4);
                r2 = le_u32(r_bytes, 8);

                let raw_data = bits.read_raw_bytes(block_size)?;
                out.extend_from_slice(&raw_data[..block_remaining]);
                if !block_size.is_multiple_of(2) {
                    let _ = bits.read_raw_bytes(1);
                }
            }
            other => {
                return Err(BeagleError::WimError(format!(
                    "unsupported LZX block type {other}"
                )));
            }
        }
    }

    Ok(())
}

/// Applies the MS-WIM LZX inverse Intel E8 (`call rel32`) translation to a decompressed chunk.
/// MS-WIM uses a fixed virtual `filesize = 12_000_000` and stops 10 bytes before chunk end.
fn lzx_wim_undo_e8(chunk: &mut [u8]) {
    const FILESIZE: i32 = 12_000_000;
    if chunk.len() <= 10 {
        return;
    }
    let limit = chunk.len() - 10;
    let mut i = 0usize;
    while i < limit {
        if chunk[i] == 0xE8 {
            let abs_val = le_i32(chunk, i + 1);
            let cur_pos = i as i32;
            if abs_val >= -cur_pos && abs_val < FILESIZE {
                let rel_val = if abs_val >= 0 {
                    abs_val - cur_pos
                } else {
                    abs_val + FILESIZE
                };
                chunk[i + 1..i + 5].copy_from_slice(&rel_val.to_le_bytes());
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

// ============================================================================
// Pure-Rust MS-XCA XPRESS (LZ77 + Huffman) Decompressor
// ============================================================================

/// Decompresses a single MS-XCA / MS-WIM XPRESS-Huffman chunk into `out`.
pub fn xpress_decompress_chunk(comp: &[u8], expected_len: usize, out: &mut Vec<u8>) -> Result<()> {
    if expected_len == 0 {
        return Ok(());
    }
    if comp.len() < 260 {
        return Err(BeagleError::WimError(
            "XPRESS Huffman chunk shorter than 256-byte table + 4-byte initial bit buffer".into(),
        ));
    }

    // 1. Read 512 4-bit canonical Huffman code lengths from bytes 0..256
    let mut lengths = [0u8; 512];
    for i in 0..256 {
        lengths[2 * i] = comp[i] & 0x0F;
        lengths[2 * i + 1] = comp[i] >> 4;
    }
    let tree = HuffmanTable::build(&lengths, 15)?;

    // 2. Prime MS-XCA 32-bit MSB-first bit buffer from TWO 16-bit LE words
    let mut pos = 256usize;
    let w0 = u16::from_le_bytes([comp[pos], comp[pos + 1]]) as u32;
    let w1 = u16::from_le_bytes([comp[pos + 2], comp[pos + 3]]) as u32;
    pos += 4;
    let mut bit_buf: u32 = (w0 << 16) | w1;
    let mut extra_bits: i32 = 16;

    let start_out = out.len();
    let target_out = start_out + expected_len;

    let drop_bits = |n: u32, bit_buf: &mut u32, extra_bits: &mut i32, pos: &mut usize| {
        if n == 0 {
            return;
        }
        *bit_buf = bit_buf.wrapping_shl(n);
        *extra_bits -= n as i32;
        if *extra_bits < 0 {
            let w = if *pos + 1 < comp.len() {
                let v = u16::from_le_bytes([comp[*pos], comp[*pos + 1]]) as u32;
                *pos += 2;
                v
            } else if *pos < comp.len() {
                let v = comp[*pos] as u32;
                *pos += 1;
                v
            } else {
                0
            };
            *bit_buf |= w << ((-*extra_bits) as u32);
            *extra_bits += 16;
        }
    };

    while out.len() < target_out {
        // Decode symbol from top 15 bits
        let peek = (bit_buf >> (32 - tree.max_bits)) as usize;
        let (sym, code_len) = tree.table[peek];
        if code_len == 0 {
            return Err(BeagleError::WimError(
                "invalid Huffman code in XPRESS chunk".into(),
            ));
        }
        let sym = sym as usize;
        drop_bits(code_len as u32, &mut bit_buf, &mut extra_bits, &mut pos);

        if sym < 256 {
            out.push(sym as u8);
            continue;
        }

        let s = sym - 256;
        let mut match_len = s & 0x0F;
        let off_bits = (s >> 4) as u32;

        if match_len == 15 {
            if pos >= comp.len() {
                return Err(BeagleError::WimError(
                    "unexpected EOF reading XPRESS extended match length".into(),
                ));
            }
            let b = comp[pos] as usize;
            pos += 1;
            if b == 255 {
                if pos + 2 > comp.len() {
                    return Err(BeagleError::WimError(
                        "unexpected EOF reading XPRESS u16 match length".into(),
                    ));
                }
                let v = u16::from_le_bytes([comp[pos], comp[pos + 1]]) as usize;
                pos += 2;
                if v == 0 {
                    if pos + 4 > comp.len() {
                        return Err(BeagleError::WimError(
                            "unexpected EOF reading XPRESS u32 match length".into(),
                        ));
                    }
                    match_len = le_u32(comp, pos) as usize;
                    pos += 4;
                } else {
                    match_len = v;
                }
            } else {
                match_len = b + 15;
            }
        }
        match_len += 3;

        let extra_off = if off_bits == 0 {
            0usize
        } else {
            let v = (bit_buf >> (32 - off_bits)) as usize;
            drop_bits(off_bits, &mut bit_buf, &mut extra_bits, &mut pos);
            v
        };
        let match_offset = (1usize << off_bits) + extra_off;

        let written = out.len() - start_out;
        if match_offset == 0 || match_offset > written {
            return Err(BeagleError::WimError(format!(
                "XPRESS match offset {match_offset} out of bounds ({written})"
            )));
        }
        if out.len() + match_len > target_out {
            return Err(BeagleError::WimError(
                "XPRESS match length exceeds expected chunk size".into(),
            ));
        }

        for _ in 0..match_len {
            let b = out[out.len() - match_offset];
            out.push(b);
        }
    }

    Ok(())
}

// ============================================================================
// Pure-Rust MS-WIM LZMS Decompressor (Range Decoder + Adaptive Huffman + x86)
// ============================================================================

const LZMS_PROB_BITS: u32 = 6;
const LZMS_INITIAL_RECENT_BITS: u64 = 0x0000_0000_5555_5555;
const LZMS_INITIAL_PROB: u32 = 48;
const LZMS_NUM_RECENT_OFFSETS: usize = 3;
const LZMS_NUM_LEN_SYMS: usize = 54;
const LZMS_NUM_DELTA_POWER_SYMS: usize = 8;
const LZMS_MAX_CODEWORD_LEN: u32 = 15;

const LZMS_LITERAL_REBUILD_FREQ: u32 = 1024;
const LZMS_LZ_OFFSET_REBUILD_FREQ: u32 = 1024;
const LZMS_LENGTH_REBUILD_FREQ: u32 = 512;
const LZMS_DELTA_OFFSET_REBUILD_FREQ: u32 = 1024;
const LZMS_DELTA_POWER_REBUILD_FREQ: u32 = 512;

/// Extra bits for each of the 54 LZMS length slots (base starts at 1).
const LZMS_EXTRA_LENGTH_BITS: [u8; LZMS_NUM_LEN_SYMS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, // 0..25 (len 1..26)
    1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 30,
];

fn lzms_build_length_bases() -> [u32; LZMS_NUM_LEN_SYMS] {
    let mut bases = [0u32; LZMS_NUM_LEN_SYMS];
    let mut base = 1u32;
    for i in 0..LZMS_NUM_LEN_SYMS {
        bases[i] = base;
        base = base.saturating_add(
            1u32.checked_shl(LZMS_EXTRA_LENGTH_BITS[i] as u32)
                .unwrap_or(0),
        );
    }
    bases
}

/// Generates LZMS position slot bases & extra bits sufficient to address `max_offset` bytes.
fn lzms_build_position_tables(max_offset: usize) -> (Vec<u32>, Vec<u8>) {
    // LZMS position slot extra-bit counts per order:
    // order 0: 2 slots (0 extra bits), order 1: 2 slots (1), order 2: 3 slots (2),
    // order 3: 4 slots (3), order 4: 6 slots (4), order 5: 8 slots (5), ...
    // Generalizing: slots for extra_bits `e`:
    //   e=0: 2, e=1: 2, then for k>=1: e=2k -> 3*(1<<(k-1)), e=2k+1 -> 4*(1<<(k-1))?
    // Actually in MS-WIM LZMS, exact counts per extra-bit order follow:
    //   extra=0 -> 2, extra=1 -> 2, extra=2 -> 3, extra=3 -> 4, extra=4 -> 6, extra=5 -> 8,
    //   extra=6 -> 12, extra=7 -> 16, extra=8 -> 24, extra=9 -> 32, ...
    let mut bases = Vec::with_capacity(256);
    let mut extras = Vec::with_capacity(256);
    let mut base: u64 = 1;
    let limit = (max_offset as u64).max(1);
    let mut extra: u8 = 0;

    while base <= limit && extra <= 30 {
        let count: usize = match extra {
            0 => 2,
            1 => 2,
            e if e.is_multiple_of(2) => 3usize << ((e - 2) / 2),
            e => 4usize << ((e - 3) / 2),
        };
        let step = 1u64 << extra;
        for _ in 0..count {
            bases.push(base as u32);
            extras.push(extra);
            base = base.saturating_add(step);
            if base > limit {
                break;
            }
        }
        extra += 1;
    }

    (bases, extras)
}

#[derive(Clone, Copy)]
struct LzmsProbEntry {
    num_recent_zero_bits: u32,
    recent_bits: u64,
}

impl Default for LzmsProbEntry {
    fn default() -> Self {
        Self {
            num_recent_zero_bits: LZMS_INITIAL_PROB,
            recent_bits: LZMS_INITIAL_RECENT_BITS,
        }
    }
}

impl LzmsProbEntry {
    #[inline]
    fn prob(&self) -> u32 {
        self.num_recent_zero_bits
            .clamp(1, (1 << LZMS_PROB_BITS) - 1)
    }

    #[inline]
    fn update(&mut self, bit: u32) {
        let oldest = (self.recent_bits >> 63) as u32;
        self.recent_bits = (self.recent_bits << 1) | (bit as u64);
        if oldest == 0 {
            self.num_recent_zero_bits -= 1;
        }
        if bit == 0 {
            self.num_recent_zero_bits += 1;
        }
    }
}

struct LzmsRangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> LzmsRangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < 4 {
            return Err(BeagleError::WimError(
                "LZMS chunk too short for range decoder initialization".into(),
            ));
        }
        let w0 = u16::from_le_bytes([data[0], data[1]]) as u32;
        let w1 = u16::from_le_bytes([data[2], data[3]]) as u32;
        Ok(Self {
            data,
            pos: 4,
            range: 0xFFFF_FFFF,
            code: (w0 << 16) | w1,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range <= 0xFFFF {
            self.range <<= 16;
            let w = if self.pos + 1 < self.data.len() {
                let v = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]) as u32;
                self.pos += 2;
                v
            } else {
                0
            };
            self.code = (self.code << 16) | w;
        }
    }

    #[inline]
    fn decode_bit(&mut self, prob_entry: &mut LzmsProbEntry) -> u32 {
        let prob = prob_entry.prob();
        let bound = (self.range >> LZMS_PROB_BITS) * prob;
        let bit = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            1
        };
        self.normalize();
        prob_entry.update(bit);
        bit
    }
}

/// Backwards 16-bit LE MSB-first bitstream used for LZMS Huffman symbols and extra bits.
struct LzmsBackwardsBitReader<'a> {
    data: &'a [u8],
    /// Next unread byte index from the end (always even, decrements by 2).
    end_pos: usize,
    bit_buf: u64,
    bits_left: u32,
}

impl<'a> LzmsBackwardsBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            end_pos: data.len() & !1,
            bit_buf: 0,
            bits_left: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32) {
        while self.bits_left < n {
            let word = if self.end_pos >= 2 {
                self.end_pos -= 2;
                u16::from_le_bytes([self.data[self.end_pos], self.data[self.end_pos + 1]]) as u64
            } else {
                0
            };
            self.bit_buf = (self.bit_buf << 16) | word;
            self.bits_left += 16;
        }
    }

    #[inline]
    fn peek_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure_bits(n);
        ((self.bit_buf >> (self.bits_left - n)) & ((1u64 << n) - 1)) as u32
    }

    #[inline]
    fn drop_bits(&mut self, n: u32) {
        self.bits_left = self.bits_left.saturating_sub(n);
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = self.peek_bits(n);
        self.drop_bits(n);
        v
    }
}

struct LzmsAdaptiveHuffman {
    num_syms: usize,
    rebuild_freq: u32,
    since_rebuild: u32,
    freqs: Vec<u32>,
    tree: HuffmanTable,
}

impl LzmsAdaptiveHuffman {
    fn new(num_syms: usize, rebuild_freq: u32) -> Result<Self> {
        let freqs = vec![1u32; num_syms];
        let lens = build_length_limited_huffman_lengths(&freqs, LZMS_MAX_CODEWORD_LEN as usize);
        let tree = HuffmanTable::build(&lens, LZMS_MAX_CODEWORD_LEN)?;
        Ok(Self {
            num_syms,
            rebuild_freq,
            since_rebuild: 0,
            freqs,
            tree,
        })
    }

    fn decode(&mut self, bits: &mut LzmsBackwardsBitReader<'_>) -> Result<usize> {
        let peek = bits.peek_bits(self.tree.max_bits) as usize;
        let (sym, len) = self.tree.table[peek];
        if len == 0 {
            return Err(BeagleError::WimError(
                "invalid adaptive Huffman code in LZMS chunk".into(),
            ));
        }
        let sym = sym as usize;
        bits.drop_bits(len as u32);

        if sym >= self.num_syms {
            return Err(BeagleError::WimError(
                "LZMS Huffman symbol out of alphabet bounds".into(),
            ));
        }

        self.freqs[sym] += 1;
        self.since_rebuild += 1;
        if self.since_rebuild >= self.rebuild_freq {
            let lens =
                build_length_limited_huffman_lengths(&self.freqs, LZMS_MAX_CODEWORD_LEN as usize);
            self.tree = HuffmanTable::build(&lens, LZMS_MAX_CODEWORD_LEN)?;
            for f in &mut self.freqs {
                *f = (*f >> 1) + 1;
            }
            self.since_rebuild = 0;
        }

        Ok(sym)
    }
}

/// Builds canonical Huffman code lengths (capped to `max_len`) from positive symbol frequencies.
fn build_length_limited_huffman_lengths(freqs: &[u32], max_len: usize) -> Vec<u8> {
    let n = freqs.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![1];
    }

    // Standard min-heap Huffman tree construction
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    // Nodes: 0..n are leaves; n.. are internal nodes with (left, right) children.
    let mut children: Vec<(usize, usize)> = Vec::with_capacity(n);
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::with_capacity(n);
    for (sym, &f) in freqs.iter().enumerate() {
        heap.push(Reverse((f.max(1) as u64, sym)));
    }

    while heap.len() > 1 {
        let (Some(Reverse((w1, i1))), Some(Reverse((w2, i2)))) = (heap.pop(), heap.pop()) else {
            break;
        };
        let parent = n + children.len();
        children.push((i1, i2));
        heap.push(Reverse((w1 + w2, parent)));
    }

    let Some(Reverse((_, root))) = heap.pop() else {
        return vec![1; n];
    };
    let mut depths = vec![0usize; n];
    let mut stack = vec![(root, 0usize)];
    while let Some((node, d)) = stack.pop() {
        if node < n {
            depths[node] = d.max(1);
        } else {
            let (l, r) = children[node - n];
            stack.push((l, d + 1));
            stack.push((r, d + 1));
        }
    }

    // Enforce `max_len` via Kraft-sum redistribution (matches wimlib / deflate length limiting)
    let mut bl_count = vec![0i32; max_len + 1];
    let mut overflow = 0i32;
    for &d in &depths {
        if d > max_len {
            bl_count[max_len] += 1;
            overflow += 1;
        } else {
            bl_count[d] += 1;
        }
    }

    if overflow > 0 {
        // Compute Kraft excess in units of 2^(-max_len)
        let mut kraft: i64 = 0;
        for (bits, &cnt) in bl_count.iter().enumerate().skip(1) {
            kraft += (cnt as i64) << (max_len - bits);
        }
        let target: i64 = 1i64 << max_len;
        while kraft > target {
            // Pull a code from the longest length < max_len down by 1 bit to reduce Kraft sum
            let mut bits = max_len - 1;
            while bits > 0 && bl_count[bits] == 0 {
                bits -= 1;
            }
            if bits == 0 {
                break;
            }
            bl_count[bits] -= 1;
            bl_count[bits + 1] += 2;
            bl_count[max_len] -= 1;
            // Recompute exact Kraft sum
            kraft = 0;
            for (b, &cnt) in bl_count.iter().enumerate().skip(1) {
                kraft += (cnt as i64) << (max_len - b);
            }
        }

        // Reassign lengths sorted by descending frequency (higher freq -> shorter length)
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| freqs[b].cmp(&freqs[a]).then_with(|| a.cmp(&b)));
        let mut out = vec![0u8; n];
        let mut idx = 0usize;
        for (bits, &cnt) in bl_count.iter().enumerate().skip(1) {
            for _ in 0..cnt {
                if idx < n {
                    out[order[idx]] = bits as u8;
                    idx += 1;
                }
            }
        }
        return out;
    }

    depths.into_iter().map(|d| d as u8).collect()
}

/// Decompresses a single MS-WIM LZMS chunk into `out` (including x86 E8/E9 post-filtering).
pub fn lzms_decompress_chunk(comp: &[u8], expected_len: usize, out: &mut Vec<u8>) -> Result<()> {
    if expected_len == 0 {
        return Ok(());
    }

    let mut rd = LzmsRangeDecoder::new(comp)?;
    let mut bits = LzmsBackwardsBitReader::new(comp);

    let len_bases = lzms_build_length_bases();
    let (pos_bases, pos_extras) = lzms_build_position_tables(expected_len);
    let num_pos_slots = pos_bases.len();

    let mut lit_dec = LzmsAdaptiveHuffman::new(256, LZMS_LITERAL_REBUILD_FREQ)?;
    let mut lz_off_dec = LzmsAdaptiveHuffman::new(num_pos_slots, LZMS_LZ_OFFSET_REBUILD_FREQ)?;
    let mut len_dec = LzmsAdaptiveHuffman::new(LZMS_NUM_LEN_SYMS, LZMS_LENGTH_REBUILD_FREQ)?;
    let mut delta_off_dec =
        LzmsAdaptiveHuffman::new(num_pos_slots, LZMS_DELTA_OFFSET_REBUILD_FREQ)?;
    let mut delta_pow_dec =
        LzmsAdaptiveHuffman::new(LZMS_NUM_DELTA_POWER_SYMS, LZMS_DELTA_POWER_REBUILD_FREQ)?;

    let mut main_probs = [LzmsProbEntry::default(); 16];
    let mut match_probs = [LzmsProbEntry::default(); 32];
    let mut lz_probs = [LzmsProbEntry::default(); 64];
    let mut lz_repeat_probs = [[LzmsProbEntry::default(); 64]; LZMS_NUM_RECENT_OFFSETS - 1];
    let mut delta_probs = [LzmsProbEntry::default(); 64];
    let mut delta_repeat_probs = [[LzmsProbEntry::default(); 64]; LZMS_NUM_RECENT_OFFSETS - 1];

    let mut main_state: usize = 0;
    let mut match_state: usize = 0;
    let mut lz_state: usize = 0;
    let mut lz_repeat_state: usize = 0;
    let mut delta_state: usize = 0;
    let mut delta_repeat_state: usize = 0;

    let mut recent_lz: [usize; LZMS_NUM_RECENT_OFFSETS] = [1, 2, 3];
    let mut recent_delta: [(u32, usize); LZMS_NUM_RECENT_OFFSETS] = [(0, 1), (0, 2), (0, 3)];

    let start_out = out.len();
    let target_out = start_out + expected_len;

    while out.len() < target_out {
        let is_match = rd.decode_bit(&mut main_probs[main_state]);
        main_state = ((main_state << 1) | (is_match as usize)) & 0x0F;

        if is_match == 0 {
            let lit = lit_dec.decode(&mut bits)? as u8;
            out.push(lit);
            continue;
        }

        let is_delta = rd.decode_bit(&mut match_probs[match_state]);
        match_state = ((match_state << 1) | (is_delta as usize)) & 0x1F;

        if is_delta == 0 {
            // Standard LZ77 match
            let is_repeat = rd.decode_bit(&mut lz_probs[lz_state]);
            lz_state = ((lz_state << 1) | (is_repeat as usize)) & 0x3F;

            let offset = if is_repeat == 0 {
                let slot = lz_off_dec.decode(&mut bits)?;
                let extra = bits.read_bits(pos_extras[slot] as u32) as usize;
                let off = pos_bases[slot] as usize + extra;
                // Push into LRU queue (deferred rotation on next non-repeat handled via prev)
                recent_lz[2] = recent_lz[1];
                recent_lz[1] = recent_lz[0];
                recent_lz[0] = off;
                off
            } else {
                let b0 = rd.decode_bit(&mut lz_repeat_probs[0][lz_repeat_state]);
                let idx = if b0 == 0 {
                    0
                } else {
                    let b1 = rd.decode_bit(&mut lz_repeat_probs[1][lz_repeat_state]);
                    if b1 == 0 { 1 } else { 2 }
                };
                lz_repeat_state = ((lz_repeat_state << 1) | (b0 as usize)) & 0x3F;
                let off = recent_lz[idx];
                if idx == 1 {
                    recent_lz.swap(0, 1);
                } else if idx == 2 {
                    recent_lz[2] = recent_lz[1];
                    recent_lz[1] = recent_lz[0];
                    recent_lz[0] = off;
                }
                off
            };

            let len_slot = len_dec.decode(&mut bits)?;
            let match_len = len_bases[len_slot] as usize
                + bits.read_bits(LZMS_EXTRA_LENGTH_BITS[len_slot] as u32) as usize;

            let written = out.len() - start_out;
            if offset == 0 || offset > written {
                return Err(BeagleError::WimError(format!(
                    "LZMS match offset {offset} out of bounds ({written})"
                )));
            }
            if out.len() + match_len > target_out {
                return Err(BeagleError::WimError(
                    "LZMS match length exceeds chunk size".into(),
                ));
            }
            for _ in 0..match_len {
                let b = out[out.len() - offset];
                out.push(b);
            }
        } else {
            // Delta match: out[i] = out[i - span] + out[i - raw_offset] - out[i - raw_offset - span]
            let is_repeat = rd.decode_bit(&mut delta_probs[delta_state]);
            delta_state = ((delta_state << 1) | (is_repeat as usize)) & 0x3F;

            let (power, raw_offset) = if is_repeat == 0 {
                let power = delta_pow_dec.decode(&mut bits)? as u32;
                let slot = delta_off_dec.decode(&mut bits)?;
                let extra = bits.read_bits(pos_extras[slot] as u32) as usize;
                let raw_off = pos_bases[slot] as usize + extra;
                recent_delta[2] = recent_delta[1];
                recent_delta[1] = recent_delta[0];
                recent_delta[0] = (power, raw_off);
                (power, raw_off)
            } else {
                let b0 = rd.decode_bit(&mut delta_repeat_probs[0][delta_repeat_state]);
                let idx = if b0 == 0 {
                    0
                } else {
                    let b1 = rd.decode_bit(&mut delta_repeat_probs[1][delta_repeat_state]);
                    if b1 == 0 { 1 } else { 2 }
                };
                delta_repeat_state = ((delta_repeat_state << 1) | (b0 as usize)) & 0x3F;
                let pair = recent_delta[idx];
                if idx == 1 {
                    recent_delta.swap(0, 1);
                } else if idx == 2 {
                    recent_delta[2] = recent_delta[1];
                    recent_delta[1] = recent_delta[0];
                    recent_delta[0] = pair;
                }
                pair
            };

            let span = 1usize << power;
            let raw_dist = raw_offset << power;
            let len_slot = len_dec.decode(&mut bits)?;
            let match_len = len_bases[len_slot] as usize
                + bits.read_bits(LZMS_EXTRA_LENGTH_BITS[len_slot] as u32) as usize;

            let written = out.len() - start_out;
            if raw_dist + span > written {
                return Err(BeagleError::WimError(format!(
                    "LZMS delta match offset ({raw_dist} + {span}) out of bounds ({written})"
                )));
            }
            if out.len() + match_len > target_out {
                return Err(BeagleError::WimError(
                    "LZMS delta match length exceeds chunk size".into(),
                ));
            }
            for _ in 0..match_len {
                let cur = out.len();
                let b = out[cur - span]
                    .wrapping_add(out[cur - raw_dist])
                    .wrapping_sub(out[cur - raw_dist - span]);
                out.push(b);
            }
        }
    }

    lzms_x86_undo_filter(&mut out[start_out..]);
    Ok(())
}

/// Reverses the MS-WIM LZMS x86/x86_64 relative jump/call filter (`E8`, `E9`, `0F 80..8F`).
fn lzms_x86_undo_filter(chunk: &mut [u8]) {
    if chunk.len() < 16 {
        return;
    }
    let limit = chunk.len() - 16;
    let mut last_target = [0i32; 16];
    let mut last_offset = [0i32; 16];
    let mut i = 0usize;

    while i < limit {
        let mut target_off = 0usize;
        if chunk[i] == 0xE8 || chunk[i] == 0xE9 {
            target_off = i + 1;
        } else if chunk[i] == 0x0F && (chunk[i + 1] & 0xF0) == 0x80 {
            target_off = i + 2;
        }

        if target_off != 0 {
            let raw = le_i32(chunk, target_off);
            // Only translate addresses within the chunk's virtual address window
            if raw >= 0 && (raw as usize) < chunk.len() {
                let rel = raw.wrapping_sub(i as i32);
                let slot = ((raw >> 2) as usize) & 0x0F;
                let _ = (last_target[slot], last_offset[slot]);
                last_target[slot] = raw;
                last_offset[slot] = i as i32;
                chunk[target_off..target_off + 4].copy_from_slice(&rel.to_le_bytes());
                i = target_off + 4;
                continue;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::wim::ResHdrShort;
    use std::io::Cursor;

    #[test]
    fn wim_resource_rejects_oversized_corrupt_header_without_oom() {
        let mut src = Cursor::new(vec![0u8; 64]);
        let bad_entry = WimLookupEntry {
            hdr: ResHdrShort {
                size_in_wim: u64::MAX / 2,
                flags: RESHDR_FLAG_COMPRESSED,
                offset: 0,
                original_size: u64::MAX / 2,
            },
            part_number: 1,
            ref_count: 1,
            hash: [0u8; 20],
        };
        let err =
            read_wim_resource(&mut src, &bad_entry, 32768, WimCompression::Lzx, &[]).unwrap_err();
        assert!(
            err.to_string().contains("exceeds safe in-memory limit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn solid_wim_rejects_corrupt_chunk_table_exceeding_container() {
        // Construct a bogus solid header claiming 100 GiB uncompressed with 64-byte chunks
        let mut container_bytes = vec![0u8; 64];
        container_bytes[0..8].copy_from_slice(&(100u64 * 1024 * 1024 * 1024).to_le_bytes());
        container_bytes[8..12].copy_from_slice(&64u32.to_le_bytes());
        container_bytes[12..16].copy_from_slice(&3u32.to_le_bytes()); // LZMS

        let container = WimLookupEntry {
            hdr: ResHdrShort {
                size_in_wim: container_bytes.len() as u64,
                flags: RESHDR_FLAG_SOLID | RESHDR_FLAG_COMPRESSED,
                offset: 0,
                original_size: 100u64 * 1024 * 1024 * 1024,
            },
            part_number: 1,
            ref_count: 1,
            hash: [0u8; 20],
        };
        let sub_entry = WimLookupEntry {
            hdr: ResHdrShort {
                size_in_wim: 1024,
                flags: RESHDR_FLAG_SOLID,
                offset: 0,
                original_size: 1024,
            },
            part_number: 1,
            ref_count: 1,
            hash: [0u8; 20],
        };
        let mut src = Cursor::new(container_bytes);
        let err = read_solid_sub_resource(&mut src, &sub_entry, &[container]).unwrap_err();
        assert!(
            err.to_string().contains("chunk count")
                || err.to_string().contains("exceeds container"),
            "unexpected error: {err}"
        );
    }
}
