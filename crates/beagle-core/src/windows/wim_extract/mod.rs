use super::wim::{
    RESHDR_DISK_SIZE, RESHDR_FLAG_FREE, RESHDR_FLAG_METADATA, WimHeader, WimLookupEntry,
};
mod lzms;
mod lzx;
mod xpress;

pub use lzms::lzms_decompress_chunk;
pub use xpress::xpress_decompress_chunk;

use crate::io_util::{le_u32, le_u64};
use crate::{BeagleError, Result};
use lzx::{lzx_decompress_wim_chunk, lzx_wim_undo_e8};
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
