use super::wim::{
    RESHDR_DISK_SIZE, RESHDR_FLAG_FREE, RESHDR_FLAG_METADATA, WimHeader, WimLookupEntry,
};
use crate::{BeagleError, Result};
use std::io::{Read, Seek, SeekFrom};

const FLAG_HEADER_COMPRESS_XPRESS: u32 = 0x0002_0000;
const FLAG_HEADER_COMPRESS_LZX: u32 = 0x0004_0000;
const RESHDR_FLAG_COMPRESSED: u8 = 0x04;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Extracts a single file by path (e.g., `"Windows/Boot/EFI/bootmgfw.efi"`, case-insensitive)
/// from a WIM image (`image_index` is 1-based, e.g. `1`) in pure Rust.
///
/// Supports uncompressed and LZX-compressed (32 KiB chunk) WIM 1.13 archives (Windows Vista/7/8/10/11).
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

    let is_lzx = (hdr.flags & FLAG_HEADER_COMPRESS_LZX) != 0;
    let is_xpress = (hdr.flags & FLAG_HEADER_COMPRESS_XPRESS) != 0;
    let chunk_size = if hdr.compression_size == 0 {
        32768
    } else {
        hdr.compression_size as usize
    };

    // 2. Parse Lookup Table
    let table_len = hdr.offset_table.size_in_wim as usize;
    if !table_len.is_multiple_of(RESHDR_DISK_SIZE) {
        return Err(BeagleError::WimError("corrupt WIM lookup table size".into()));
    }
    let mut table_buf = vec![0u8; table_len];
    source.seek(SeekFrom::Start(hdr.offset_table.offset))?;
    source.read_exact(&mut table_buf)?;

    let mut metadata_entries = Vec::new();
    let mut data_entries = Vec::new();
    for chunk in table_buf.as_chunks::<RESHDR_DISK_SIZE>().0 {
        let entry = WimLookupEntry::parse(chunk);
        if (entry.hdr.flags & RESHDR_FLAG_FREE) != 0 {
            continue;
        }
        if (entry.hdr.flags & RESHDR_FLAG_METADATA) != 0 {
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
    let meta_bytes = read_wim_resource(source, meta_entry, chunk_size, is_lzx, is_xpress)?;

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

    read_wim_resource(source, file_entry, chunk_size, is_lzx, is_xpress)
}

fn read_wim_resource<R: Read + Seek>(
    source: &mut R,
    entry: &WimLookupEntry,
    chunk_size: usize,
    is_lzx: bool,
    is_xpress: bool,
) -> Result<Vec<u8>> {
    let raw_size = entry.hdr.size_in_wim as usize;
    let orig_size = entry.hdr.original_size as usize;

    source.seek(SeekFrom::Start(entry.hdr.offset))?;
    let mut raw = vec![0u8; raw_size];
    source.read_exact(&mut raw)?;

    if (entry.hdr.flags & RESHDR_FLAG_COMPRESSED) == 0 {
        return Ok(raw);
    }
    if orig_size == 0 {
        return Ok(Vec::new());
    }
    if !is_lzx {
        let kind = if is_xpress { "XPRESS" } else { "unknown" };
        return Err(BeagleError::WimError(format!(
            "WIM resource uses {kind} compression; only LZX/uncompressed extraction is currently supported"
        )));
    }

    let num_chunks = orig_size.div_ceil(chunk_size);
    let offset_entry_size = if orig_size > u32::MAX as usize { 8 } else { 4 };
    let table_bytes = num_chunks.saturating_sub(1) * offset_entry_size;
    if table_bytes > raw.len() {
        return Err(BeagleError::WimError("truncated WIM chunk offset table".into()));
    }

    let mut chunk_ends = Vec::with_capacity(num_chunks);
    for i in 0..num_chunks.saturating_sub(1) {
        let pos = i * offset_entry_size;
        let end = if offset_entry_size == 4 {
            u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize
        } else {
            u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()) as usize
        };
        chunk_ends.push(end);
    }
    let data = &raw[table_bytes..];
    chunk_ends.push(data.len());

    let mut out = Vec::with_capacity(orig_size);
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

        if comp_chunk.len() == expected_len {
            out.extend_from_slice(comp_chunk);
        } else {
            let chunk_start_out = out.len();
            lzx_decompress_wim_chunk(comp_chunk, expected_len, &mut out)?;
            lzx_wim_undo_e8(&mut out[chunk_start_out..]);
        }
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
    let root_subdir = u64::from_le_bytes(meta[root_off + 16..root_off + 24].try_into().ok()?) as usize;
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
                let w = u16::from_le_bytes([self.data[self.byte_pos], self.data[self.byte_pos + 1]]);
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
            return Err(BeagleError::WimError("LZX uncompressed alignment underflow".into()));
        }
        self.byte_pos -= rewind_bytes;
        self.bit_buf = 0;
        self.bits_left = 0;
        Ok(())
    }

    fn read_raw_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.byte_pos + n > self.data.len() {
            return Err(BeagleError::WimError("LZX uncompressed block truncated".into()));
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

fn lzx_decompress_wim_chunk(
    comp: &[u8],
    expected_len: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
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
                read_lzx_lengths(&mut bits, &mut main_lens[LZX_NUM_CHARS..LZX_MAIN_TREE_ELEMENTS])?;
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
                r0 = u32::from_le_bytes(r_bytes[0..4].try_into().unwrap());
                r1 = u32::from_le_bytes(r_bytes[4..8].try_into().unwrap());
                r2 = u32::from_le_bytes(r_bytes[8..12].try_into().unwrap());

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
            let abs_val = i32::from_le_bytes(chunk[i + 1..i + 5].try_into().unwrap());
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
