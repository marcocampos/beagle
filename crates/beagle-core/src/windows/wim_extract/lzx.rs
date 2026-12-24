use crate::io_util::{le_i32, le_u32};
use crate::{BeagleError, Result};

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

pub(super) struct HuffmanTable {
    pub(super) max_bits: u32,
    /// Lookup entries `(symbol, bit_length)` indexed by `max_bits`-bit prefix.
    pub(super) table: Vec<(u16, u8)>,
}

impl HuffmanTable {
    pub(super) fn build(lengths: &[u8], max_bits: u32) -> Result<Self> {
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

pub(super) fn lzx_decompress_wim_chunk(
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
pub(super) fn lzx_wim_undo_e8(chunk: &mut [u8]) {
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
