use super::lzx::HuffmanTable;
use crate::io_util::le_i32;
use crate::{BeagleError, Result};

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
