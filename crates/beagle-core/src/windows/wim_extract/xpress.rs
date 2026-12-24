use super::lzx::HuffmanTable;
use crate::io_util::le_u32;
use crate::{BeagleError, Result};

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
