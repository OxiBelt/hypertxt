//! Huffman coding of string literals (RFC 7541 §5.2, Appendix B).

use super::DecodeError;
use super::huffman_table::{BY_LENGTH, CODES, SYMBOLS};

/// The code of EOS, whose most significant bits pad the last octet.
const EOS: u16 = 256;

/// The number of octets `input` takes once Huffman-encoded.
pub(super) fn encoded_len(input: &[u8]) -> usize {
    let bits: usize = input
        .iter()
        .map(|&b| usize::from(CODES[usize::from(b)].1))
        .sum();
    bits.div_ceil(8)
}

/// Appends the Huffman encoding of `input` to `out`, padded with the most
/// significant bits of EOS (all ones).
pub(super) fn encode(input: &[u8], out: &mut Vec<u8>) {
    out.reserve(encoded_len(input));
    // At most 7 pending bits plus one code of at most 30 bits.
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        let (code, len) = CODES[usize::from(b)];
        acc = (acc << len) | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        let pad = 8 - bits;
        out.push(((acc << pad) | ((1 << pad) - 1)) as u8);
    }
}

/// Appends the decoding of the Huffman-encoded `input` to `out`.
///
/// Fails on a code longer than any symbol's, on EOS inside the string, and
/// on padding longer than 7 bits or not made of ones (RFC 7541 §5.2).
pub(super) fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
    // Each symbol takes at least 5 bits.
    out.reserve(input.len().saturating_mul(8) / 5);
    let mut code: u32 = 0;
    let mut len: usize = 0;
    for &byte in input {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            len += 1;
            let Some(&(first, count, index)) = BY_LENGTH.get(len) else {
                return Err(DecodeError::InvalidHuffman);
            };
            // In a canonical code, the codes of one length are consecutive
            // and every prefix of a longer code sorts after them.
            let offset = code.wrapping_sub(first);
            if code >= first && offset < u32::from(count) {
                let pos = usize::from(index) + offset as usize;
                let symbol = SYMBOLS.get(pos).copied().unwrap_or(EOS);
                if symbol == EOS {
                    return Err(DecodeError::InvalidHuffman);
                }
                out.push(symbol as u8);
                code = 0;
                len = 0;
            }
        }
    }
    // What is left must be a prefix of EOS: at most 7 bits, all ones.
    if len > 7 || code != (1 << len) - 1 {
        return Err(DecodeError::InvalidHuffman);
    }
    Ok(())
}
