//! Integer and string literal representations (RFC 7541 §5).

use super::{DecodeError, huffman};

/// The largest integer the decoder accepts. Every integer HPACK carries is
/// an index, a length or a table size, all bounded far below it.
const MAX_INT: u64 = u32::MAX as u64;

/// At most this many continuation octets follow the prefix: enough for
/// `MAX_INT`, and a bound on leading zero groups.
const MAX_CONTINUATION: usize = 5;

/// Decodes an integer with an `n`-bit prefix (1 to 8) from the front of
/// `buf`. Returns the value and the number of octets read.
pub(super) fn decode_int(buf: &[u8], n: u8) -> Result<(usize, usize), DecodeError> {
    let (&first, rest) = buf.split_first().ok_or(DecodeError::Truncated)?;
    let mask = u8::MAX >> (8 - n);
    let prefix = first & mask;
    if prefix < mask {
        return Ok((usize::from(prefix), 1));
    }
    let mut value = u64::from(mask);
    for (i, &b) in rest.iter().enumerate() {
        if i >= MAX_CONTINUATION {
            return Err(DecodeError::IntegerOverflow);
        }
        value += u64::from(b & 0x7f) << (7 * i);
        if value > MAX_INT {
            return Err(DecodeError::IntegerOverflow);
        }
        if b & 0x80 == 0 {
            let value = usize::try_from(value).map_err(|_| DecodeError::IntegerOverflow)?;
            return Ok((value, i + 2));
        }
    }
    Err(DecodeError::Truncated)
}

/// Appends an integer with an `n`-bit prefix (1 to 8); `flags` holds the
/// bits above the prefix of the first octet.
pub(super) fn encode_int(out: &mut Vec<u8>, flags: u8, n: u8, value: usize) {
    let mask = u8::MAX >> (8 - n);
    if value < usize::from(mask) {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask);
    let mut rest = value - usize::from(mask);
    while rest >= 0x80 {
        out.push((rest & 0x7f) as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Decodes a string literal from the front of `buf` into `out` (cleared
/// first). Returns the number of octets read.
pub(super) fn decode_string(buf: &[u8], out: &mut Vec<u8>) -> Result<usize, DecodeError> {
    let huffman = buf.first().is_some_and(|&b| b & 0x80 != 0);
    let (len, n) = decode_int(buf, 7)?;
    let end = n.checked_add(len).ok_or(DecodeError::Truncated)?;
    let data = buf.get(n..end).ok_or(DecodeError::Truncated)?;
    out.clear();
    if huffman {
        huffman::decode(data, out)?;
    } else {
        out.extend_from_slice(data);
    }
    Ok(end)
}

/// Appends a string literal, Huffman-encoded if that is shorter.
pub(super) fn encode_string(out: &mut Vec<u8>, data: &[u8]) {
    let huffman_len = huffman::encoded_len(data);
    if huffman_len < data.len() {
        encode_int(out, 0x80, 7, huffman_len);
        huffman::encode(data, out);
    } else {
        encode_int(out, 0, 7, data.len());
        out.extend_from_slice(data);
    }
}
