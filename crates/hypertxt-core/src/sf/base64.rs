//! Base64 (RFC 4648 §4) as Byte Sequences use it (RFC 9651 §4.1.8,
//! §4.2.7).

use alloc::string::String;
use alloc::vec::Vec;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `bytes` with padding and zero pad bits, appending to `out`.
pub(super) fn encode_into(out: &mut String, bytes: &[u8]) {
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let index = (n >> (18 - 6 * i)) & 0x3f;
                out.push(char::from(ALPHABET[index as usize]));
            } else {
                out.push('=');
            }
        }
    }
}

/// The value of a base64 alphabet character.
fn value(b: u8) -> Option<u32> {
    let v = match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// Decodes base64 as RFC 9651 §4.2.7 asks: characters outside the alphabet
/// and `=` anywhere but at the end fail, while missing or extra padding and
/// non-zero pad bits are accepted. The error is the offset of the first
/// offending character.
pub(super) fn decode_lenient(input: &[u8]) -> Result<Vec<u8>, usize> {
    let data_len = input.len() - input.iter().rev().take_while(|&&b| b == b'=').count();
    let data = &input[..data_len];
    if data.len() % 4 == 1 {
        return Err(data.len() - 1);
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 2);
    for (c, chunk) in data.chunks(4).enumerate() {
        let mut n = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            n |= value(b).ok_or(c * 4 + i)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Ok(out)
}
