//! Variable-length integers (RFC 9000 §16), the encoding of capsule types
//! and lengths (RFC 9297 §3.2) and of the context IDs of HTTP Datagrams.

use alloc::vec::Vec;

/// The largest value a variable-length integer holds: 2^62 - 1.
pub const MAX: u64 = (1 << 62) - 1;

/// Decodes the variable-length integer at the start of `bytes`: the value
/// and how many bytes it took, or `None` if `bytes` ends before it does.
/// Encodings longer than needed are valid (RFC 9000 §16).
pub fn decode(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let len = 1usize << (first >> 6);
    let encoded = bytes.get(..len)?;
    let value = encoded[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |n, &b| (n << 8) | u64::from(b));
    Some((value, len))
}

/// The number of bytes of the shortest encoding of `value`, or `None` if
/// it is above [`MAX`].
pub const fn encoded_len(value: u64) -> Option<usize> {
    match value {
        0..=0x3f => Some(1),
        0x40..=0x3fff => Some(2),
        0x4000..=0x3fff_ffff => Some(4),
        0x4000_0000..=MAX => Some(8),
        _ => None,
    }
}

/// Appends the shortest encoding of `value` to `out`; `false`, appending
/// nothing, if it is above [`MAX`].
pub fn encode(value: u64, out: &mut Vec<u8>) -> bool {
    let Some(len) = encoded_len(value) else {
        return false;
    };
    let prefix: u64 = match len {
        1 => 0,
        2 => 0x40 << 8,
        4 => 0x80 << 24,
        _ => 0xc0 << 56,
    };
    let bytes = (value | prefix).to_be_bytes();
    out.extend_from_slice(&bytes[8 - len..]);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_9000_examples() {
        // RFC 9000 Appendix A.1.
        for (bytes, value) in [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c][..],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            // A two-byte encoding of 37.
            (&[0x40, 0x25], 37),
        ] {
            assert_eq!(decode(bytes), Some((value, bytes.len())));
        }
        let mut out = Vec::new();
        assert!(encode(151_288_809_941_952_652, &mut out));
        assert_eq!(out, [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]);
    }

    #[test]
    fn round_trips_and_limits() {
        for value in [0, 0x3f, 0x40, 0x3fff, 0x4000, 0x3fff_ffff, 0x4000_0000, MAX] {
            let mut out = Vec::new();
            assert!(encode(value, &mut out));
            assert_eq!(out.len(), encoded_len(value).unwrap());
            assert_eq!(decode(&out), Some((value, out.len())));
            // Truncated.
            assert_eq!(decode(&out[..out.len() - 1]), None);
        }
        let mut out = Vec::new();
        assert!(!encode(MAX + 1, &mut out));
        assert!(out.is_empty());
        assert_eq!(encoded_len(u64::MAX), None);
        assert_eq!(decode(&[]), None);
    }
}
