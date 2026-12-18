//! The `application/x-www-form-urlencoded` format of the WHATWG URL
//! Standard, as far as No-Vary-Search needs it: its parser, percent-decoding
//! and its serializer.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// The name-value pairs of a query (WHATWG URL, "application/
/// x-www-form-urlencoded parser"), given the query's bytes: split on `&`,
/// empty sequences skipped, each split at its first `=` (a missing value
/// is empty), `+` replaced by a space, then percent-decoded and decoded as
/// UTF-8 with U+FFFD for invalid sequences.
pub(crate) fn parse(input: &[u8]) -> Vec<(String, String)> {
    input
        .split(|&b| b == b'&')
        .filter(|sequence| !sequence.is_empty())
        .map(|sequence| {
            let (name, value) = match sequence.iter().position(|&b| b == b'=') {
                Some(at) => (&sequence[..at], &sequence[at + 1..]),
                None => (sequence, &[][..]),
            };
            (decode_component(name), decode_component(value))
        })
        .collect()
}

/// `+` replaced by a space, percent-decoded, decoded as UTF-8 without BOM
/// with U+FFFD for invalid sequences: the decoding of a name or value of
/// the parser, and of a key of No-Vary-Search ("parse a key", §5.3).
pub(crate) fn decode_component(bytes: &[u8]) -> String {
    let plus: Vec<u8> = bytes
        .iter()
        .map(|&b| if b == b'+' { b' ' } else { b })
        .collect();
    let decoded = percent_decode(&plus);
    // `from_utf8_lossy` replaces maximal invalid subparts, as the WHATWG
    // Encoding Standard does; "without BOM" keeps a leading U+FEFF.
    String::from_utf8_lossy(&decoded).into_owned()
}

/// Percent-decoding (WHATWG URL, "percent-decode"): `%` followed by two
/// hexadecimal digits is that byte; any other `%` stays.
fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let byte = input[i];
        if byte == b'%'
            && let (Some(high), Some(low)) = (
                input.get(i + 1).and_then(|&b| hex(b)),
                input.get(i + 2).and_then(|&b| hex(b)),
            )
        {
            out.push(high << 4 | low);
            i += 3;
            continue;
        }
        out.push(byte);
        i += 1;
    }
    out
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Orders strings by their UTF-16 code units (WHATWG Infra, "code unit
/// less than"), which differs from the order of their UTF-8 bytes for
/// characters above U+FFFF against those from U+E000 to U+FFFF.
pub(crate) fn cmp_code_units(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Serializes name-value pairs (WHATWG URL, "application/
/// x-www-form-urlencoded serializer"): each byte of their UTF-8 that is not
/// an ASCII alphanumeric or one of `*-._` is percent-encoded, a space as
/// `+`.
pub(crate) fn serialize(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (index, (name, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        encode_into(&mut out, name, true);
        out.push('=');
        encode_into(&mut out, value, true);
    }
    out
}

/// Percent-encodes `text` for a form: with `space_as_plus`, a space becomes
/// `+`; otherwise it is `%20`. Only ASCII alphanumerics and `*-._` stay.
pub(crate) fn encode_into(out: &mut String, text: &str, space_as_plus: bool) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &byte in text.as_bytes() {
        match byte {
            b' ' if space_as_plus => out.push('+'),
            b'*' | b'-' | b'.' | b'_' => out.push(char::from(byte)),
            _ if byte.is_ascii_alphanumeric() => out.push(char::from(byte)),
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(byte >> 4)]));
                out.push(char::from(HEX[usize::from(byte & 0xf)]));
            }
        }
    }
}
