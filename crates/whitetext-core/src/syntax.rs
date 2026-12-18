//! Field value syntax shared by the extension modules (RFC 9110 §5.6):
//! optional whitespace, lists, quoted strings and parameters.

#[cfg(any(feature = "patch", feature = "delta", feature = "tcn"))]
use alloc::vec::Vec;

#[cfg(any(feature = "patch", feature = "tcn", feature = "resumable-upload"))]
use crate::token::{is_tchar, is_token};

/// `bytes` without optional whitespace (spaces and tabs, RFC 9110
/// §5.6.3) around it.
pub(crate) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// Reads an optional `parameter` (`token "=" ( token / quoted-string )`)
/// at the start of `bytes` and returns what follows.
#[cfg(any(feature = "patch", feature = "tcn", feature = "resumable-upload"))]
pub(crate) fn parameter(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.is_empty() || bytes[0] == b';' {
        return Some(bytes);
    }
    let name_end = bytes.iter().position(|&b| !is_tchar(b))?;
    if name_end == 0 || bytes[name_end] != b'=' {
        return None;
    }
    let value = &bytes[name_end + 1..];
    if value.first() == Some(&b'"') {
        let end = quoted_end(value)?;
        return Some(&value[end..]);
    }
    let end = value
        .iter()
        .position(|&b| !is_tchar(b))
        .unwrap_or(value.len());
    (end > 0).then(|| &value[end..])
}

/// The length of the `quoted-string` at the start of `bytes`.
pub(crate) fn quoted_end(bytes: &[u8]) -> Option<usize> {
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some(i + 1),
            b'\\' => {
                let next = *bytes.get(i + 1)?;
                if !(next == b'\t' || next == b' ' || next.is_ascii_graphic()) {
                    return None;
                }
                i += 2;
            }
            b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e => i += 1,
            _ => return None,
        }
    }
    None
}

/// Splits a list at the commas outside quoted strings; `None` for an
/// unterminated quoted string.
#[cfg(any(feature = "patch", feature = "delta", feature = "tcn"))]
pub(crate) fn split_list(value: &[u8]) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b',' => {
                items.push(&value[start..i]);
                start = i + 1;
                i += 1;
            }
            b'"' => i += quoted_end(&value[i..])?,
            _ => i += 1,
        }
    }
    items.push(&value[start..]);
    Some(items)
}

/// The weight of a `qvalue` (RFC 9110 §12.4.2) in thousandths: `0` to
/// `1`, with at most three decimals.
#[cfg(any(feature = "delta", feature = "tcn"))]
pub(crate) fn qvalue(bytes: &[u8]) -> Option<u16> {
    let (whole, fraction) = match bytes.iter().position(|&b| b == b'.') {
        Some(dot) => (&bytes[..dot], &bytes[dot + 1..]),
        None => (bytes, &b""[..]),
    };
    if fraction.len() > 3 || !fraction.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut thousandths: u16 = 0;
    for i in 0..3 {
        let digit = fraction.get(i).map_or(0, |d| u16::from(d - b'0'));
        thousandths = thousandths * 10 + digit;
    }
    match whole {
        b"0" => Some(thousandths),
        b"1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

/// Writes a weight in thousandths as a `qvalue`.
#[cfg(any(feature = "delta", feature = "tcn"))]
pub(crate) fn write_qvalue(thousandths: u16, out: &mut alloc::string::String) {
    match thousandths {
        0 => out.push('0'),
        1000.. => out.push('1'),
        _ => {
            out.push_str("0.");
            let digits = alloc::format!("{thousandths:03}");
            out.push_str(digits.trim_end_matches('0'));
        }
    }
}

/// Whether `bytes` is an `entity-tag` (RFC 9110 §8.8.3), without
/// obs-text.
#[cfg(any(feature = "delta", feature = "tcn"))]
pub(crate) fn is_entity_tag(bytes: &[u8]) -> bool {
    let opaque = bytes.strip_prefix(b"W/").unwrap_or(bytes);
    opaque.len() >= 2
        && opaque[0] == b'"'
        && opaque[opaque.len() - 1] == b'"'
        && opaque[1..opaque.len() - 1]
            .iter()
            .all(|&b| b == 0x21 || (0x23..=0x7e).contains(&b))
}

/// Splits a list of entity tags at the commas outside them; an entity
/// tag has no escapes, so a `\\` in one is an ordinary character (RFC
/// 9110 §8.8.3). `None` for an unterminated tag.
#[cfg(feature = "delta")]
pub(crate) fn split_entity_tags(value: &[u8]) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b',' => {
                items.push(&value[start..i]);
                start = i + 1;
            }
            b'"' => {
                i += 1 + value[i + 1..].iter().position(|&b| b == b'"')?;
            }
            _ => {}
        }
        i += 1;
    }
    items.push(&value[start..]);
    Some(items)
}

/// The type and subtype of a `media-type`, in lowercase, if `bytes` is
/// one (RFC 9110 §8.3.1), with optional whitespace around it. Quoted
/// strings with obs-text (bytes over 0x7F), which RFC 9110 keeps only
/// for old senders, are refused.
#[cfg(any(feature = "patch", feature = "tcn", feature = "resumable-upload"))]
pub(crate) fn media_type_essence(bytes: &[u8]) -> Option<alloc::string::String> {
    let bytes = trim_ows(bytes);
    let end = bytes.iter().position(|&b| b == b';').unwrap_or(bytes.len());
    let (head, mut rest) = bytes.split_at(end);
    let head = trim_ows(head);
    let slash = head.iter().position(|&b| b == b'/')?;
    let (kind, subtype) = (&head[..slash], &head[slash + 1..]);
    if !is_token(kind) || !is_token(subtype) {
        return None;
    }
    // Parameters: `*( OWS ";" OWS [ parameter ] )`.
    while let Some(after) = rest.strip_prefix(b";") {
        rest = trim_ows(parameter(trim_ows(after))?);
    }
    if !rest.is_empty() {
        return None;
    }
    let mut out = alloc::string::String::with_capacity(head.len());
    out.push_str(core::str::from_utf8(kind).ok()?);
    out.push('/');
    out.push_str(core::str::from_utf8(subtype).ok()?);
    out.make_ascii_lowercase();
    Some(out)
}
