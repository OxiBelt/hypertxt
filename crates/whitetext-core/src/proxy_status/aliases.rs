//! The `next-hop-aliases` parameter (RFC 9532).

use alloc::string::String;
use alloc::vec::Vec;

use super::InvalidProxyStatus;
use crate::uri::percent;

/// Encodes DNS names, in their presentation format (a `.` inside a label
/// escaped as `\.`, a `\` as `\\`), as a `next-hop-aliases` value: each
/// name percent-encoded outside the URI unreserved characters, names
/// separated by `,` (RFC 9532 §2.1). No names make the empty string, which
/// says that no CNAME records were encountered (§2).
pub(crate) fn encode<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<String, InvalidProxyStatus> {
    let mut out = String::new();
    for (i, name) in names.into_iter().enumerate() {
        if name.is_empty() || !escapes_are_valid(name.as_bytes()) {
            return Err(InvalidProxyStatus);
        }
        if i > 0 {
            out.push(',');
        }
        percent::encode_to(name.as_bytes(), &percent::NON_UNRESERVED, &mut out);
    }
    Ok(out)
}

/// Decodes a `next-hop-aliases` value into DNS names in their
/// presentation format, in the order the proxy received them. A name that
/// is empty, does not decode to UTF-8 or holds a `\` that escapes neither
/// `.` nor `\` (§2.1) is an error.
pub(crate) fn decode(value: &str) -> Result<Vec<String>, InvalidProxyStatus> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|part| {
            let bytes = percent::decode(part.as_bytes()).map_err(|_| InvalidProxyStatus)?;
            if bytes.is_empty() || !escapes_are_valid(&bytes) {
                return Err(InvalidProxyStatus);
            }
            String::from_utf8(bytes).map_err(|_| InvalidProxyStatus)
        })
        .collect()
}

/// Whether every `\` in `name` escapes a `.` or a `\` (§2.1).
fn escapes_are_valid(name: &[u8]) -> bool {
    let mut bytes = name.iter();
    while let Some(&b) = bytes.next() {
        if b == b'\\' && !matches!(bytes.next(), Some(b'.' | b'\\')) {
            return false;
        }
    }
    true
}
