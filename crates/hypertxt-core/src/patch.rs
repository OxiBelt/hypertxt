//! `PATCH` (RFC 5789): the `Accept-Patch` field, through which a server
//! names the patch document formats it applies, and the 415 (Unsupported
//! Media Type) answer to a patch in another format.
//!
//! The method itself is [`Method::PATCH`](crate::Method::PATCH). It is
//! neither safe nor idempotent (RFC 5789 §2), so a client does not repeat
//! it on its own. A server answers a patch it cannot apply with the codes
//! of RFC 5789 §2.2: 400 (Bad Request) for a malformed document, 415 with
//! `Accept-Patch` for an unsupported format ([`AcceptPatch::unsupported`]),
//! 422 (Unprocessable Content) for a document it cannot apply, and 409
//! (Conflict) or 412 (Precondition Failed) for the resource's state.
//!
//! ```
//! use hypertxt_core::patch::AcceptPatch;
//!
//! let accept = AcceptPatch::parse(b"application/json-patch+json, text/x-diff; charset=utf-8")
//!     .unwrap();
//! assert!(accept.accepts(b"Application/JSON-Patch+JSON"));
//! assert!(!accept.accepts(b"application/merge-patch+json"));
//! let head = accept.unsupported();
//! assert_eq!(head.status.as_u16(), 415);
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::token::{is_tchar, is_token};
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

/// The `Accept-Patch` field (RFC 5789 §3.1): the media types of the patch
/// documents a resource accepts, in the server's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptPatch {
    /// Each media type as written, with its type and subtype in
    /// lowercase.
    types: Vec<(String, String)>,
}

/// An `Accept-Patch` value that is not a list of media types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAcceptPatch;

impl fmt::Display for InvalidAcceptPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Accept-Patch value")
    }
}

impl core::error::Error for InvalidAcceptPatch {}

impl AcceptPatch {
    /// The field for `media_types`, each a `media-type` of RFC 9110
    /// §8.3.1 such as `application/json-patch+json` (parameters allowed).
    pub fn new<'a>(
        media_types: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, InvalidAcceptPatch> {
        let mut types = Vec::new();
        for media_type in media_types {
            types.push(media(trim_ows(media_type.as_bytes()))?);
        }
        if types.is_empty() {
            return Err(InvalidAcceptPatch);
        }
        Ok(Self { types })
    }

    /// Parses a field value: one or more media types separated by commas
    /// (`1#media-type`); empty list elements are skipped (RFC 9110
    /// §5.6.1).
    pub fn parse(value: &[u8]) -> Result<Self, InvalidAcceptPatch> {
        let mut types = Vec::new();
        for item in split_list(value).ok_or(InvalidAcceptPatch)? {
            let item = trim_ows(item);
            if item.is_empty() {
                continue;
            }
            types.push(media(item)?);
        }
        if types.is_empty() {
            return Err(InvalidAcceptPatch);
        }
        Ok(Self { types })
    }

    /// The field from all `Accept-Patch` lines of `headers`, combined as
    /// one list; `Ok(None)` if there are none.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidAcceptPatch> {
        let mut types = Vec::new();
        for value in headers.get_all(HeaderName::ACCEPT_PATCH) {
            types.extend(Self::parse(value.as_bytes())?.types);
        }
        Ok((!types.is_empty()).then_some(Self { types }))
    }

    /// The media types, as written.
    pub fn media_types(&self) -> impl Iterator<Item = &str> {
        self.types.iter().map(|(text, _)| text.as_str())
    }

    /// Whether a patch document whose `Content-Type` is `content_type`
    /// has one of the listed types. Types and subtypes compare without
    /// regard to case; parameters are not compared, since their meaning
    /// depends on the type.
    pub fn accepts(&self, content_type: &[u8]) -> bool {
        let Some(wanted) = essence(trim_ows(content_type)) else {
            return false;
        };
        self.types.iter().any(|(_, listed)| *listed == wanted)
    }

    /// The field value.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut value = String::new();
        for (i, (media_type, _)) in self.types.iter().enumerate() {
            if i > 0 {
                value.push_str(", ");
            }
            value.push_str(media_type);
        }
        // Each type is a valid media type: visible ASCII, spaces and
        // tabs, which a field value holds.
        HeaderValue::from_vec(value.into_bytes())
            .unwrap_or_else(|_| unreachable!("media types are valid field values"))
    }

    /// The head of a 415 (Unsupported Media Type) answer to a patch
    /// document of another type, with this field (RFC 5789 §2.2).
    pub fn unsupported(&self) -> ResponseHead {
        let mut head = ResponseHead::new(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        head.headers
            .insert(HeaderName::ACCEPT_PATCH, self.to_header_value());
        head
    }
}

/// `bytes` without optional whitespace (spaces and tabs, RFC 9110
/// §5.6.3) around it.
fn trim_ows(bytes: &[u8]) -> &[u8] {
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

/// A listed media type: its text and its type and subtype.
fn media(bytes: &[u8]) -> Result<(String, String), InvalidAcceptPatch> {
    let essence = essence(bytes).ok_or(InvalidAcceptPatch)?;
    // A valid media type here is visible ASCII, spaces and tabs.
    let text = core::str::from_utf8(bytes).map_err(|_| InvalidAcceptPatch)?;
    Ok((String::from(text), essence))
}

/// The type and subtype of a `media-type`, in lowercase, if `bytes` is
/// one (RFC 9110 §8.3.1). Quoted strings with obs-text (bytes over 0x7F),
/// which RFC 9110 keeps only for old senders, are refused.
fn essence(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == b';').unwrap_or(bytes.len());
    let (head, mut rest) = bytes.split_at(end);
    let (kind, subtype) = trim_ows(head).split_at(head.iter().position(|&b| b == b'/')?);
    let subtype = &subtype[1..];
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
    let mut out = String::with_capacity(head.len());
    out.push_str(core::str::from_utf8(kind).ok()?);
    out.push('/');
    out.push_str(core::str::from_utf8(subtype).ok()?);
    out.make_ascii_lowercase();
    Some(out)
}

/// Reads an optional `parameter` (`token "=" ( token / quoted-string )`)
/// at the start of `bytes` and returns what follows.
fn parameter(bytes: &[u8]) -> Option<&[u8]> {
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
fn quoted_end(bytes: &[u8]) -> Option<usize> {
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
fn split_list(value: &[u8]) -> Option<Vec<&[u8]>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lists() {
        let accept = AcceptPatch::parse(
            b" application/example, text/x-diff ;charset=\"utf-8, or not\" ,, a/b;x=y;",
        )
        .unwrap();
        assert_eq!(
            accept.media_types().collect::<Vec<_>>(),
            [
                "application/example",
                "text/x-diff ;charset=\"utf-8, or not\"",
                "a/b;x=y;"
            ]
        );
        assert!(accept.accepts(b"TEXT/X-Diff; charset=latin1"));
        assert!(accept.accepts(b"a/b"));
        assert!(!accept.accepts(b"text/plain"));
        assert!(!accept.accepts(b"not a type"));
        assert_eq!(
            accept.to_header_value().as_bytes(),
            b"application/example, text/x-diff ;charset=\"utf-8, or not\", a/b;x=y;"
        );
        assert_eq!(
            AcceptPatch::parse(accept.to_header_value().as_bytes()),
            Ok(accept)
        );
    }

    #[test]
    fn refuses_what_is_not_a_media_type() {
        for bad in [
            &b""[..],
            b",",
            b"text",
            b"text/",
            b"/plain",
            b"text/pl ain",
            b"te xt/plain",
            b"text/plain; x",
            b"text/plain; x=",
            b"text/plain; =y",
            b"text/plain; x=\"open",
            b"text/plain; x=\"a\"b",
            b"text/plain; x=\"\\\x01\"",
            b"text/plain; x=a b",
            b"text/plain x=y",
            b"a/b/c",
            // Only spaces and tabs are whitespace in a field.
            b"a/b;\r\nx=y",
            b"a/b\n",
            b"a/b;\x0cx=y",
            b"\x0ba/b",
            // obs-text.
            b"a/b; x=\"\xc3\xa9\"",
            b"a/b; x=\"\xff\"",
        ] {
            assert_eq!(
                AcceptPatch::parse(bad),
                Err(InvalidAcceptPatch),
                "{:?}",
                core::str::from_utf8(bad)
            );
        }
        assert_eq!(AcceptPatch::new([]), Err(InvalidAcceptPatch));
        assert_eq!(AcceptPatch::new(["x"]), Err(InvalidAcceptPatch));
        assert_eq!(AcceptPatch::new(["a/b\n"]), Err(InvalidAcceptPatch));
        assert_eq!(AcceptPatch::new(["a/b;\nx=y"]), Err(InvalidAcceptPatch));
        let quoted = AcceptPatch::new([" a/b; q=\"x;y, \\\"z\\\"\"\t"]).unwrap();
        assert_eq!(
            quoted.media_types().next(),
            Some("a/b; q=\"x;y, \\\"z\\\"\"")
        );
        assert!(quoted.accepts(b"\tA/B "));
        assert!(!quoted.accepts(b"a/b\r\n"));
    }

    #[test]
    fn answers_unsupported_types() {
        let accept = AcceptPatch::new(["application/json-patch+json"]).unwrap();
        let mut headers = HeaderMap::new();
        headers.append(HeaderName::ACCEPT_PATCH, accept.to_header_value());
        headers.append(
            HeaderName::ACCEPT_PATCH,
            HeaderValue::from_static("application/merge-patch+json"),
        );
        let both = AcceptPatch::from_headers(&headers).unwrap().unwrap();
        assert_eq!(both.media_types().count(), 2);
        assert_eq!(AcceptPatch::from_headers(&HeaderMap::new()), Ok(None));
        let head = accept.unsupported();
        assert_eq!(head.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            head.headers
                .get(HeaderName::ACCEPT_PATCH)
                .unwrap()
                .as_bytes(),
            b"application/json-patch+json"
        );
    }
}
