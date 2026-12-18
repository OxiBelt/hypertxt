//! The fields of the upload state (§4.1.1, §4.2.1, §4.3.1) and the draft
//! interop version (Appendix B).

use crate::sf::{BareItem, Item};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// The interop version of draft-ietf-httpbis-resumable-upload-16
/// (Appendix B), sent in `Upload-Draft-Interop-Version`.
pub const INTEROP_VERSION: i64 = 11;

/// The bare item of an Item field sent in one or more lines, `None` when
/// the field is absent or does not parse (RFC 9651 §4.2). Parameters are
/// ignored.
fn item(headers: &HeaderMap, name: HeaderName) -> Option<BareItem> {
    let mut lines = headers.get_all(name).peekable();
    lines.peek()?;
    Item::parse_lines(lines).ok().map(|item| item.bare_item)
}

/// A non-negative Integer field, `None` when absent or to be ignored.
fn non_negative(headers: &HeaderMap, name: HeaderName) -> Option<u64> {
    item(headers, name)?
        .as_integer()
        .and_then(|n| u64::try_from(n).ok())
}

/// The value of a non-negative Integer field. Values above the largest
/// Structured Field Integer cannot be sent and are written as that maximum;
/// no upload reaches it (it is about 999 TB).
fn integer_value(n: u64) -> HeaderValue {
    let n = n.min(crate::sf::MAX_INTEGER as u64);
    // Digits are always a valid field value.
    HeaderValue::from_bytes(alloc::format!("{n}").as_bytes())
        .unwrap_or(HeaderValue::from_static("0"))
}

/// `Upload-Offset` (§4.1.1): `None` when absent or when its value is not a
/// non-negative Integer, which makes the recipient ignore the field.
pub fn upload_offset(headers: &HeaderMap) -> Option<u64> {
    non_negative(headers, HeaderName::UPLOAD_OFFSET)
}

/// `Upload-Complete` (§4.2.1): `None` when absent or not a Boolean.
pub fn upload_complete(headers: &HeaderMap) -> Option<bool> {
    item(headers, HeaderName::UPLOAD_COMPLETE)?.as_boolean()
}

/// `Upload-Length` (§4.3.1): `None` when absent or not a non-negative
/// Integer.
pub fn upload_length(headers: &HeaderMap) -> Option<u64> {
    non_negative(headers, HeaderName::UPLOAD_LENGTH)
}

/// `Upload-Draft-Interop-Version` (Appendix B): `None` when absent or not
/// an Integer.
pub fn interop_version(headers: &HeaderMap) -> Option<i64> {
    item(headers, HeaderName::UPLOAD_DRAFT_INTEROP_VERSION)?.as_integer()
}

/// Whether `headers` carry this draft's interop version
/// ([`INTEROP_VERSION`]): a server sends 104 (Upload Resumption Supported)
/// only to such requests, and a client ignores 104 responses without it
/// (Appendix B).
pub fn has_interop_version(headers: &HeaderMap) -> bool {
    interop_version(headers) == Some(INTEROP_VERSION)
}

/// Sets `Upload-Offset`, replacing any.
pub fn set_upload_offset(headers: &mut HeaderMap, offset: u64) {
    headers.insert(HeaderName::UPLOAD_OFFSET, integer_value(offset));
}

/// Sets `Upload-Complete`, replacing any.
pub fn set_upload_complete(headers: &mut HeaderMap, complete: bool) {
    let value = if complete { "?1" } else { "?0" };
    headers.insert(HeaderName::UPLOAD_COMPLETE, HeaderValue::from_static(value));
}

/// Sets `Upload-Length`, replacing any.
pub fn set_upload_length(headers: &mut HeaderMap, length: u64) {
    headers.insert(HeaderName::UPLOAD_LENGTH, integer_value(length));
}

/// Sets `Upload-Draft-Interop-Version` to [`INTEROP_VERSION`], replacing
/// any.
pub fn set_interop_version(headers: &mut HeaderMap) {
    headers.insert(
        HeaderName::UPLOAD_DRAFT_INTEROP_VERSION,
        integer_value(INTEROP_VERSION as u64),
    );
}
