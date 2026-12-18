//! The header fields of RFC 6638 §8: `Schedule-Reply`, `Schedule-Tag`
//! and `If-Schedule-Tag-Match`, named by
//! [`HeaderName::SCHEDULE_REPLY`](crate::HeaderName::SCHEDULE_REPLY),
//! [`HeaderName::SCHEDULE_TAG`](crate::HeaderName::SCHEDULE_TAG) and
//! [`HeaderName::IF_SCHEDULE_TAG_MATCH`](crate::HeaderName::IF_SCHEDULE_TAG_MATCH).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::StatusCode;
use crate::webdav::InvalidValue;

/// Whether `byte` may appear in a schedule tag: an `etagc` (RFC 9110
/// §8.8.3), a visible character other than `"`, or `obs-text`.
const fn is_tag_char(byte: u8) -> bool {
    byte == 0x21 || (byte >= 0x23 && byte != 0x7f)
}

/// A schedule tag, the value of `Schedule-Tag` and of the
/// `CALDAV:schedule-tag` property (RFC 6638 §3.2.10, §8.2, §9.3): an
/// `opaque-tag` between double quotes.
///
/// RFC 6638 takes `opaque-tag` from RFC 2616, a `quoted-string`; as for
/// entity tags (RFC 9110 §8.8.3), its characters are read here as the
/// `etagc` of RFC 9110, without backslash escapes, and there is no weak
/// form. Two tags match when their opaque tags are equal octet by octet.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScheduleTag(Box<str>);

impl ScheduleTag {
    /// A tag of `tag` (without quotes), if every character of it may be
    /// in one; servers make them, for example from a counter or a UUID.
    pub fn new(tag: &str) -> Result<Self, InvalidValue> {
        if tag.bytes().all(is_tag_char) {
            Ok(Self(tag.into()))
        } else {
            Err(InvalidValue)
        }
    }

    /// Parses a tag between double quotes, with optional whitespace
    /// around it, such as `"12ab34-cd56ef"`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidValue> {
        let bytes = bytes.trim_ascii();
        let inner = bytes
            .strip_prefix(b"\"")
            .and_then(|b| b.strip_suffix(b"\""))
            .ok_or(InvalidValue)?;
        let text = core::str::from_utf8(inner).map_err(|_| InvalidValue)?;
        Self::new(text)
    }

    /// The opaque tag, without quotes.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScheduleTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{}\"", self.0)
    }
}

impl fmt::Debug for ScheduleTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Parses a `Schedule-Reply` field value (RFC 6638 §8.1): `T` is true,
/// `F` false; the letters are compared without regard to case, as for
/// `Overwrite`. Without the field, a server replies (true).
pub fn parse_schedule_reply(value: &[u8]) -> Result<bool, InvalidValue> {
    crate::webdav::parse_overwrite(value)
}

/// The `Schedule-Reply` field value for `reply`.
pub const fn schedule_reply_value(reply: bool) -> &'static str {
    crate::webdav::overwrite_value(reply)
}

/// Parses an `If-Schedule-Tag-Match` field value (RFC 6638 §8.3).
///
/// The grammar of RFC 6638 holds one tag; a comma-separated list, which
/// a message that repeats the field makes (RFC 9110 §5.3), is read too,
/// and matches when one of its tags does. Empty list elements are
/// skipped; an empty list is invalid.
pub fn parse_if_schedule_tag_match(value: &[u8]) -> Result<Vec<ScheduleTag>, InvalidValue> {
    let mut tags = Vec::new();
    let mut rest = value;
    loop {
        rest = rest.trim_ascii_start();
        match rest.first() {
            None => break,
            Some(b',') => {
                rest = &rest[1..];
                continue;
            }
            Some(b'"') => {}
            Some(_) => return Err(InvalidValue),
        }
        let close = rest[1..]
            .iter()
            .position(|&b| b == b'"')
            .ok_or(InvalidValue)?;
        tags.push(ScheduleTag::parse(&rest[..close + 2])?);
        rest = rest[close + 2..].trim_ascii_start();
        match rest.first() {
            None => break,
            Some(b',') => rest = &rest[1..],
            Some(_) => return Err(InvalidValue),
        }
    }
    if tags.is_empty() {
        return Err(InvalidValue);
    }
    Ok(tags)
}

/// The `If-Schedule-Tag-Match` field value for `tags`, separated by
/// commas.
pub fn if_schedule_tag_match_value(tags: &[ScheduleTag]) -> String {
    let mut out = String::new();
    for (i, tag) in tags.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&alloc::format!("{tag}"));
    }
    out
}

/// What a request's `If-Schedule-Tag-Match` asks of a server that passes
/// it ([`check_if_schedule_tag_match`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagMatch {
    /// The request has no `If-Schedule-Tag-Match`: the usual processing,
    /// with the entity tag conditions.
    Absent,
    /// The tag matches: a `PUT` keeps the `ATTENDEE` changes that the
    /// server made since for the calendar users other than the owner
    /// ([`merge_attendee_changes`](super::merge_attendee_changes), RFC 6638
    /// §3.2.10.1); a `DELETE`, `COPY` or `MOVE` goes on as usual.
    Matched,
}

/// Evaluates the `If-Schedule-Tag-Match` field of a request, `field` (its
/// lines joined with commas), against `current`, the schedule tag of the
/// request URI's scheduling object resource (none when it does not exist
/// or is not a scheduling object resource).
///
/// The errors are the status to answer: 400 (Bad Request) for a value
/// that is not a tag list, 412 (Precondition Failed) when no tag matches
/// (RFC 6638 §3.2.10.1, §3.2.10.2). The field applies to the request URI
/// only, not to the `Destination` of a `COPY` or `MOVE`.
pub fn check_if_schedule_tag_match(
    field: Option<&[u8]>,
    current: Option<&ScheduleTag>,
) -> Result<TagMatch, StatusCode> {
    let Some(field) = field else {
        return Ok(TagMatch::Absent);
    };
    let tags = parse_if_schedule_tag_match(field).map_err(|_| StatusCode::BAD_REQUEST)?;
    match current {
        Some(current) if tags.contains(current) => Ok(TagMatch::Matched),
        _ => Err(StatusCode::PRECONDITION_FAILED),
    }
}
