//! Range requests (RFC 9110 §14).
//!
//! A client asks for parts of a representation with `Range: bytes=...`
//! ([`ByteRanges`]); the server resolves them against the length of the
//! representation ([`ByteRanges::resolve`]) and answers `206 Partial
//! Content` with `Content-Range` ([`ContentRange`]) for one range, or a
//! `multipart/byteranges` body ([`Boundary`], [`write_part_head`],
//! [`write_end`]) for several, or `416 Range Not Satisfiable` with
//! `Content-Range: bytes */N`.
//!
//! Only the `bytes` unit is defined; a `Range` with another unit, or one
//! that does not parse, is ignored (§14.2) and the whole representation is
//! sent. Whether a range is honoured at all also depends on `If-Range`
//! (§13.1.5, in the `conditional` module) and on the method: only `GET`.
//!
//! With the `live-ranges` feature, [`live`] serves ranges of content that
//! grows while it is served (RFC 8673).
//!
//! ```
//! use whitetext_core::range::{ByteRanges, ContentRange, Resolution};
//!
//! let ranges = ByteRanges::parse(b"bytes=0-99, -50").unwrap();
//! let Resolution::Ranges(parts) = ranges.resolve(1000, 8) else { panic!() };
//! assert_eq!(parts, [0..100, 950..1000]);
//! let content_range = ContentRange::Bytes { range: 950..1000, complete: Some(1000) };
//! assert_eq!(content_range.to_string(), "bytes 950-999/1000");
//! ```

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use crate::field::{self, Cursor, InvalidField};
use crate::{HeaderName, HeaderValue};

#[cfg(feature = "live-ranges")]
pub mod live;

/// One `range-spec` of the `bytes` unit (RFC 9110 §14.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ByteRange {
    /// `first-last` or `first-`: from `first` to `last` included, or to
    /// the end.
    FromTo {
        /// The first position.
        first: u64,
        /// The last position, included; `None` for the end.
        last: Option<u64>,
    },
    /// `-length`: the last `length` bytes.
    Suffix(u64),
}

/// The `Range` of a request in the `bytes` unit: one or more byte ranges.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ByteRanges(Vec<ByteRange>);

/// What a server sends for a [`ByteRanges`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Resolution {
    /// The whole representation (`200`): too many ranges to serve as
    /// parts, or an empty representation.
    Whole,
    /// The ranges to send (`206`), as half-open intervals of positions:
    /// never empty, never overlapping or touching, in the requested order
    /// of the first range each holds.
    Ranges(Vec<Range<u64>>),
    /// No range overlaps the representation: `416` with
    /// `Content-Range: bytes */length`.
    Unsatisfiable,
}

fn number(digits: &[u8]) -> Option<u64> {
    let mut n: u64 = 0;
    for &d in digits {
        n = n.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    Some(n)
}

impl ByteRanges {
    /// The ranges `ranges`; `None` if empty or a `first-last` range has
    /// `last` before `first`.
    pub fn new(ranges: Vec<ByteRange>) -> Option<Self> {
        let valid = !ranges.is_empty()
            && ranges.iter().all(|r| match r {
                ByteRange::FromTo {
                    first,
                    last: Some(last),
                } => first <= last,
                _ => true,
            });
        valid.then_some(Self(ranges))
    }

    /// Parses a `Range` value in the `bytes` unit (`bytes=0-99, 200-,
    /// -50`; the unit is case-insensitive, empty list elements are
    /// skipped). Another unit is an error, as is a position too large for
    /// a `u64`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(field::trim_ows(bytes));
        let unit = cursor.token().ok_or(InvalidField)?;
        if !unit.eq_ignore_ascii_case("bytes") || !cursor.eat(b'=') {
            return Err(InvalidField);
        }
        let mut ranges = Vec::new();
        loop {
            cursor.skip_ows();
            if cursor.is_empty() {
                break;
            }
            if cursor.eat(b',') {
                continue;
            }
            let first = cursor
                .digits()
                .map(|d| number(d).ok_or(InvalidField))
                .transpose()?;
            if !cursor.eat(b'-') {
                return Err(InvalidField);
            }
            let last = cursor
                .digits()
                .map(|d| number(d).ok_or(InvalidField))
                .transpose()?;
            ranges.push(match (first, last) {
                (Some(first), last) => ByteRange::FromTo { first, last },
                (None, Some(length)) => ByteRange::Suffix(length),
                (None, None) => return Err(InvalidField),
            });
            cursor.skip_ows();
            if !cursor.is_empty() && !cursor.eat(b',') {
                return Err(InvalidField);
            }
        }
        Self::new(ranges).ok_or(InvalidField)
    }

    /// The ranges, as requested.
    pub fn ranges(&self) -> &[ByteRange] {
        &self.0
    }

    /// Resolves the ranges against a representation of `length` bytes
    /// (§14.1.2): ranges that start past the end and empty suffixes are
    /// dropped, the others clamped to the end. Ranges that overlap or touch
    /// are merged (§14.2 allows it, and it stops a request from asking for
    /// the same bytes many times); each merged range takes the place of
    /// the first requested range it holds, so the parts keep the requested
    /// order otherwise (§15.3.7.2). If more than `max_ranges` remain, or
    /// the representation is empty (§14.2 lets a server ignore `Range`
    /// then), the whole representation is sent instead.
    pub fn resolve(&self, length: u64, max_ranges: usize) -> Resolution {
        if length == 0 {
            return Resolution::Whole;
        }
        let ranges: Vec<Range<u64>> = self
            .0
            .iter()
            .filter_map(|range| match *range {
                ByteRange::FromTo { first, last } if first < length => {
                    let end = last.map_or(length, |last| last.saturating_add(1).min(length));
                    Some(first..end)
                }
                ByteRange::Suffix(n) if n > 0 => Some(length - n.min(length)..length),
                _ => None,
            })
            .collect();
        if ranges.is_empty() {
            return Resolution::Unsatisfiable;
        }
        // Merging on a sorted copy takes O(n log n), whatever the number of
        // ranges a hostile request lists. Each group remembers the first
        // requested range it holds.
        let mut order: Vec<usize> = (0..ranges.len()).collect();
        order.sort_unstable_by_key(|&i| (ranges[i].start, i));
        let mut groups: Vec<(usize, Range<u64>)> = Vec::with_capacity(ranges.len());
        for i in order {
            let range = ranges[i].clone();
            match groups.last_mut() {
                Some((first, group)) if range.start <= group.end => {
                    group.end = group.end.max(range.end);
                    *first = (*first).min(i);
                }
                _ => groups.push((i, range)),
            }
        }
        if groups.len() > max_ranges {
            return Resolution::Whole;
        }
        groups.sort_unstable_by_key(|(first, _)| *first);
        Resolution::Ranges(groups.into_iter().map(|(_, range)| range).collect())
    }
}

impl fmt::Display for ByteRanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bytes=")?;
        for (i, range) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            match range {
                ByteRange::FromTo { first, last: None } => write!(f, "{first}-")?,
                ByteRange::FromTo {
                    first,
                    last: Some(last),
                } => write!(f, "{first}-{last}")?,
                ByteRange::Suffix(n) => write!(f, "-{n}")?,
            }
        }
        Ok(())
    }
}

/// A `Content-Range` in the `bytes` unit (RFC 9110 §14.4).
///
/// A value built directly must keep the range non-empty and within the
/// complete length, as [`ContentRange::bytes`] checks; it is written as it
/// is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContentRange {
    /// `bytes first-last/complete` (or `/*` for an unknown length): the
    /// positions sent, as a half-open interval.
    Bytes {
        /// The positions sent, never empty.
        range: Range<u64>,
        /// The length of the whole representation, if known.
        complete: Option<u64>,
    },
    /// `bytes */complete`, in a `416`.
    Unsatisfied {
        /// The length of the whole representation.
        complete: u64,
    },
}

impl ContentRange {
    /// `bytes first-last/complete` for the positions `range`, if it is
    /// non-empty and within `complete` (when known).
    pub fn bytes(range: Range<u64>, complete: Option<u64>) -> Option<Self> {
        let valid = range.start < range.end && complete.is_none_or(|c| range.end <= c);
        valid.then_some(Self::Bytes { range, complete })
    }

    /// Parses a `Content-Range` value in the `bytes` unit. A range that is
    /// empty, inverted or not within the complete length is an error
    /// (§14.4 calls it invalid).
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(field::trim_ows(bytes));
        let unit = cursor.token().ok_or(InvalidField)?;
        if !unit.eq_ignore_ascii_case("bytes") || !cursor.eat(b' ') {
            return Err(InvalidField);
        }
        let num = |cursor: &mut Cursor<'_>| cursor.digits().and_then(number).ok_or(InvalidField);
        if cursor.eat(b'*') {
            if !cursor.eat(b'/') {
                return Err(InvalidField);
            }
            let complete = num(&mut cursor)?;
            return if cursor.is_empty() {
                Ok(Self::Unsatisfied { complete })
            } else {
                Err(InvalidField)
            };
        }
        let first = num(&mut cursor)?;
        if !cursor.eat(b'-') {
            return Err(InvalidField);
        }
        let last = num(&mut cursor)?;
        if !cursor.eat(b'/') {
            return Err(InvalidField);
        }
        let complete = if cursor.eat(b'*') {
            None
        } else {
            Some(num(&mut cursor)?)
        };
        let end = last.checked_add(1).ok_or(InvalidField)?;
        if !cursor.is_empty() || first > last || complete.is_some_and(|c| end > c) {
            return Err(InvalidField);
        }
        Ok(Self::Bytes {
            range: first..end,
            complete,
        })
    }

    /// The value as a field value.
    pub fn to_header_value(&self) -> HeaderValue {
        text_value(self.to_string())
    }
}

impl fmt::Display for ContentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes { range, complete } => {
                write!(f, "bytes {}-{}/", range.start, range.end.saturating_sub(1))?;
                match complete {
                    Some(complete) => write!(f, "{complete}"),
                    None => f.write_str("*"),
                }
            }
            Self::Unsatisfied { complete } => write!(f, "bytes */{complete}"),
        }
    }
}

/// A multipart boundary (RFC 2046 §5.1.1): 1 to 70 letters, digits, `'`,
/// `+`, `_`, `-` and `.` (the boundary characters that are also token
/// characters, so that the parameter needs no quotes).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Boundary(String);

impl Boundary {
    /// `boundary`, if valid.
    pub fn new(boundary: &str) -> Result<Self, InvalidField> {
        let valid = (1..=70).contains(&boundary.len())
            && boundary.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'\'' | b'+' | b'_' | b'-' | b'.')
            });
        if valid {
            Ok(Self(String::from(boundary)))
        } else {
            Err(InvalidField)
        }
    }

    /// The boundary.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The `Content-Type` of a `multipart/byteranges` body with this
    /// boundary.
    pub fn content_type(&self) -> HeaderValue {
        let mut value = String::from("multipart/byteranges; boundary=");
        value.push_str(&self.0);
        text_value(value)
    }
}

/// Appends the delimiter and head of one part of a `multipart/byteranges`
/// body (RFC 9110 §14.6) to `out`: the part's data follows. The boundary
/// must not occur in the data; `content_type` is the representation's
/// media type, if it has one. `range` must be non-empty and within
/// `complete`.
pub fn write_part_head(
    out: &mut Vec<u8>,
    boundary: &Boundary,
    content_type: Option<&HeaderValue>,
    range: &Range<u64>,
    complete: u64,
) {
    out.extend_from_slice(b"\r\n--");
    out.extend_from_slice(boundary.0.as_bytes());
    out.extend_from_slice(b"\r\n");
    if let Some(content_type) = content_type {
        out.extend_from_slice(HeaderName::CONTENT_TYPE.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(content_type.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let content_range = ContentRange::Bytes {
        range: range.clone(),
        complete: Some(complete),
    };
    out.extend_from_slice(HeaderName::CONTENT_RANGE.as_str().as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(content_range.to_header_value().as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
}

/// Appends the closing delimiter of a `multipart/byteranges` body to `out`.
pub fn write_end(out: &mut Vec<u8>, boundary: &Boundary) {
    out.extend_from_slice(b"\r\n--");
    out.extend_from_slice(boundary.0.as_bytes());
    out.extend_from_slice(b"--\r\n");
}

/// A field value of text known to hold no NUL, CR or LF.
fn text_value(text: String) -> HeaderValue {
    HeaderValue::from_vec(text.into_bytes()).unwrap_or_else(|_| HeaderValue::from_static(""))
}

#[cfg(test)]
#[path = "range_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(feature = "live-ranges")]
#[path = "range/live_tests.rs"]
mod live_tests;
