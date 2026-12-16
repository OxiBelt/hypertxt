//! Random access to live content (RFC 8673): byte ranges of a
//! representation that grows while it is served, such as a live stream or
//! a log, and whose complete length is therefore unknown.
//!
//! A client first learns which bytes it can access with an open range,
//! `Range: bytes=0-` (often in a `HEAD`): the server answers with what it
//! has now and an unknown complete length, `Content-Range: bytes
//! 0-1234567/*` ([`accessible`]). It then asks for a range that ends at a
//! very large position, [`LIVE_LAST_BYTE_POS`] by default
//! ([`ByteRanges::live`]): a server that serves live content answers
//! with that same last position, `Content-Range: bytes
//! 1230000-9007199254740991/*`, and sends the content as it is appended
//! ([`is_live_response`]); one that does not answers with the bytes it
//! has now (§2.2).
//!
//! On the server's side, [`resolve`] decides the answer to a `Range` from
//! the positions the server holds now (which, for a shift buffer, need
//! not start at 0, §3.2) and whether the content is still growing.

use core::ops::Range;

use super::{ByteRange, ByteRanges, ContentRange};

/// The last position a client asks for to receive content as it is
/// appended: 2^53 - 1, which RFC 8673 §4 recommends, the largest integer
/// that JavaScript numbers hold exactly.
pub const LIVE_LAST_BYTE_POS: u64 = (1 << 53) - 1;

impl ByteRanges {
    /// `bytes=first-9007199254740991` ([`LIVE_LAST_BYTE_POS`]): from
    /// `first` on, including content appended later, from a server that
    /// serves live content (RFC 8673 §2.2).
    pub fn live(first: u64) -> Self {
        Self::live_to(first, LIVE_LAST_BYTE_POS)
    }

    /// `bytes=first-last`, for a `last` of the caller's choice beyond what
    /// the representation will hold (§4); a `last` before `first` is
    /// taken as `first`.
    pub fn live_to(first: u64, last: u64) -> Self {
        Self(alloc::vec![ByteRange::FromTo {
            first,
            last: Some(last.max(first)),
        }])
    }
}

/// The positions that a `206` with `content_range` says are accessible
/// now in a representation of unknown length (`bytes a-b/*`, RFC 8673
/// §2.1); `None` for a known length or another value.
pub fn accessible(content_range: &ContentRange) -> Option<Range<u64>> {
    match content_range {
        ContentRange::Bytes {
            range,
            complete: None,
        } => Some(range.clone()),
        _ => None,
    }
}

/// Whether a `206` with `content_range`, answering `requested`, sends
/// live content: the server repeated the last position asked for, with
/// an unknown complete length (RFC 8673 §2.2). Otherwise the response
/// holds only the bytes the server had, and the client has to ask again
/// for more.
pub fn is_live_response(requested: &ByteRanges, content_range: &ContentRange) -> bool {
    let [
        ByteRange::FromTo {
            last: Some(last), ..
        },
    ] = requested.ranges()
    else {
        return false;
    };
    matches!(
        content_range,
        ContentRange::Bytes { range, complete: None }
            if last.checked_add(1) == Some(range.end)
    )
}

/// How a server answers a `Range` on a representation that may grow
/// (RFC 8673).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LiveResolution {
    /// `206` with `Content-Range: bytes start-last/*`
    /// ([`content_range`](Self::content_range)), sending the content
    /// from `start` as it is appended, up to `last` included or until it
    /// ends, without `Content-Length` (§2.2).
    Live {
        /// The first position sent.
        start: u64,
        /// The last position asked for, repeated in `Content-Range`.
        last: u64,
    },
    /// `206` with the positions `range`, all held now, and the complete
    /// length if the content no longer grows and starts at 0.
    Available {
        /// The positions sent, never empty.
        range: Range<u64>,
        /// The complete length, if known.
        complete: Option<u64>,
    },
    /// No requested position is held: `416`. For content that still
    /// grows, without `Content-Range`, whose `bytes */length` needs a
    /// complete length.
    Unsatisfiable,
    /// The `Range` is not served as a range (several ranges, which this
    /// module does not serve on growing content, a suffix range while
    /// nothing is held, or any range of finished empty content): answer
    /// as without `Range`. A range from a position on growing content
    /// that holds nothing yet is [`Unsatisfiable`](Self::Unsatisfiable).
    Ignore,
}

impl LiveResolution {
    /// The `Content-Range` of the answer, if it has one.
    pub fn content_range(&self) -> Option<ContentRange> {
        match self {
            Self::Live { start, last } => ContentRange::bytes(*start..last.checked_add(1)?, None),
            Self::Available { range, complete } => ContentRange::bytes(range.clone(), *complete),
            Self::Unsatisfiable | Self::Ignore => None,
        }
    }
}

/// The answer to `ranges` for a representation whose positions `held`
/// are available now (a shift buffer drops its first ones, §3.2) and that
/// is still `growing` if content may be appended.
///
/// For growing content, one range is served:
///
/// - Positions before `held` start at the first one held (§3.2).
/// - A range whose last position lies beyond what is held, and that
///   starts at most at the end of what is held, is served live (§2.2,
///   §3.1); a range that starts beyond that is unsatisfiable.
/// - An open range (`first-`) and a suffix (`-n`) are what is held now,
///   as for any representation (§2.1).
///
/// Content that no longer grows is served what is held, with its
/// complete length when `held` starts at 0. Several ranges are ignored on
/// growing content; on finished content that starts at 0, use
/// [`ByteRanges::resolve`] instead.
pub fn resolve(ranges: &ByteRanges, held: Range<u64>, growing: bool) -> LiveResolution {
    let [range] = ranges.ranges() else {
        return LiveResolution::Ignore;
    };
    let complete = (!growing && held.start == 0).then_some(held.end);
    let available = |range: Range<u64>| {
        if range.start < range.end {
            LiveResolution::Available { range, complete }
        } else {
            LiveResolution::Unsatisfiable
        }
    };
    if held.start >= held.end && !growing {
        return LiveResolution::Ignore;
    }
    match *range {
        ByteRange::Suffix(0) => LiveResolution::Unsatisfiable,
        ByteRange::Suffix(n) => {
            if held.start >= held.end {
                return LiveResolution::Ignore;
            }
            available(held.end.saturating_sub(n).max(held.start)..held.end)
        }
        ByteRange::FromTo { first, last } => {
            let start = first.max(held.start);
            match last {
                Some(last) if growing && last >= held.end && start <= held.end => {
                    // `last` + 1 must stay a position.
                    if last == u64::MAX {
                        available(start..held.end)
                    } else {
                        LiveResolution::Live { start, last }
                    }
                }
                Some(last) => available(start..last.saturating_add(1).min(held.end)),
                None => available(start..held.end),
            }
        }
    }
}
