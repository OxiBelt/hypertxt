//! `core_range`: range requests with `whitetext_core::range` (RFC 9110 §14).
//!
//! The first two bytes are a representation length and the third a part
//! limit; the rest is parsed as a `Range` and as a `Content-Range`. What
//! parses writes text that parses equal; resolved ranges are non-empty,
//! within the representation, at most the limit, and never overlap or
//! touch (an empty representation is sent whole); a
//! `Content-Range` lies within its complete length.

use whitetext_core::range::{ByteRanges, ContentRange, Resolution};

/// The `core_range` fuzz target.
pub fn core_range(data: &[u8]) {
    let [a, b, limit, rest @ ..] = data else {
        return;
    };
    let length = u64::from(u16::from_le_bytes([*a, *b]));
    let limit = usize::from(*limit % 8) + 1;
    if let Ok(ranges) = ByteRanges::parse(rest) {
        let text = ranges.to_string();
        assert_eq!(ByteRanges::parse(text.as_bytes()).as_ref(), Ok(&ranges));
        match ranges.resolve(length, limit) {
            Resolution::Ranges(parts) => {
                assert!(!parts.is_empty() && parts.len() <= limit);
                for (i, part) in parts.iter().enumerate() {
                    assert!(part.start < part.end && part.end <= length);
                    assert!(
                        parts[..i]
                            .iter()
                            .all(|p| p.end <= part.start || part.end <= p.start)
                    );
                }
            }
            Resolution::Whole if length == 0 => {}
            Resolution::Unsatisfiable => {
                assert!(ranges.resolve(length, usize::MAX) == Resolution::Unsatisfiable);
            }
            _ => assert!(matches!(
                ranges.resolve(length, usize::MAX),
                Resolution::Ranges(parts) if parts.len() > limit
            )),
        }
    }
    if let Ok(content_range) = ContentRange::parse(rest) {
        if let ContentRange::Bytes { range, complete } = &content_range {
            assert!(range.start < range.end);
            assert!(complete.is_none_or(|c| range.end <= c));
        }
        let value = content_range.to_header_value();
        assert_eq!(ContentRange::parse(value.as_bytes()), Ok(content_range));
    }
}
