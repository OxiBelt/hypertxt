//! `core_live_ranges`: byte ranges of live content (RFC 8673) in
//! `whitetext_core::range::live`.
//!
//! The input is a program: a `Range` value, a `Content-Range` value, the
//! first held position, how many are held and whether the content still
//! grows. A live answer starts within what is held, at most at its end,
//! asks for a last position beyond it and is recognised as live by the
//! client; an available answer is a non-empty part of what is held, with
//! a complete length only for finished content that starts at 0; several
//! ranges are ignored; every `Content-Range` written parses back; what a
//! `Content-Range` makes accessible is never reversed.

use whitetext_core::range::live::{LiveResolution, accessible, is_live_response, resolve};
use whitetext_core::range::{ByteRanges, ContentRange};

use crate::input::Input;

/// The `core_live_ranges` fuzz target.
pub fn core_live_ranges(data: &[u8]) {
    let mut input = Input::new(data);
    let range = input.short_field();
    let content_range = input.short_field();
    let start = u64::from(input.u32()) << input.choose(33);
    let held = start..start.saturating_add(u64::from(input.u16()));
    let growing = input.bool();

    if let Ok(content_range) = ContentRange::parse(content_range)
        && let Some(positions) = accessible(&content_range)
    {
        assert!(positions.start <= positions.end);
    }
    let Ok(ranges) = ByteRanges::parse(range) else {
        return;
    };
    let resolution = resolve(&ranges, held.clone(), growing);
    if ranges.ranges().len() != 1 {
        assert_eq!(resolution, LiveResolution::Ignore);
    }
    if let Some(content_range) = resolution.content_range() {
        let text = content_range.to_string();
        assert_eq!(
            ContentRange::parse(text.as_bytes()),
            Ok(content_range.clone())
        );
        if matches!(resolution, LiveResolution::Live { .. }) {
            assert!(is_live_response(&ranges, &content_range));
        }
    }
    match resolution {
        LiveResolution::Live { start, last } => {
            assert!(growing);
            assert!(held.start <= start && start <= held.end);
            assert!(last >= held.end);
        }
        LiveResolution::Available { range, complete } => {
            assert!(range.start < range.end);
            assert!(held.start <= range.start && range.end <= held.end);
            if let Some(complete) = complete {
                assert!(!growing && held.start == 0 && complete == held.end);
            }
        }
        _ => {}
    }
}
