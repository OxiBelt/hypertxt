//! RFC 8673: random access to live content.

use super::live::{LIVE_LAST_BYTE_POS, LiveResolution, accessible, is_live_response, resolve};
use super::*;

fn ranges(value: &str) -> ByteRanges {
    ByteRanges::parse(value.as_bytes()).unwrap()
}

fn content_range(value: &str) -> ContentRange {
    ContentRange::parse(value.as_bytes()).unwrap()
}

#[test]
fn clients_ask_for_live_content() {
    assert_eq!(LIVE_LAST_BYTE_POS, 9_007_199_254_740_991);
    assert_eq!(
        ByteRanges::live(1_230_000).to_string(),
        "bytes=1230000-9007199254740991"
    );
    assert_eq!(
        ByteRanges::live_to(1_230_000, 999_999_999_999).to_string(),
        "bytes=1230000-999999999999"
    );
    assert_eq!(ByteRanges::live_to(5, 1).to_string(), "bytes=5-5");
}

#[test]
fn clients_read_the_answers() {
    // §2.1.
    assert_eq!(
        accessible(&content_range("bytes 0-1234567/*")),
        Some(0..1_234_568)
    );
    assert_eq!(accessible(&content_range("bytes 0-99/100")), None);
    // §2.2: a live answer repeats the last position.
    let requested = ranges("bytes=1230000-999999999999");
    assert!(is_live_response(
        &requested,
        &content_range("bytes 1230000-999999999999/*")
    ));
    // A server that does not serve live content sends what it has.
    assert!(!is_live_response(
        &requested,
        &content_range("bytes 1230000-1234567/*")
    ));
    assert!(!is_live_response(
        &requested,
        &content_range("bytes 1230000-999999999999/1000000000000")
    ));
    assert!(!is_live_response(
        &ranges("bytes=0-"),
        &content_range("bytes 0-99/*")
    ));
    assert!(!is_live_response(
        &ranges("bytes=0-9, 20-99"),
        &content_range("bytes 20-99/*")
    ));
}

const HELD: Range<u64> = 0..1_234_568;

#[test]
fn servers_answer_as_rfc_8673_shows() {
    // §2.1.
    assert_eq!(
        resolve(&ranges("bytes=0-"), HELD, true)
            .content_range()
            .unwrap()
            .to_string(),
        "bytes 0-1234567/*"
    );
    // §2.2.
    let live = resolve(&ranges("bytes=1230000-999999999999"), HELD, true);
    assert_eq!(
        live,
        LiveResolution::Live {
            start: 1_230_000,
            last: 999_999_999_999
        }
    );
    assert_eq!(
        live.content_range().unwrap().to_string(),
        "bytes 1230000-999999999999/*"
    );
    // §3.1: from the live point.
    assert_eq!(
        resolve(&ranges("bytes=1234567-999999999999"), HELD, true),
        LiveResolution::Live {
            start: 1_234_567,
            last: 999_999_999_999
        }
    );
    // Content that no longer grows is served what is held.
    assert_eq!(
        resolve(&ranges("bytes=1230000-999999999999"), HELD, false)
            .content_range()
            .unwrap()
            .to_string(),
        "bytes 1230000-1234567/1234568"
    );
}

#[test]
fn shift_buffers_start_at_what_is_held() {
    // §3.2.
    let held = 1_020_000..1_254_568;
    assert_eq!(
        resolve(&ranges("bytes=0-"), held.clone(), true)
            .content_range()
            .unwrap()
            .to_string(),
        "bytes 1020000-1254567/*"
    );
    assert_eq!(
        resolve(&ranges("bytes=0-999999999999"), held.clone(), true),
        LiveResolution::Live {
            start: 1_020_000,
            last: 999_999_999_999
        }
    );
    // Finished, without a start at 0: still no complete length.
    assert_eq!(
        resolve(&ranges("bytes=-10"), held, false)
            .content_range()
            .unwrap()
            .to_string(),
        "bytes 1254558-1254567/*"
    );
}

#[test]
fn other_ranges() {
    // Fully held.
    assert_eq!(
        resolve(&ranges("bytes=10-19"), HELD, true),
        LiveResolution::Available {
            range: 10..20,
            complete: None
        }
    );
    // Beyond the end of what is held.
    assert_eq!(
        resolve(&ranges("bytes=2000000-9007199254740991"), HELD, true),
        LiveResolution::Unsatisfiable
    );
    assert_eq!(
        resolve(&ranges("bytes=2000000-"), HELD, true),
        LiveResolution::Unsatisfiable
    );
    assert_eq!(
        resolve(&ranges("bytes=-0"), HELD, true),
        LiveResolution::Unsatisfiable
    );
    assert_eq!(
        resolve(&ranges("bytes=0-1, 5-9"), HELD, true),
        LiveResolution::Ignore
    );
    // Nothing held yet: only live requests are served.
    assert_eq!(
        resolve(&ranges("bytes=0-100"), 0..0, true),
        LiveResolution::Live {
            start: 0,
            last: 100
        }
    );
    assert_eq!(
        resolve(&ranges("bytes=-5"), 0..0, true),
        LiveResolution::Ignore
    );
    assert_eq!(
        resolve(&ranges("bytes=0-"), 0..0, false),
        LiveResolution::Ignore
    );
    // A last position that cannot be followed by another.
    let max = ByteRanges::live_to(0, u64::MAX);
    assert_eq!(
        resolve(&max, HELD, true),
        LiveResolution::Available {
            range: HELD,
            complete: None
        }
    );
    assert_eq!(LiveResolution::Unsatisfiable.content_range(), None);
}
