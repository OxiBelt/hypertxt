#![allow(clippy::single_range_in_vec_init)]

use super::*;
use alloc::string::ToString;
use alloc::vec;

fn resolve(text: &str, length: u64) -> Resolution {
    ByteRanges::parse(text.as_bytes())
        .unwrap()
        .resolve(length, 4)
}

#[test]
fn parsing() {
    let ranges = ByteRanges::parse(b" Bytes=0-499, ,500-, -500 ").unwrap();
    assert_eq!(
        ranges.ranges(),
        [
            ByteRange::FromTo {
                first: 0,
                last: Some(499)
            },
            ByteRange::FromTo {
                first: 500,
                last: None
            },
            ByteRange::Suffix(500),
        ]
    );
    assert_eq!(ranges.to_string(), "bytes=0-499, 500-, -500");
    assert_eq!(ByteRanges::parse(ranges.to_string().as_bytes()), Ok(ranges));
    for bad in [
        "bytes=",
        "bytes=-",
        "bytes=5-4",
        "bytes=a-b",
        "items=0-1",
        "bytes 0-1",
        "bytes=0-1;",
        "bytes=0-1 2-3",
        "bytes=18446744073709551616-",
        "=0-1",
    ] {
        assert!(ByteRanges::parse(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(ByteRanges::new(vec![]).is_none());
}

#[test]
fn resolution() {
    // RFC 9110 §14.1.2 examples, for a 10000-byte representation.
    assert_eq!(
        resolve("bytes=0-499", 10000),
        Resolution::Ranges(vec![0..500])
    );
    assert_eq!(
        resolve("bytes=500-999", 10000),
        Resolution::Ranges(vec![500..1000])
    );
    assert_eq!(
        resolve("bytes=-500", 10000),
        Resolution::Ranges(vec![9500..10000])
    );
    assert_eq!(
        resolve("bytes=9500-", 10000),
        Resolution::Ranges(vec![9500..10000])
    );
    assert_eq!(
        resolve("bytes=0-0,-1", 10000),
        Resolution::Ranges(vec![0..1, 9999..10000])
    );
    // Requested order is kept without overlaps; overlaps merge, sorted.
    assert_eq!(
        resolve("bytes=500-600,0-99", 10000),
        Resolution::Ranges(vec![500..601, 0..100])
    );
    assert_eq!(
        resolve("bytes=500-700,601-999,0-9", 10000),
        Resolution::Ranges(vec![0..10, 500..1000])
    );
    // Clamped to the end; unsatisfiable ones dropped.
    assert_eq!(
        resolve("bytes=5-100, 50-", 10),
        Resolution::Ranges(vec![5..10])
    );
    assert_eq!(resolve("bytes=-100", 10), Resolution::Ranges(vec![0..10]));
    assert_eq!(resolve("bytes=10-, -0", 10), Resolution::Unsatisfiable);
    assert_eq!(resolve("bytes=-5", 0), Resolution::Unsatisfiable);
    assert_eq!(
        resolve("bytes=0-18446744073709551615", 3),
        Resolution::Ranges(vec![0..3])
    );
    // Too many parts: the whole representation.
    assert_eq!(resolve("bytes=0-0,2-2,4-4,6-6,8-8", 10), Resolution::Whole);
    assert_eq!(
        resolve("bytes=0-0,0-0,0-0,0-0,0-0", 10),
        Resolution::Ranges(vec![0..1])
    );
}

#[test]
fn content_ranges() {
    for (text, value) in [
        (
            "bytes 42-1233/1234",
            ContentRange::Bytes {
                range: 42..1234,
                complete: Some(1234),
            },
        ),
        (
            "bytes 42-1233/*",
            ContentRange::Bytes {
                range: 42..1234,
                complete: None,
            },
        ),
        ("bytes */1234", ContentRange::Unsatisfied { complete: 1234 }),
    ] {
        assert_eq!(
            ContentRange::parse(text.as_bytes()),
            Ok(value.clone()),
            "{text}"
        );
        assert_eq!(value.to_header_value().as_bytes(), text.as_bytes());
    }
    for bad in [
        "bytes 5-4/10",
        "bytes 0-10/10",
        "bytes 0-1",
        "bytes */*",
        "items 0-1/2",
        "bytes=0-1/2",
        "bytes 0-18446744073709551615/*",
    ] {
        assert!(ContentRange::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn multipart() {
    assert!(is_boundary("THIS_STRING_SEPARATES") && !is_boundary("") && !is_boundary("a b"));
    assert!(!is_boundary(&"x".repeat(71)) && multipart_content_type("a;b").is_err());
    assert_eq!(
        multipart_content_type("B1").unwrap().as_bytes(),
        b"multipart/byteranges; boundary=B1"
    );
    let mut body = Vec::new();
    let content_type = HeaderValue::from_static("text/plain");
    write_part_head(&mut body, "B1", Some(&content_type), &(0..2), 10);
    body.extend_from_slice(b"ab");
    write_part_head(&mut body, "B1", None, &(8..10), 10);
    body.extend_from_slice(b"ij");
    write_end(&mut body, "B1");
    assert_eq!(
        body,
        b"\r\n--B1\r\ncontent-type: text/plain\r\ncontent-range: bytes 0-1/10\r\n\r\nab\
          \r\n--B1\r\ncontent-range: bytes 8-9/10\r\n\r\nij\r\n--B1--\r\n"
    );
}
