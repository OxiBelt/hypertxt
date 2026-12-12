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
    // Requested order is kept; overlapping and touching ranges merge in
    // the place of the first one requested.
    assert_eq!(
        resolve("bytes=500-600,0-99", 10000),
        Resolution::Ranges(vec![500..601, 0..100])
    );
    assert_eq!(
        resolve("bytes=500-700,601-999,0-9", 10000),
        Resolution::Ranges(vec![500..1000, 0..10])
    );
    assert_eq!(
        resolve("bytes=9-9,0-0,1-1,2-2", 10),
        Resolution::Ranges(vec![9..10, 0..3])
    );
    assert_eq!(
        resolve("bytes=5-6,-1,0-5", 10),
        Resolution::Ranges(vec![0..7, 9..10])
    );
    // Clamped to the end; unsatisfiable ones dropped.
    assert_eq!(
        resolve("bytes=5-100, 50-", 10),
        Resolution::Ranges(vec![5..10])
    );
    assert_eq!(resolve("bytes=-100", 10), Resolution::Ranges(vec![0..10]));
    assert_eq!(resolve("bytes=10-, -0", 10), Resolution::Unsatisfiable);
    // An empty representation is sent whole (§14.2).
    assert_eq!(resolve("bytes=-5", 0), Resolution::Whole);
    assert_eq!(resolve("bytes=0-", 0), Resolution::Whole);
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
    assert_eq!(
        resolve("bytes=0-0,1-1,2-2,3-3,4-4", 10),
        Resolution::Ranges(vec![0..5])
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
    assert_eq!(
        ContentRange::bytes(1..3, Some(3)),
        Some(ContentRange::Bytes {
            range: 1..3,
            complete: Some(3)
        })
    );
    assert_eq!(ContentRange::bytes(3..3, None), None);
    assert_eq!(ContentRange::bytes(1..4, Some(3)), None);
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
    assert!(Boundary::new("THIS_STRING_SEPARATES").is_ok());
    for bad in ["", "a b", "a;b", "a\r\nb", &"x".repeat(71)] {
        assert!(Boundary::new(bad).is_err(), "{bad:?}");
    }
    let boundary = Boundary::new("B1").unwrap();
    assert_eq!(
        boundary.content_type().as_bytes(),
        b"multipart/byteranges; boundary=B1"
    );
    let mut body = Vec::new();
    let content_type = HeaderValue::from_static("text/plain");
    write_part_head(&mut body, &boundary, Some(&content_type), &(0..2), 10);
    body.extend_from_slice(b"ab");
    write_part_head(&mut body, &boundary, None, &(8..10), 10);
    body.extend_from_slice(b"ij");
    write_end(&mut body, &boundary);
    assert_eq!(
        body,
        b"\r\n--B1\r\ncontent-type: text/plain\r\ncontent-range: bytes 0-1/10\r\n\r\nab\
          \r\n--B1\r\ncontent-range: bytes 8-9/10\r\n\r\nij\r\n--B1--\r\n"
    );
}
