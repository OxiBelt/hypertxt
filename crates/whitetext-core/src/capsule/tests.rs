use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn encode_all(capsules: &[Capsule]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in capsules {
        c.encode(&mut out).unwrap();
    }
    out
}

#[test]
fn encoding() {
    let c = Capsule::datagram(b"abc".to_vec());
    assert_eq!(
        encode_all(core::slice::from_ref(&c)),
        [0x00, 0x03, b'a', b'b', b'c']
    );
    assert_eq!(c.encoded_len(), Some(5));
    let big = Capsule::new(0x4000, vec![0; 64]);
    assert_eq!(&encode_all(&[big])[..3], [0x80, 0x00, 0x40]);
    let mut out = Vec::new();
    assert_eq!(
        Capsule::new(varint::MAX + 1, vec![]).encode(&mut out),
        Err(CapsuleError::TooLarge)
    );
    assert!(out.is_empty());
}

#[test]
fn decoding_byte_by_byte() {
    let capsules = [
        Capsule::datagram(vec![]),
        Capsule::new(0x2a, b"x".repeat(100)),
        Capsule::datagram(b"hello".to_vec()),
    ];
    let stream = encode_all(&capsules);
    let mut decoder = Decoder::new(1000);
    let mut got = Vec::new();
    for b in &stream {
        decoder.push(core::slice::from_ref(b));
        while let Some(event) = decoder.next() {
            got.push(event);
        }
    }
    let expected: Vec<_> = capsules.iter().cloned().map(Event::Capsule).collect();
    assert_eq!(got, expected);
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn oversized_capsules_are_skipped_without_buffering() {
    let stream = encode_all(&[
        Capsule::datagram(vec![7; 5000]),
        Capsule::datagram(b"ok".to_vec()),
    ]);
    let mut decoder = Decoder::new(100);
    let mut got = Vec::new();
    for chunk in stream.chunks(300) {
        decoder.push(chunk);
        // Never more than a chunk and the next capsule buffered.
        assert!(decoder.buf.len() - decoder.pos <= 300);
        while let Some(event) = decoder.next() {
            got.push(event);
        }
    }
    assert_eq!(
        got,
        [
            Event::Skipped {
                capsule_type: DATAGRAM,
                length: 5000
            },
            Event::Capsule(Capsule::datagram(b"ok".to_vec())),
        ]
    );
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn truncated_streams() {
    let stream = encode_all(&[Capsule::datagram(b"abc".to_vec())]);
    for cut in 1..stream.len() {
        let mut decoder = Decoder::new(100);
        decoder.push(&stream[..cut]);
        assert_eq!(decoder.next(), None);
        assert_eq!(decoder.finish(), Err(CapsuleError::Truncated), "{cut}");
    }
    // A skipped capsule cut short.
    let mut decoder = Decoder::new(1);
    decoder.push(&[0x00, 0x05, 1, 2]);
    assert!(matches!(decoder.next(), Some(Event::Skipped { .. })));
    assert_eq!(decoder.finish(), Err(CapsuleError::Truncated));
    decoder.push(&[3, 4, 5]);
    assert_eq!(decoder.finish(), Ok(()));
    // A huge declared length does not allocate.
    let mut decoder = Decoder::new(1500);
    decoder.push(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    assert_eq!(
        decoder.next(),
        Some(Event::Skipped {
            capsule_type: 0,
            length: varint::MAX
        })
    );
}

#[test]
fn capsule_protocol_field() {
    let field = |lines: &[&'static str]| {
        let mut h = HeaderMap::new();
        for &l in lines {
            h.append(HeaderName::CAPSULE_PROTOCOL, HeaderValue::from_static(l));
        }
        is_signaled(&h)
    };
    assert!(field(&["?1"]));
    assert!(field(&["?1;future=x"]));
    for lines in [&[][..], &["?0"], &["1"], &["?1", "?1"], &["?1, ?1"], &["x"]] {
        assert!(!field(lines), "{lines:?}");
    }
    assert_eq!(header_value(), "?1");
}

#[test]
fn message_checks() {
    use crate::{Method, PathAndQuery};
    let mut request = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/").unwrap());
    assert_eq!(check_request(&request), Ok(()));
    request
        .headers
        .insert(HeaderName::CONTENT_TYPE, HeaderValue::from_static("x/y"));
    assert_eq!(check_request(&request), Err(CapsuleError::Malformed));

    for (status, ok) in [
        (200, true),
        (101, true),
        (204, false),
        (205, false),
        (206, false),
    ] {
        let head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
        assert_eq!(check_response(&head).is_ok(), ok, "{status}");
    }
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .insert(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("0"));
    assert_eq!(check_response(&head), Err(CapsuleError::Malformed));
    assert!(in_use(StatusCode::OK));
    assert!(in_use(StatusCode::SWITCHING_PROTOCOLS));
    assert!(!in_use(StatusCode::NOT_FOUND));
}
