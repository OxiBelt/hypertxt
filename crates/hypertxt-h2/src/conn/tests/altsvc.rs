//! Alternative services (RFC 7838): `ALTSVC` frames between a server that
//! sends them and a client that reports them.

use whitetext_core::alt_svc::{AltSvc, Alternative};
use whitetext_core::{ResponseHead, StatusCode};

use super::*;
use crate::conn::SendError;
use crate::frame::{FrameHeader, FrameType};

fn h3(port: u16) -> AltSvc {
    AltSvc::Alternatives(vec![Alternative::new("h3", None, port).unwrap()])
}

/// Writes an `ALTSVC` frame with a payload as given.
fn raw_altsvc(out: &mut Vec<u8>, stream: u32, payload: &[u8]) {
    let header = FrameHeader {
        length: u32::try_from(payload.len()).unwrap(),
        frame_type: FrameType::ALTSVC,
        flags: 0,
        stream_id: sid(stream),
    };
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
}

fn payload(origin: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(origin.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(origin);
    out.extend_from_slice(value);
    out
}

#[test]
fn a_server_advertises_and_the_client_reports() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.send_altsvc(StreamId::ZERO, Some("HTTP://Example.com:80"), &h3(443))
        .unwrap();
    s.send_altsvc(id, None, &AltSvc::Clear).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        events(&mut c),
        [
            Event::AltSvc {
                stream_id: StreamId::ZERO,
                origin: Some("http://example.com".into()),
                alt_svc: h3(443),
            },
            Event::AltSvc {
                stream_id: id,
                origin: None,
                alt_svc: AltSvc::Clear,
            },
        ]
    );

    // Once the response is sent, the stream takes no more.
    s.send_response(id, &ResponseHead::new(StatusCode::OK), true)
        .unwrap();
    assert_eq!(
        s.send_altsvc(id, None, &h3(1)),
        Err(SendError::InvalidStream)
    );
    assert_eq!(
        c.send_altsvc(StreamId::ZERO, Some("http://a"), &h3(1)),
        Err(SendError::WrongRole)
    );
}

#[test]
fn a_server_refuses_what_the_frame_cannot_carry() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let id = c.send_request(&get("/"), false).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    for origin in [None, Some(""), Some("example.com"), Some("http://a/b")] {
        assert_eq!(
            s.send_altsvc(StreamId::ZERO, origin, &h3(1)),
            Err(SendError::InvalidAltSvc),
            "{origin:?}"
        );
    }
    assert_eq!(
        s.send_altsvc(id, Some("http://a"), &h3(1)),
        Err(SendError::InvalidAltSvc)
    );
    let empty = AltSvc::Alternatives(Vec::new());
    assert_eq!(
        s.send_altsvc(StreamId::ZERO, Some("http://a"), &empty),
        Err(SendError::InvalidAltSvc)
    );
    // More than the client's 16,384-octet frames.
    let many = (1..=2000)
        .map(|p| Alternative::new("h3", None, p).unwrap())
        .collect();
    assert_eq!(
        s.send_altsvc(
            StreamId::ZERO,
            Some("http://a"),
            &AltSvc::Alternatives(many)
        ),
        Err(SendError::InvalidAltSvc)
    );
    assert_eq!(
        s.send_altsvc(sid(99), None, &h3(1)),
        Err(SendError::InvalidStream)
    );
    assert!(s.pending_transmit().is_empty());
}

#[test]
fn a_client_ignores_invalid_frames() {
    let mut p = Peer::client(Config::default());
    let ignored = [
        // Stream 0 without an origin, or with one that does not parse.
        (0, payload(b"", br#"h2=":443""#)),
        (0, payload(b"example.com", br#"h2=":443""#)),
        (0, payload(b"http://a/", br#"h2=":443""#)),
        // Another stream with an origin.
        (1, payload(b"http://a", br#"h2=":443""#)),
        // A field value that does not parse.
        (0, payload(b"http://a", b"h2")),
        (1, payload(b"", b"")),
        // A stream that is not open.
        (3, payload(b"", br#"h2=":443""#)),
    ];
    for (stream, payload) in ignored {
        raw_altsvc(&mut p.out, stream, &payload);
        p.flush().unwrap();
        assert!(events(&mut p.conn).is_empty(), "{stream} {payload:?}");
        assert!(p.answer().is_empty());
    }
}

#[test]
fn short_frames_are_frame_size_errors() {
    // On a stream: the stream is reset.
    let mut p = Peer::client(Config::default());
    raw_altsvc(&mut p.out, 1, &[0, 5, b'a']);
    p.expect_reset(1, ErrorCode::FRAME_SIZE_ERROR);
    // On a stream that is not open: ignored.
    raw_altsvc(&mut p.out, 3, &[0]);
    p.flush().unwrap();
    assert!(p.answer().is_empty());
    // On stream 0: the connection ends.
    let mut p = Peer::client(Config::default());
    raw_altsvc(&mut p.out, 0, &[0]);
    p.expect_goaway(ErrorCode::FRAME_SIZE_ERROR);
}

#[test]
fn a_server_ignores_the_frame() {
    let mut p = Peer::server(Config::default());
    raw_altsvc(&mut p.out, 0, &payload(b"http://a", br#"h2=":443""#));
    raw_altsvc(&mut p.out, 0, &[0]);
    raw_altsvc(&mut p.out, 1, &[]);
    p.flush().unwrap();
    assert!(events(&mut p.conn).is_empty());
    assert!(p.answer().is_empty());
}

#[test]
fn events_of_a_reset_stream_are_dropped() {
    let mut p = Peer::client(Config::default());
    raw_altsvc(&mut p.out, 1, &payload(b"", br#"h2=":443""#));
    raw_altsvc(&mut p.out, 0, &payload(b"http://a", br#"h2=":443""#));
    p.flush().unwrap();
    frame::encode_rst_stream(&mut p.out, sid(1), ErrorCode::CANCEL).unwrap();
    p.flush().unwrap();
    let events = events(&mut p.conn);
    assert!(
        matches!(
            &events[..],
            [
                Event::AltSvc { stream_id, .. },
                Event::Reset { .. },
            ] if stream_id.is_zero()
        ),
        "{events:?}"
    );
}

#[test]
fn a_complete_response_is_not_touched() {
    // The response on stream 1 ended, its data still unreleased.
    let mut p = Peer::client(Config::default());
    p.headers(1, &[(":status", "200")], false);
    p.data(1, b"body", true);
    p.flush().unwrap();
    raw_altsvc(&mut p.out, 1, &[0, 5, b'a']);
    raw_altsvc(&mut p.out, 1, &payload(b"", br#"h2=":443""#));
    p.flush().unwrap();
    assert!(p.answer().is_empty());
    let events = events(&mut p.conn);
    assert!(
        matches!(
            &events[..],
            [
                Event::Response { .. },
                Event::Data {
                    end_stream: true,
                    ..
                }
            ]
        ),
        "{events:?}"
    );
}

#[test]
fn events_keep_as_many_alternatives_as_a_cache() {
    let mut p = Peer::client(Config::default());
    let value: Vec<String> = (1..=100).map(|port| format!(r#"h2=":{port}""#)).collect();
    raw_altsvc(
        &mut p.out,
        0,
        &payload(b"http://a", value.join(",").as_bytes()),
    );
    p.flush().unwrap();
    let events = events(&mut p.conn);
    let [
        Event::AltSvc {
            alt_svc: AltSvc::Alternatives(list),
            ..
        },
    ] = &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!(list.len(), whitetext_core::alt_svc::Cache::MAX_ALTERNATIVES);
    assert!(list.capacity() <= whitetext_core::alt_svc::Cache::MAX_ALTERNATIVES);
    assert_eq!(list[0].port(), 1);
}

#[test]
fn origins_are_http_origins() {
    let (_, mut s) = connected(Config::default(), Config::default());
    for origin in ["foo://bar", "https://a:0", "https://user@a", "http://a?x"] {
        assert_eq!(
            s.send_altsvc(StreamId::ZERO, Some(origin), &h3(1)),
            Err(SendError::InvalidAltSvc),
            "{origin}"
        );
    }
    let mut p = Peer::client(Config::default());
    raw_altsvc(&mut p.out, 0, &payload(b"foo://bar", br#"h2=":443""#));
    raw_altsvc(&mut p.out, 0, &payload(b"https://a:0", br#"h2=":443""#));
    p.flush().unwrap();
    assert!(events(&mut p.conn).is_empty());
}
