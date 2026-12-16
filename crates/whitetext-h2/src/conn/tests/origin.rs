//! The Origin Set (RFC 8336): `ORIGIN` frames between a server that sends
//! them and a client that processes them only when given an initial
//! origin, as on an `h2` connection.

use whitetext_core::{ResponseHead, StatusCode};

use super::*;
use crate::conn::SendError;
use crate::frame::{FrameHeader, FrameType};

fn h2_client() -> Config {
    Config {
        initial_origin: Some("https://example.com".into()),
        ..Config::default()
    }
}

/// Writes an `ORIGIN` frame with a payload as given.
fn raw_origin(out: &mut Vec<u8>, stream: u32, flags: u8, payload: &[u8]) {
    let header = FrameHeader {
        length: u32::try_from(payload.len()).unwrap(),
        frame_type: FrameType::ORIGIN,
        flags,
        stream_id: StreamId::new(stream).unwrap(),
    };
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
}

fn origins(c: &Connection) -> Vec<&str> {
    c.origin_set().unwrap().origins().collect()
}

#[test]
fn a_server_sends_and_the_client_keeps_the_origins() {
    let (mut c, mut s) = connected(h2_client(), Config::default());
    assert!(!c.origin_set().unwrap().is_initialized());
    s.send_origin(&["HTTPS://Other.example:443", "https://a.example:8443"])
        .unwrap();
    pump(&mut c, &mut s);
    // No event: the set is read from the connection.
    assert!(events(&mut c).is_empty());
    assert_eq!(
        origins(&c),
        [
            "https://a.example:8443",
            "https://example.com",
            "https://other.example"
        ]
    );
    let set = c.origin_set().unwrap();
    assert_eq!(set.contains("https://b.example"), Some(false));

    // A 421 response removes the origin of its request.
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    let misdirected = ResponseHead::new(StatusCode::MISDIRECTED_REQUEST);
    s.send_response(id, &misdirected, true).unwrap();
    pump(&mut c, &mut s);
    assert!(c.origin_misdirected("https://other.example"));
    assert!(!c.origin_misdirected("https://other.example"));
    assert_eq!(
        origins(&c),
        ["https://a.example:8443", "https://example.com"]
    );

    // An empty frame adds nothing.
    s.send_origin(&[]).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(origins(&c).len(), 2);
}

#[test]
fn a_server_refuses_what_the_frame_cannot_carry() {
    let (mut c, mut s) = connected(h2_client(), Config::default());
    for bad in ["example.com", "https://a/b", "ftp://a", "https://a:0"] {
        assert_eq!(s.send_origin(&[bad]), Err(SendError::InvalidOrigin));
    }
    let long = format!("https://{}", "a".repeat(16_400));
    assert_eq!(s.send_origin(&[&long]), Err(SendError::InvalidOrigin));
    assert_eq!(
        c.send_origin(&["https://a.example"]),
        Err(SendError::WrongRole)
    );
    // Nothing was queued for the refused frames.
    pump(&mut c, &mut s);
    assert!(!c.origin_set().unwrap().is_initialized());
}

#[test]
fn ignored_without_an_initial_origin() {
    // Over `h2c` (the default): frames are ignored, malformed or not.
    let mut p = Peer::client(Config::default());
    assert!(p.conn.origin_set().is_none());
    raw_origin(&mut p.out, 0, 0, &[0, 3, b'a']);
    raw_origin(&mut p.out, 0, 0, &[0, 1, b'a']);
    p.flush().unwrap();
    assert!(p.answer().is_empty());
    assert!(events(&mut p.conn).is_empty());
    assert!(!p.conn.origin_misdirected("https://example.com"));

    // An origin `OriginSet::new` refuses: the same.
    let config = Config {
        initial_origin: Some("http://example.com".into()),
        ..Config::default()
    };
    let p = Peer::client(config);
    assert!(p.conn.origin_set().is_none());

    // A server ignores the frame, and keeps no set.
    let mut p = Peer::server(h2_client());
    assert!(p.conn.origin_set().is_none());
    raw_origin(&mut p.out, 0, 0, &[0, 3, b'a']);
    p.flush().unwrap();
    assert!(p.answer().is_empty());
}

#[test]
fn a_client_ignores_what_it_must() {
    let mut p = Peer::client(h2_client());
    // On a stream other than 0, malformed or not.
    raw_origin(&mut p.out, 1, 0, &[0, 9, b'a']);
    raw_origin(&mut p.out, 1, 0, &[0, 1, b'a']);
    // With a reserved flag.
    let entry = b"\x00\x13https://b.example:1";
    raw_origin(&mut p.out, 0, 0x2, entry);
    p.flush().unwrap();
    assert!(p.answer().is_empty());
    assert!(!p.conn.origin_set().unwrap().is_initialized());
    // Entries that do not parse are skipped.
    raw_origin(&mut p.out, 0, 0, b"\x00\x03bad\x00\x13https://b.example:1");
    p.flush().unwrap();
    assert_eq!(
        origins(&p.conn),
        ["https://b.example:1", "https://example.com"]
    );
}

#[test]
fn a_malformed_frame_ends_the_connection() {
    // Unless a reserved flag makes the client ignore it.
    let mut p = Peer::client(h2_client());
    for flag in [0x1, 0x2, 0x4, 0x8] {
        raw_origin(&mut p.out, 0, flag, &[0, 3, b'a']);
    }
    p.flush().unwrap();
    assert!(p.answer().is_empty());
    assert!(!p.conn.origin_set().unwrap().is_initialized());
    raw_origin(&mut p.out, 0, 0x10, &[0, 3, b'a']);
    p.expect_goaway(ErrorCode::FRAME_SIZE_ERROR);
}
