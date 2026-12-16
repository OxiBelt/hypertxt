//! A client and a server of this crate talking to each other.

use whitetext_core::{HeaderMap, Method, ResponseHead, StatusCode, Version};

use super::*;
use crate::conn::SendError;

fn ok() -> ResponseHead {
    ResponseHead::new(StatusCode::OK)
}

#[test]
fn request_response_with_content_and_trailers() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let mut req = get("/hello?x=1");
    req.method = Method::POST;
    field(&mut req.headers, "content-length", "5");
    field(&mut req.headers, "connection", "keep-alive");
    field(&mut req.headers, "x-custom", "a");
    let id = c.send_request(&req, false).unwrap();
    assert_eq!(id, sid(1));
    assert_eq!(c.send_data(id, b"hello", true), Ok(5));
    pump(&mut c, &mut s);

    let ev = events(&mut s);
    let Event::Request {
        stream_id,
        head,
        end_stream: false,
    } = &ev[0]
    else {
        panic!("{ev:?}")
    };
    assert_eq!(*stream_id, id);
    assert_eq!(head.method, Method::POST);
    assert_eq!(head.version, Version::Http2);
    assert_eq!(head.path.as_ref().unwrap().as_str(), "/hello?x=1");
    assert_eq!(head.authority.as_ref().unwrap().as_str(), "example.com");
    assert_eq!(head.headers.get("x-custom").unwrap().as_bytes(), b"a");
    // The connection-specific field was not sent.
    assert!(head.headers.get("connection").is_none());
    assert_eq!(
        ev[1],
        Event::Data {
            stream_id: id,
            data: b"hello".to_vec(),
            end_stream: true,
        }
    );
    s.release_capacity(id, 5);

    let mut resp = ok();
    field(&mut resp.headers, "content-type", "text/plain");
    s.send_response(id, &resp, false).unwrap();
    assert_eq!(s.send_data(id, b"world", false), Ok(5));
    let mut trailers = HeaderMap::new();
    field(&mut trailers, "x-checksum", "42");
    s.send_trailers(id, &trailers).unwrap();
    pump(&mut c, &mut s);

    let ev = events(&mut c);
    assert!(
        matches!(&ev[0], Event::Response { head, end_stream: false, .. } if head.status == StatusCode::OK)
    );
    assert!(matches!(&ev[1], Event::Data { data, end_stream: false, .. } if data == b"world"));
    assert_eq!(
        ev[2],
        Event::Trailers {
            stream_id: id,
            trailers,
        }
    );
    c.release_capacity(id, 5);
    // Both sides forgot the stream.
    assert!(c.streams.is_empty() && s.streams.is_empty());
}

#[test]
fn interim_responses_and_head_requests() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let mut req = get("/");
    req.method = Method::HEAD;
    let id = c.send_request(&req, true).unwrap();
    pump(&mut c, &mut s);
    assert!(matches!(
        events(&mut s)[0],
        Event::Request {
            end_stream: true,
            ..
        }
    ));
    s.send_response(
        id,
        &ResponseHead::new(StatusCode::from_u16(103).unwrap()),
        false,
    )
    .unwrap();
    assert!(matches!(
        s.send_response(
            id,
            &ResponseHead::new(StatusCode::from_u16(100).unwrap()),
            true
        ),
        Err(SendError::InvalidHead(_))
    ));
    let mut resp = ok();
    // A HEAD response announces a length but has no content.
    field(&mut resp.headers, "content-length", "1234");
    s.send_response(id, &resp, true).unwrap();
    pump(&mut c, &mut s);
    let ev = events(&mut c);
    assert!(matches!(&ev[0], Event::Informational { head, .. } if head.status.as_u16() == 103));
    assert!(matches!(
        &ev[1],
        Event::Response {
            end_stream: true,
            ..
        }
    ));
    assert!(c.streams.is_empty() && s.streams.is_empty());
}

#[test]
fn flow_control_holds_back_until_released() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let body = vec![7u8; 200_000];
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.send_response(id, &ok(), false).unwrap();
    // The stream window of 65,535 limits the first write.
    let mut sent = s.send_data(id, &body, true).unwrap();
    assert_eq!(sent, 65_535);
    assert_eq!(s.send_capacity(id), 0);
    pump(&mut c, &mut s);
    let mut received = 0;
    let mut ended = false;
    while !ended {
        for e in events(&mut c) {
            if let Event::Data {
                data, end_stream, ..
            } = e
            {
                received += data.len();
                // Released as the application consumes it.
                c.release_capacity(id, data.len());
                ended = end_stream;
            }
        }
        pump(&mut c, &mut s);
        if sent < body.len() {
            sent += s.send_data(id, &body[sent..], true).unwrap();
            pump(&mut c, &mut s);
        }
    }
    assert_eq!(received, body.len());
    assert!(c.streams.is_empty() && s.streams.is_empty());
}

#[test]
fn unreleased_data_blocks_the_peer() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.send_response(id, &ok(), false).unwrap();
    assert_eq!(s.send_data(id, &[0; 70_000], false), Ok(65_535));
    pump(&mut c, &mut s);
    events(&mut c);
    // Nothing released: still no capacity.
    assert_eq!(s.send_capacity(id), 0);
    // Releasing more than was delivered counts only what was delivered.
    c.release_capacity(id, 1 << 30);
    pump(&mut c, &mut s);
    assert_eq!(s.send_capacity(id), 65_535);
}

#[test]
fn concurrency_limit_of_the_peer() {
    let server = Config {
        max_concurrent_streams: 1,
        ..Config::default()
    };
    let (mut c, mut s) = connected(Config::default(), server);
    assert_eq!(c.peer_max_concurrent_streams(), 1);
    let id = c.send_request(&get("/"), true).unwrap();
    assert!(!c.can_open_stream());
    assert_eq!(
        c.send_request(&get("/"), true),
        Err(SendError::ConcurrencyLimit)
    );
    pump(&mut c, &mut s);
    s.send_response(id, &ok(), true).unwrap();
    pump(&mut c, &mut s);
    assert!(c.can_open_stream());
    assert_eq!(c.send_request(&get("/"), true), Ok(sid(3)));
}

#[test]
fn larger_windows_and_frames() {
    let config = Config {
        initial_window_size: 1 << 20,
        connection_window_size: 4 << 20,
        max_frame_size: 1 << 20,
        header_table_size: 0,
        ..Config::default()
    };
    let (mut c, mut s) = connected(config.clone(), config);
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.send_response(id, &ok(), false).unwrap();
    assert_eq!(s.send_data(id, &[1; 1 << 20], true), Ok(1 << 20));
    pump(&mut c, &mut s);
    let ev = events(&mut c);
    // One frame of 1 MiB.
    assert!(matches!(&ev[1], Event::Data { data, end_stream: true, .. } if data.len() == 1 << 20));
}

#[test]
fn reset_by_the_application() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let id = c.send_request(&get("/"), false).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    c.reset_stream(id, ErrorCode::CANCEL).unwrap();
    assert_eq!(c.send_data(id, b"x", true), Err(SendError::InvalidStream));
    pump(&mut c, &mut s);
    assert_eq!(
        events(&mut s),
        [Event::Reset {
            stream_id: id,
            error_code: ErrorCode::CANCEL,
            remote: true,
        }]
    );
    // A late response from the server is ignored by the client.
    assert_eq!(
        s.send_response(id, &ok(), true),
        Err(SendError::InvalidStream)
    );
    assert!(c.streams.is_empty() && s.streams.is_empty());
}

#[test]
fn graceful_shutdown() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let a = c.send_request(&get("/a"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.go_away().unwrap();
    // A request racing with GOAWAY is ignored by the server and refused.
    let b = c.send_request(&get("/b"), true).unwrap();
    pump(&mut c, &mut s);
    assert!(events(&mut s).is_empty());
    let ev = events(&mut c);
    assert!(
        matches!(&ev[0], Event::GoAway { last_stream_id, error_code: ErrorCode::NO_ERROR, .. } if *last_stream_id == a)
    );
    assert_eq!(
        ev[1],
        Event::Reset {
            stream_id: b,
            error_code: ErrorCode::REFUSED_STREAM,
            remote: true,
        }
    );
    assert_eq!(c.send_request(&get("/c"), true), Err(SendError::Closed));
    assert!(!s.is_closed());
    s.send_response(a, &ok(), true).unwrap();
    pump(&mut c, &mut s);
    assert!(s.is_closed() && c.is_closed());
}

#[test]
fn ping_round_trip() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    c.ping(*b"pingpong").unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        events(&mut c),
        [Event::PingAck {
            payload: *b"pingpong"
        }]
    );
    assert!(events(&mut s).is_empty());
}

#[test]
fn roles_and_heads_are_checked() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    assert_eq!(s.send_request(&get("/"), true), Err(SendError::WrongRole));
    assert_eq!(
        c.send_response(sid(1), &ok(), true),
        Err(SendError::WrongRole)
    );
    let mut no_scheme = get("/");
    no_scheme.scheme = None;
    assert!(matches!(
        c.send_request(&no_scheme, true),
        Err(SendError::InvalidHead(_))
    ));
    // Extended CONNECT needs the feature.
    #[cfg(not(feature = "extended-connect"))]
    {
        let mut extended = get("/");
        extended.method = Method::CONNECT;
        extended.protocol = Some(whitetext_core::Protocol::WEBSOCKET);
        assert!(matches!(
            c.send_request(&extended, false),
            Err(SendError::InvalidHead(_))
        ));
    }
    let mut connect = get("/");
    connect.method = Method::CONNECT;
    connect.scheme = None;
    connect.path = None;
    // RFC 9113 §8.5: a host and a port.
    assert!(matches!(
        c.send_request(&connect, false),
        Err(SendError::InvalidHead(_))
    ));
    connect.authority = Some(Authority::from_bytes(b"example.com:443").unwrap());
    let id = c.send_request(&connect, false).unwrap();
    pump(&mut c, &mut s);
    let ev = events(&mut s);
    assert!(matches!(&ev[0], Event::Request { stream_id, head, .. }
        if *stream_id == id && head.method == Method::CONNECT && head.path.is_none()));
    // A host field stands in for a missing authority.
    let mut host = get("/");
    host.authority = None;
    field(&mut host.headers, "host", "other.example:8080");
    c.send_request(&host, true).unwrap();
    pump(&mut c, &mut s);
    let ev = events(&mut s);
    assert!(matches!(&ev[0], Event::Request { head, .. }
        if head.authority.as_ref().unwrap().as_str() == "other.example:8080"
            && head.headers.get("host").is_none()));
}

#[test]
fn settings_change_adjusts_send_windows() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.send_response(id, &ok(), false).unwrap();
    // The client lowers its window to 1,000 by hand.
    let mut out = Vec::new();
    frame::encode_settings(
        &mut out,
        &[frame::Setting::new(
            frame::SettingId::INITIAL_WINDOW_SIZE,
            1_000,
        )],
    )
    .unwrap();
    s.recv(&out).unwrap();
    assert_eq!(s.send_capacity(id), 1_000);
    assert_eq!(s.send_data(id, &[0; 5_000], false), Ok(1_000));
    let mut out = Vec::new();
    frame::encode_settings(
        &mut out,
        &[frame::Setting::new(
            frame::SettingId::INITIAL_WINDOW_SIZE,
            500,
        )],
    )
    .unwrap();
    s.recv(&out).unwrap();
    // The window went negative: -500.
    assert_eq!(s.send_capacity(id), 0);
}
