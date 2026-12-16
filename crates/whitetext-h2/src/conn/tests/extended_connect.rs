//! Extended `CONNECT` (RFC 8441): the setting, the `:protocol`
//! pseudo-header field and the tunnel that follows a 2xx response.

use whitetext_core::{HeaderMap, Method, Protocol, ResponseHead, StatusCode};

use super::*;
use crate::conn::SendError;
use crate::frame::{Setting, SettingId};

fn enabled() -> Config {
    Config {
        enable_connect_protocol: true,
        ..Config::default()
    }
}

/// An extended `CONNECT` request for a WebSocket on `/chat`.
fn websocket() -> RequestHead {
    let mut head = get("/chat");
    head.method = Method::CONNECT;
    head.protocol = Some(Protocol::WEBSOCKET);
    field(&mut head.headers, "sec-websocket-version", "13");
    head
}

/// Whether `bytes` holds a `SETTINGS` frame with
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` 1.
fn advertises(bytes: &[u8]) -> bool {
    frames(bytes).iter().any(|f| {
        matches!(f, Frame::Settings(s) if s.iter()
            .any(|p| p == Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 1)))
    })
}

#[test]
fn only_an_enabling_server_advertises_the_setting() {
    assert!(advertises(Connection::server(enabled()).pending_transmit()));
    assert!(!advertises(
        Connection::server(Config::default()).pending_transmit()
    ));
    // The setting means nothing coming from a client (RFC 8441 §3).
    let client = Connection::client(enabled());
    let preface = &client.pending_transmit()[frame::PREFACE.len()..];
    assert!(!advertises(preface));
}

#[test]
fn websocket_tunnel_over_a_stream() {
    let mut c = Connection::client(Config::default());
    let mut s = Connection::server(enabled());
    assert!(!c.peer_settings_received());
    // Before the server's settings, the client cannot know.
    assert_eq!(
        c.send_request(&websocket(), false),
        Err(SendError::ExtendedConnectDisabled)
    );
    pump(&mut c, &mut s);
    events(&mut c);
    events(&mut s);
    assert!(c.peer_settings_received());
    assert!(c.peer_enables_connect_protocol());

    let id = c.send_request(&websocket(), false).unwrap();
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
    assert_eq!(head.method, Method::CONNECT);
    assert_eq!(head.protocol, Some(Protocol::WEBSOCKET));
    assert_eq!(head.scheme, Some(Scheme::HTTP));
    assert_eq!(head.path.as_ref().unwrap().as_str(), "/chat");
    assert_eq!(head.authority.as_ref().unwrap().as_str(), "example.com");
    assert_eq!(
        head.headers
            .get("sec-websocket-version")
            .unwrap()
            .as_bytes(),
        b"13"
    );

    // A 2xx response opens the tunnel, without content-length (RFC 9110
    // §9.3.6).
    for name in ["content-length", "transfer-encoding"] {
        let mut bad = ResponseHead::new(StatusCode::OK);
        field(&mut bad.headers, name, "0");
        assert!(matches!(
            s.send_response(id, &bad, false),
            Err(SendError::InvalidHead(_))
        ));
    }
    let ok = ResponseHead::new(StatusCode::OK);
    s.send_response(id, &ok, false).unwrap();
    // A tunnel carries DATA only (RFC 9113 §8.5).
    let trailers = HeaderMap::new();
    assert!(matches!(
        s.send_trailers(id, &trailers),
        Err(SendError::InvalidHead(_))
    ));
    assert!(matches!(
        c.send_trailers(id, &trailers),
        Err(SendError::InvalidHead(_))
    ));
    assert_eq!(s.send_data(id, b"from server", false), Ok(11));
    assert_eq!(c.send_data(id, b"from client", false), Ok(11));
    pump(&mut c, &mut s);
    let ev = events(&mut c);
    assert!(
        matches!(&ev[0], Event::Response { head, end_stream: false, .. }
        if head.status == StatusCode::OK)
    );
    assert_eq!(
        ev[1],
        Event::Data {
            stream_id: id,
            data: b"from server".to_vec(),
            end_stream: false,
        }
    );
    assert_eq!(
        events(&mut s),
        [Event::Data {
            stream_id: id,
            data: b"from client".to_vec(),
            end_stream: false,
        }]
    );
    // END_STREAM both ways closes the tunnel like a TCP close (RFC 8441
    // §5).
    c.send_data(id, &[], true).unwrap();
    s.send_data(id, &[], true).unwrap();
    pump(&mut c, &mut s);
    c.release_capacity(id, 11);
    s.release_capacity(id, 11);
    assert!(matches!(
        events(&mut c)[..],
        [Event::Data {
            end_stream: true,
            ..
        }]
    ));
    assert!(matches!(
        events(&mut s)[..],
        [Event::Data {
            end_stream: true,
            ..
        }]
    ));
}

#[test]
fn a_server_that_does_not_enable_it_is_not_sent_it() {
    let (mut c, _s) = connected(Config::default(), Config::default());
    assert!(c.peer_settings_received());
    assert!(!c.peer_enables_connect_protocol());
    assert_eq!(
        c.send_request(&websocket(), false),
        Err(SendError::ExtendedConnectDisabled)
    );
}

#[test]
fn invalid_extended_connect_heads_are_not_sent() {
    let (mut c, _s) = connected(Config::default(), enabled());
    let mut not_connect = websocket();
    not_connect.method = Method::GET;
    let mut no_path = websocket();
    no_path.path = None;
    let mut no_authority = websocket();
    no_authority.authority = None;
    let mut asterisk = websocket();
    asterisk.path = Some(PathAndQuery::ASTERISK);
    let mut length = websocket();
    field(&mut length.headers, "content-length", "3");
    for head in [not_connect, no_path, no_authority, asterisk, length] {
        assert!(
            matches!(c.send_request(&head, false), Err(SendError::InvalidHead(_))),
            "{head:?}"
        );
    }
}

#[test]
fn protocol_is_malformed_unless_enabled() {
    let fields = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "http"),
        (":authority", "example.com"),
        (":path", "/chat"),
    ];
    let mut p = Peer::server(Config::default());
    p.headers(1, &fields, false);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);

    let mut p = Peer::server(enabled());
    p.headers(1, &fields, false);
    p.flush().unwrap();
    assert!(
        matches!(&events(&mut p.conn)[..], [Event::Request { head, .. }]
        if head.protocol == Some(Protocol::WEBSOCKET))
    );
}

#[test]
fn malformed_extended_connect_requests_are_reset() {
    let cases: &[&[(&str, &str)]] = &[
        // :protocol with another method.
        &[
            (":method", "GET"),
            (":protocol", "websocket"),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        // Without :path or :scheme.
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "http"),
            (":authority", "example.com"),
        ],
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        // Without :authority.
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "http"),
            (":path", "/"),
        ],
        // Not a token, empty, or repeated.
        &[
            (":method", "CONNECT"),
            (":protocol", "web socket"),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        &[
            (":method", "CONNECT"),
            (":protocol", ""),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":protocol", "websocket"),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        // The path `*` belongs to OPTIONS only.
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "*"),
        ],
    ];
    for (i, case) in cases.iter().enumerate() {
        let mut p = Peer::server(enabled());
        p.headers(1, case, false);
        p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
        assert!(events(&mut p.conn).is_empty(), "case {i}");
    }
}

#[test]
fn the_setting_cannot_be_turned_off() {
    let mut p = Peer::client(Config::default());
    let on = Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 1);
    frame::encode_settings(&mut p.out, &[on]).unwrap();
    p.flush().unwrap();
    assert!(p.conn.peer_enables_connect_protocol());
    // Repeating 1 is fine.
    frame::encode_settings(&mut p.out, &[on]).unwrap();
    p.flush().unwrap();
    let off = Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 0);
    frame::encode_settings(&mut p.out, &[off]).unwrap();
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn plain_connect_still_has_no_scheme_or_path() {
    // Extended CONNECT being on does not change CONNECT without
    // :protocol (RFC 9113 §8.5).
    let mut p = Peer::server(enabled());
    p.headers(
        1,
        &[
            (":method", "CONNECT"),
            (":scheme", "http"),
            (":authority", "a:1"),
            (":path", "/"),
        ],
        false,
    );
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    let mut p = Peer::server(enabled());
    p.headers(1, &[(":method", "CONNECT"), (":authority", "a:1")], false);
    p.flush().unwrap();
    assert!(
        matches!(&events(&mut p.conn)[..], [Event::Request { head, .. }]
        if head.protocol.is_none() && head.path.is_none())
    );
}

/// A client under test that sent an extended `CONNECT` on stream 1 to a
/// scripted server that enabled it.
fn client_in_tunnel() -> Peer {
    let mut p = Peer {
        conn: Connection::client(Config::default()),
        encoder: Encoder::default(),
        out: Vec::new(),
    };
    let on = Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 1);
    frame::encode_settings(&mut p.out, &[on]).unwrap();
    p.flush().unwrap();
    p.answer();
    events(&mut p.conn);
    assert_eq!(p.conn.send_request(&websocket(), false), Ok(sid(1)));
    p.answer();
    p
}

#[test]
fn a_client_ignores_content_length_in_a_2xx_answer() {
    let mut p = client_in_tunnel();
    p.headers(1, &[(":status", "200"), ("content-length", "0")], false);
    p.data(1, b"tunnel data", false);
    p.flush().unwrap();
    let ev = events(&mut p.conn);
    assert!(
        matches!(&ev[..], [Event::Response { .. }, Event::Data { data, .. }]
        if data == b"tunnel data"),
        "{ev:?}"
    );
}

#[test]
fn trailers_on_a_tunnel_are_malformed() {
    // A client receiving them after a 2xx response.
    let mut p = client_in_tunnel();
    p.headers(1, &[(":status", "200")], false);
    p.flush().unwrap();
    events(&mut p.conn);
    p.headers(1, &[("x-trailer", "1")], true);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);

    // After another answer, the stream is an ordinary response.
    let mut p = client_in_tunnel();
    p.headers(1, &[(":status", "404")], false);
    p.headers(1, &[("x-trailer", "1")], true);
    p.flush().unwrap();
    assert!(matches!(
        &events(&mut p.conn)[..],
        [Event::Response { .. }, Event::Trailers { .. }]
    ));

    // A server receiving them on a CONNECT request.
    let mut p = Peer::server(enabled());
    p.headers(
        1,
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "/chat"),
        ],
        false,
    );
    p.headers(1, &[("x-trailer", "1")], true);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn content_length_in_a_connect_request_is_malformed() {
    for (length, end_stream) in [("1", false), ("5", true)] {
        let mut p = Peer::server(enabled());
        p.headers(
            1,
            &[
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "http"),
                (":authority", "example.com"),
                (":path", "/chat"),
                ("content-length", length),
            ],
            end_stream,
        );
        p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
        assert!(events(&mut p.conn).is_empty());
    }
}
