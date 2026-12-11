//! Connections started from an HTTP/1.1 upgrade to `h2c`.

use hypertxt_core::{Method, PathAndQuery, RequestHead, ResponseHead, Scheme, StatusCode, Version};

use super::*;
use crate::conn::UpgradeError;
use crate::frame::{Setting, SettingId};

/// An HTTP/1.1 upgrade request as a server receives it: origin form, with
/// `host` and the fields of the upgrade.
fn h1_request(method: Method, settings: &str) -> RequestHead {
    let mut head = RequestHead::new(method, PathAndQuery::from_bytes(b"/index?q=1").unwrap());
    head.version = Version::Http11;
    field(&mut head.headers, "host", "example.com:8080");
    field(
        &mut head.headers,
        "connection",
        "Upgrade, HTTP2-Settings, X-Hop",
    );
    field(&mut head.headers, "upgrade", "h2c");
    field(&mut head.headers, "http2-settings", settings);
    field(&mut head.headers, "x-hop", "dropped");
    field(&mut head.headers, "keep-alive", "timeout=5");
    field(&mut head.headers, "te", "gzip");
    field(&mut head.headers, "x-kept", "1");
    head
}

fn settings_payload(settings: &[Setting]) -> String {
    let payload: Vec<u8> = settings.iter().flat_map(Setting::encode).collect();
    super::super::upgrade::tests_support::encode(&payload)
}

#[test]
fn upgraded_exchange() {
    let client_config = Config {
        max_frame_size: 20_000,
        initial_window_size: 100_000,
        ..Config::default()
    };
    let settings = client_config.upgrade_settings();
    let request = h1_request(Method::GET, &settings);
    let mut s =
        Connection::server_upgraded(Config::default(), settings.as_bytes(), request.clone())
            .unwrap();
    let mut c = Connection::client_upgraded(client_config, &request);

    let ev = events(&mut s);
    let [
        Event::Request {
            stream_id,
            head,
            end_stream: true,
        },
    ] = &ev[..]
    else {
        panic!("{ev:?}")
    };
    assert_eq!(*stream_id, sid(1));
    assert_eq!(head.method, Method::GET);
    assert_eq!(head.version, Version::Http2);
    assert_eq!(head.scheme, Some(Scheme::HTTP));
    assert_eq!(
        head.authority.as_ref().unwrap().as_str(),
        "example.com:8080"
    );
    assert_eq!(head.path.as_ref().unwrap().as_str(), "/index?q=1");
    let names: Vec<&str> = head.headers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["x-kept"]);

    // The client's settings apply before its preface arrives: the server
    // frames its data at the client's larger frame size, within the
    // connection window of 65,535.
    s.send_response(sid(1), &ResponseHead::new(StatusCode::OK), false)
        .unwrap();
    assert_eq!(s.send_capacity(sid(1)), 65_535);
    assert_eq!(s.send_data(sid(1), &[7; 30_000], true), Ok(30_000));
    let out = s.pending_transmit().to_vec();
    let sizes: Vec<usize> = frames(&out)
        .iter()
        .filter_map(|f| match f {
            Frame::Data(d) => Some(d.data.len()),
            _ => None,
        })
        .collect();
    assert_eq!(sizes, [20_000, 10_000]);
    // The server preface comes first.
    assert!(matches!(frames(&out)[0], Frame::Settings(s) if !s.is_ack()));

    pump(&mut c, &mut s);
    let ev = events(&mut c);
    assert_eq!(ev[0], Event::SettingsChanged);
    assert!(matches!(
        &ev[1],
        Event::Response { stream_id, head, end_stream: false }
            if *stream_id == sid(1) && head.status == StatusCode::OK
    ));
    let received: usize = ev[2..]
        .iter()
        .map(|e| match e {
            Event::Data { data, .. } => data.len(),
            other => panic!("{other:?}"),
        })
        .sum();
    assert_eq!(received, 30_000);
    assert_eq!(events(&mut s), [Event::SettingsChanged]);

    // The next request opens stream 3.
    assert_eq!(c.send_request(&get("/next"), true), Ok(sid(3)));
    pump(&mut c, &mut s);
    assert!(matches!(
        &events(&mut s)[..],
        [Event::Request { stream_id, .. }] if *stream_id == sid(3)
    ));
}

#[test]
fn upgraded_head_request_has_no_content() {
    let config = Config::default();
    let settings = config.upgrade_settings();
    let request = h1_request(Method::HEAD, &settings);
    let mut s =
        Connection::server_upgraded(Config::default(), settings.as_bytes(), request.clone())
            .unwrap();
    let mut c = Connection::client_upgraded(config, &request);
    events(&mut s);
    let mut head = ResponseHead::new(StatusCode::OK);
    field(&mut head.headers, "content-length", "10");
    s.send_response(sid(1), &head, true).unwrap();
    pump(&mut c, &mut s);
    let ev = events(&mut c);
    assert!(matches!(
        &ev[1],
        Event::Response { end_stream: true, head, .. } if head.status == StatusCode::OK
    ));
    assert!(c.error().is_none());
}

#[test]
fn settings_field_is_checked() {
    let server = |value: &str| {
        Connection::server_upgraded(
            Config::default(),
            value.as_bytes(),
            h1_request(Method::GET, value),
        )
        .map(|_| ())
    };
    assert_eq!(server(""), Ok(()));
    assert_eq!(server("AAMAAABkAAQAAP__"), Ok(()));
    assert_eq!(
        server("AAMAAABkAAQAAP//"),
        Err(UpgradeError::InvalidSettings)
    );
    assert_eq!(server("AAMA"), Err(UpgradeError::InvalidSettings));
    assert_eq!(
        server(&"A".repeat(2048)),
        Err(UpgradeError::InvalidSettings)
    );
    let push = settings_payload(&[Setting::new(SettingId::ENABLE_PUSH, 2)]);
    assert_eq!(server(&push), Err(UpgradeError::InvalidSettings));
    let window = settings_payload(&[Setting::new(SettingId::INITIAL_WINDOW_SIZE, 1 << 31)]);
    assert_eq!(server(&window), Err(UpgradeError::InvalidSettings));

    let mut connect = h1_request(Method::CONNECT, "");
    connect.path = None;
    assert!(matches!(
        Connection::server_upgraded(Config::default(), b"", connect),
        Err(UpgradeError::InvalidRequest(_))
    ));
    let mut two_hosts = h1_request(Method::GET, "");
    field(&mut two_hosts.headers, "host", "other.example");
    assert!(matches!(
        Connection::server_upgraded(Config::default(), b"", two_hosts),
        Err(UpgradeError::InvalidRequest(_))
    ));
}

#[test]
fn upgraded_server_expects_the_preface() {
    let mut s =
        Connection::server_upgraded(Config::default(), b"", h1_request(Method::GET, "")).unwrap();
    let err = s.recv(b"GET / HTTP/1.1\r\n\r\n").unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn upgraded_stream_is_half_closed() {
    let mut p = Peer {
        conn: Connection::server_upgraded(Config::default(), b"", h1_request(Method::GET, ""))
            .unwrap(),
        encoder: Encoder::default(),
        out: frame::PREFACE.to_vec(),
    };
    frame::encode_settings(&mut p.out, &[]).unwrap();
    p.flush().unwrap();
    p.answer();
    events(&mut p.conn);
    // Stream 1 counts as opened by the peer: GOAWAY names it.
    p.conn.go_away().unwrap();
    let answer = p.answer();
    assert!(
        frames(&answer)
            .iter()
            .any(|f| matches!(f, Frame::GoAway(g) if g.last_stream_id == sid(1)))
    );
    // Data on the half-closed stream is a stream error.
    p.data(1, b"late", false);
    p.expect_reset(1, ErrorCode::STREAM_CLOSED);
}
