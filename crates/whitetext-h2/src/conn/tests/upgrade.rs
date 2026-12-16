//! Connections started from an HTTP/1.1 upgrade to `h2c`.

use whitetext_core::{
    Method, PathAndQuery, RequestHead, ResponseHead, Scheme, StatusCode, Version,
};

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
    let mut s = Connection::server_upgraded(Config::default(), request.clone()).unwrap();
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
    let mut s = Connection::server_upgraded(Config::default(), request.clone()).unwrap();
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
        Connection::server_upgraded(Config::default(), h1_request(Method::GET, value)).map(|_| ())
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
        Connection::server_upgraded(Config::default(), connect),
        Err(UpgradeError::InvalidRequest(_))
    ));
    let mut two_hosts = h1_request(Method::GET, "");
    field(&mut two_hosts.headers, "host", "other.example");
    assert!(matches!(
        Connection::server_upgraded(Config::default(), two_hosts),
        Err(UpgradeError::InvalidRequest(_))
    ));
}

#[test]
fn upgraded_server_expects_the_preface() {
    let mut s =
        Connection::server_upgraded(Config::default(), h1_request(Method::GET, "")).unwrap();
    let err = s.recv(b"GET / HTTP/1.1\r\n\r\n").unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn upgraded_stream_is_half_closed() {
    let mut p = Peer {
        conn: Connection::server_upgraded(Config::default(), h1_request(Method::GET, "")).unwrap(),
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

#[test]
fn upgrade_request_is_checked() {
    let server = |edit: &dyn Fn(&mut RequestHead)| {
        let mut head = h1_request(Method::POST, "");
        edit(&mut head);
        Connection::server_upgraded(Config::default(), head).map(|_| ())
    };
    assert_eq!(server(&|_| {}), Ok(()));
    assert_eq!(
        server(&|h| field(&mut h.headers, "content-length", "0")),
        Ok(())
    );
    // Content would be read in HTTP/1.1 while stream 1 says it has none.
    for (name, value) in [("content-length", "5"), ("transfer-encoding", "chunked")] {
        assert!(matches!(
            server(&|h| field(&mut h.headers, name, value)),
            Err(UpgradeError::InvalidRequest(_))
        ));
    }
    assert!(matches!(
        server(&|h| h.version = Version::Http10),
        Err(UpgradeError::InvalidRequest(_))
    ));
    assert!(matches!(
        server(&|h| {
            h.headers.remove("upgrade");
            field(&mut h.headers, "upgrade", "websocket");
        }),
        Err(UpgradeError::InvalidRequest(_))
    ));
    assert!(matches!(
        server(&|h| {
            h.headers.remove("connection");
            field(&mut h.headers, "connection", "upgrade");
        }),
        Err(UpgradeError::InvalidRequest(_))
    ));
    // Exactly one HTTP2-Settings field (RFC 7540 §3.2.1).
    assert_eq!(
        server(&|h| {
            h.headers.remove("http2-settings");
        }),
        Err(UpgradeError::InvalidSettings)
    );
    assert_eq!(
        server(&|h| field(&mut h.headers, "http2-settings", "")),
        Err(UpgradeError::InvalidSettings)
    );
    // Tokens are matched case-insensitively, across fields.
    assert_eq!(
        server(&|h| {
            h.headers.remove("connection");
            h.headers.remove("upgrade");
            field(&mut h.headers, "connection", "keep-alive, UPGRADE");
            field(&mut h.headers, "connection", "Http2-Settings");
            field(&mut h.headers, "upgrade", "foo/1, H2C");
        }),
        Ok(())
    );
}

#[test]
fn upgrade_settings_match_the_preface() {
    let config = Config {
        header_table_size: 0,
        max_frame_size: 1 << 20,
        initial_window_size: 1000,
        ..Config::default()
    };
    let request = h1_request(Method::GET, &config.upgrade_settings());
    let mut s = Connection::server_upgraded(Config::default(), request.clone()).unwrap();
    let mut c = Connection::client_upgraded(config, &request);
    let preface = c.pending_transmit().to_vec();
    let after = &preface[frame::PREFACE.len()..];
    let Frame::Settings(sent) = frames(after)[0] else {
        panic!("no SETTINGS")
    };
    let field = request.headers.get("http2-settings").unwrap().as_bytes();
    let decoded = super::super::upgrade::tests_support::decode(field).unwrap();
    let from_field = frame::SettingsFrame::from_payload(&decoded).unwrap();
    assert_eq!(
        sent.iter().collect::<Vec<_>>(),
        from_field.iter().collect::<Vec<_>>()
    );

    // Several exchanges with the client's small window and table.
    events(&mut s);
    s.send_response(sid(1), &ResponseHead::new(StatusCode::OK), false)
        .unwrap();
    assert_eq!(s.send_capacity(sid(1)), 1000);
    assert_eq!(s.send_data(sid(1), &[1; 1000], true), Ok(1000));
    pump(&mut c, &mut s);
    events(&mut c);
    c.release_capacity(sid(1), 1000);
    for n in [3, 5, 7] {
        assert_eq!(c.send_request(&get("/again"), true), Ok(sid(n)));
        pump(&mut c, &mut s);
        events(&mut s);
        s.send_response(sid(n), &ResponseHead::new(StatusCode::OK), true)
            .unwrap();
        pump(&mut c, &mut s);
        assert!(matches!(
            &events(&mut c)[..],
            [Event::Response { stream_id, end_stream: true, .. }] if *stream_id == sid(n)
        ));
    }
    assert!(c.error().is_none() && s.error().is_none());
}
