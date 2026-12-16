use super::*;
use whitetext_core::{HeaderValue, Uri};

fn get(target: &str) -> RequestHead {
    RequestHead::from_uri(Method::GET, Uri::from_bytes(target.as_bytes()).unwrap())
}

fn events(conn: &mut ClientConnection) -> Vec<ClientEvent> {
    let mut events = Vec::new();
    while let Some(event) = conn.poll_event().unwrap() {
        events.push(event);
    }
    events
}

fn output(conn: &mut ClientConnection) -> String {
    String::from_utf8(conn.take_output()).unwrap()
}

fn status(event: &ClientEvent) -> u16 {
    match event {
        ClientEvent::Response(head) | ClientEvent::Informational(head) => head.status.as_u16(),
        other => panic!("not a response: {other:?}"),
    }
}

#[test]
fn keep_alive_exchanges() {
    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/a")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert_eq!(output(&mut conn), "GET /a HTTP/1.1\r\nhost: h\r\n\r\n");
    assert!(!conn.is_ready());
    conn.receive(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab");
    let got = events(&mut conn);
    assert_eq!(
        (status(&got[0]), &got[1]),
        (200, &ClientEvent::Data(b"ab".to_vec()))
    );
    conn.receive(b"c");
    assert_eq!(
        events(&mut conn),
        [
            ClientEvent::Data(b"c".to_vec()),
            ClientEvent::End(HeaderMap::new())
        ]
    );
    assert!(conn.is_ready());
    conn.send_request(get("http://h/b")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 204 No Content\r\n\r\n");
    assert_eq!(events(&mut conn).len(), 2);
    assert!(conn.is_ready());
    conn.receive_eof();
    assert!(conn.poll_event().unwrap().is_none());
    assert!(conn.is_closed());
}

#[test]
fn request_bodies() {
    let mut conn = ClientConnection::new();
    let mut head = RequestHead::from_uri(Method::POST, Uri::from_bytes(b"http://h/").unwrap());
    head.headers.append(
        HeaderName::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    conn.send_request(head).unwrap();
    conn.send_data(b"hello").unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert_eq!(
        output(&mut conn),
        "POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    );
    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    assert_eq!(
        conn.send_data(b"x").unwrap_err().kind(),
        ErrorKind::User(UserError::BodyNotAllowed)
    );
}

#[test]
fn chunked_and_close_delimited_responses() {
    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nA: b\r\n\r\n",
    );
    let got = events(&mut conn);
    assert_eq!(got[1], ClientEvent::Data(b"hi".to_vec()));
    assert!(matches!(&got[2], ClientEvent::End(t) if t.get("a").unwrap() == "b"));
    assert!(conn.is_ready());

    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 200 OK\r\n\r\nuntil close");
    let got = events(&mut conn);
    assert_eq!(got[1], ClientEvent::Data(b"until close".to_vec()));
    conn.receive_eof();
    assert_eq!(events(&mut conn), [ClientEvent::End(HeaderMap::new())]);
    assert!(conn.is_closed());
}

#[test]
fn head_and_close_responses() {
    let mut conn = ClientConnection::new();
    let mut head = get("http://h/");
    head.method = Method::HEAD;
    conn.send_request(head).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n");
    assert_eq!(events(&mut conn).len(), 2);
    assert!(conn.is_closed());
    assert_eq!(
        conn.send_request(get("http://h/")).unwrap_err().kind(),
        ErrorKind::User(UserError::Closed)
    );
}

#[test]
fn http10_response_closes_unless_keep_alive() {
    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
    events(&mut conn);
    assert!(conn.is_closed());
    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n");
    events(&mut conn);
    assert!(conn.is_ready());
}

#[test]
fn expect_continue_and_early_final_response() {
    let mut conn = ClientConnection::new();
    let mut head = RequestHead::from_uri(Method::PUT, Uri::from_bytes(b"http://h/").unwrap());
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(2));
    head.headers
        .append(HeaderName::EXPECT, HeaderValue::from_static("100-continue"));
    conn.send_request(head.clone()).unwrap();
    conn.receive(b"HTTP/1.1 100 Continue\r\n\r\n");
    let got = events(&mut conn);
    assert!(matches!(&got[0], ClientEvent::Informational(h) if h.status == StatusCode::CONTINUE));
    conn.send_data(b"ok").unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(events(&mut conn).len(), 2);
    assert!(conn.is_ready());

    conn.send_request(head).unwrap();
    conn.receive(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(events(&mut conn).len(), 2);
    assert!(!conn.is_ready(), "the request body is unsent");
    conn.close();
    assert!(conn.is_closed());
}

#[test]
fn upgrade_and_connect() {
    let mut conn = ClientConnection::new();
    let mut head = get("http://h/");
    head.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
    head.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("websocket"));
    conn.send_request(head).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x00");
    let got = events(&mut conn);
    assert_eq!(got.len(), 1);
    assert_eq!(status(&got[0]), 101);
    let upgraded = conn.take_upgraded().unwrap();
    assert_eq!(upgraded.input, b"\x81\x00");

    let mut conn = ClientConnection::new();
    let mut head = RequestHead::new(Method::CONNECT, whitetext_core::PathAndQuery::ROOT);
    head.path = None;
    head.authority = Some(whitetext_core::Authority::from_bytes(b"h:443").unwrap());
    conn.send_request(head).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert_eq!(
        output(&mut conn),
        "CONNECT h:443 HTTP/1.1\r\nhost: h:443\r\n\r\n"
    );
    conn.receive(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    assert_eq!(events(&mut conn).len(), 1);
    assert!(conn.is_upgraded());
}

#[test]
fn peer_errors() {
    let mut conn = ClientConnection::new();
    conn.receive(b"HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(
        conn.poll_event().unwrap_err().kind(),
        ErrorKind::UnexpectedData
    );
    assert!(conn.is_closed());

    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
    assert_eq!(
        conn.poll_event().unwrap_err().kind(),
        ErrorKind::UnexpectedData
    );

    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab");
    events(&mut conn);
    conn.receive_eof();
    assert_eq!(
        conn.poll_event().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );

    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 200");
    conn.receive_eof();
    assert_eq!(
        conn.poll_event().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn absolute_form_for_proxies() {
    let mut conn = ClientConnection::with_options(Limits::DEFAULT, TargetForm::Absolute);
    conn.send_request(get("http://h:8/x")).unwrap();
    assert_eq!(
        output(&mut conn),
        "GET http://h:8/x HTTP/1.1\r\nhost: h:8\r\n\r\n"
    );
}

#[test]
fn early_bytes_poison_the_connection() {
    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.take_output();
    conn.receive(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil",
    );
    assert_eq!(conn.poll_event().unwrap().map(|e| status(&e)), Some(200));
    assert_eq!(
        conn.poll_event().unwrap(),
        Some(ClientEvent::End(HeaderMap::new()))
    );
    assert!(!conn.is_ready());
    assert_eq!(
        conn.send_request(get("http://h/")).unwrap_err().kind(),
        ErrorKind::UnexpectedData
    );
    assert!(conn.is_closed());
    assert!(!conn.has_output());
}

#[test]
fn server_close_is_noticed_before_sending() {
    let mut conn = ClientConnection::new();
    conn.send_request(get("http://h/")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    events(&mut conn);
    conn.receive_eof();
    assert!(!conn.is_ready());
    assert!(conn.send_request(get("http://h/")).is_err());
    assert!(conn.is_closed());
}

#[test]
fn refused_request_writes_nothing() {
    let mut conn = ClientConnection::new();
    let mut head = get("http://h/");
    head.method = Method::CONNECT;
    head.authority = None;
    head.headers
        .append(HeaderName::HOST, HeaderValue::from_static("h"));
    assert!(conn.send_request(head).is_err());
    assert!(!conn.has_output());
    conn.send_request(get("http://h/")).unwrap();
    assert_eq!(output(&mut conn), "GET / HTTP/1.1\r\nhost: h\r\n\r\n");
}

#[test]
fn http10_upgrade_is_not_requested() {
    let mut conn = ClientConnection::new();
    let mut head = get("http://h/");
    head.version = Version::Http10;
    head.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
    head.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("x"));
    conn.send_request(head).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.receive(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
    assert_eq!(
        conn.poll_event().unwrap_err().kind(),
        ErrorKind::UnexpectedData
    );
}

fn connect(authority: &str) -> RequestHead {
    let mut head = RequestHead::new(Method::CONNECT, whitetext_core::PathAndQuery::ROOT);
    head.path = None;
    head.authority = Some(whitetext_core::Authority::from_bytes(authority.as_bytes()).unwrap());
    head
}

#[test]
fn no_tunnel_bytes_before_the_switch() {
    // RFC 9931 §8: nothing but the request head goes out before the 2xx.
    let mut conn = ClientConnection::new();
    conn.send_request(connect("h:443")).unwrap();
    assert_eq!(
        conn.send_data(b"POST /upload HTTP/1.1\r\n")
            .unwrap_err()
            .kind(),
        ErrorKind::User(UserError::BodyNotAllowed)
    );
    conn.finish(&HeaderMap::new()).unwrap();
    assert!(conn.send_data(b"x").is_err());
    assert!(conn.take_upgraded().is_none());
    assert_eq!(
        output(&mut conn),
        "CONNECT h:443 HTTP/1.1\r\nhost: h:443\r\n\r\n"
    );
}

#[test]
fn connect_request_has_no_content() {
    for (name, value) in [
        (HeaderName::CONTENT_LENGTH, "5"),
        (HeaderName::CONTENT_LENGTH, "0"),
        (HeaderName::TRANSFER_ENCODING, "chunked"),
    ] {
        let mut conn = ClientConnection::new();
        let mut head = connect("h:443");
        head.headers.append(name, HeaderValue::from_static(value));
        assert_eq!(
            conn.send_request(head).unwrap_err().kind(),
            ErrorKind::User(UserError::InvalidHead)
        );
        assert!(!conn.has_output());
        assert!(conn.is_ready());
    }
}

#[test]
fn refused_connect_closes() {
    let mut conn = ClientConnection::new();
    conn.send_request(connect("h:443")).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    conn.take_output();
    conn.receive(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n");
    let got = events(&mut conn);
    assert_eq!(status(&got[0]), 407);
    assert_eq!(got[1], ClientEvent::End(HeaderMap::new()));
    assert!(conn.is_closed());
    assert!(!conn.is_upgraded());
    assert!(conn.take_upgraded().is_none());
    assert!(conn.send_request(get("http://h/")).is_err());
}

#[test]
fn refused_upgrade_continues_in_http11() {
    let mut conn = ClientConnection::new();
    let mut head = get("http://h/");
    head.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
    head.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("websocket"));
    conn.send_request(head).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert!(conn.take_upgraded().is_none());
    conn.take_output();
    conn.receive(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(events(&mut conn).len(), 2);
    assert!(!conn.is_upgraded());
    assert!(conn.is_ready());
    conn.send_request(get("http://h/next")).unwrap();
    assert_eq!(output(&mut conn), "GET /next HTTP/1.1\r\nhost: h\r\n\r\n");
}
