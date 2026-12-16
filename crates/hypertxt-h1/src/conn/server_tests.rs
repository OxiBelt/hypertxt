use super::*;
use crate::ErrorKind;
use whitetext_core::PathAndQuery;

fn events(conn: &mut ServerConnection) -> Vec<ServerEvent> {
    let mut events = Vec::new();
    while let Some(event) = conn.poll_event().unwrap() {
        events.push(event);
    }
    events
}

fn output(conn: &mut ServerConnection) -> String {
    String::from_utf8(conn.take_output()).unwrap()
}

fn path(event: &ServerEvent) -> &str {
    match event {
        ServerEvent::Request(head) => head.path.as_ref().map_or("", PathAndQuery::as_str),
        other => panic!("not a request: {other:?}"),
    }
}

fn respond(conn: &mut ServerConnection, status: StatusCode, body: &[u8]) {
    let mut head = ResponseHead::new(status);
    head.headers.append(
        HeaderName::CONTENT_LENGTH,
        HeaderValue::from_u64(body.len() as u64),
    );
    conn.send_response(head).unwrap();
    conn.send_data(body).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n");
    let first = events(&mut conn);
    assert_eq!(first.len(), 2);
    assert_eq!(path(&first[0]), "/a");
    assert_eq!(first[1], ServerEvent::End(HeaderMap::new()));
    // The second request waits for the first response.
    assert!(conn.poll_event().unwrap().is_none());
    respond(&mut conn, StatusCode::OK, b"hi");
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi"
    );
    let second = events(&mut conn);
    assert_eq!(path(&second[0]), "/b");
    respond(&mut conn, StatusCode::OK, b"");
    assert!(conn.is_idle() && !conn.is_closed());
    conn.receive_eof();
    assert!(conn.poll_event().unwrap().is_none());
    assert!(conn.is_closed());
}

#[test]
fn request_body_and_chunked_response() {
    let mut conn = ServerConnection::new();
    conn.receive(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhel");
    let got = events(&mut conn);
    assert_eq!(got[1], ServerEvent::Data(b"hel".to_vec()));
    conn.receive(b"loGET");
    let got = events(&mut conn);
    assert_eq!(
        got,
        [
            ServerEvent::Data(b"lo".to_vec()),
            ServerEvent::End(HeaderMap::new())
        ]
    );
    conn.send_response(ResponseHead::new(StatusCode::OK))
        .unwrap();
    conn.send_data(b"abc").unwrap();
    let mut trailers = HeaderMap::new();
    trailers.append(
        HeaderName::from_static("x-t"),
        HeaderValue::from_static("1"),
    );
    conn.finish(&trailers).unwrap();
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n"
    );
    assert!(!conn.is_idle(), "the next request has started arriving");
}

#[test]
fn chunked_request_with_trailers() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n\
          3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
    );
    let got = events(&mut conn);
    assert_eq!(got[1], ServerEvent::Data(b"abc".to_vec()));
    let ServerEvent::End(trailers) = &got[2] else {
        panic!("{got:?}");
    };
    assert_eq!(trailers.get("x-t").unwrap(), "1");
}

#[test]
fn http10_gets_a_close_delimited_response() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.0\r\n\r\n");
    events(&mut conn);
    conn.send_response(ResponseHead::new(StatusCode::OK))
        .unwrap();
    conn.send_data(b"x").unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nx"
    );
    assert!(conn.is_closed());
}

#[test]
fn http10_keep_alive() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    events(&mut conn);
    respond(&mut conn, StatusCode::OK, b"");
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: keep-alive\r\n\r\n"
    );
    assert!(conn.is_idle());
}

#[test]
fn connection_close_request() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\nGET / HTTP/1.1\r\n");
    events(&mut conn);
    respond(&mut conn, StatusCode::OK, b"");
    assert!(output(&mut conn).contains("connection: close\r\n"));
    assert!(conn.is_closed());
    assert!(conn.poll_event().unwrap().is_none());
}

#[test]
fn head_response_has_no_body() {
    let mut conn = ServerConnection::new();
    conn.receive(b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n");
    events(&mut conn);
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(10));
    conn.send_response(head).unwrap();
    assert_eq!(
        conn.send_data(b"x").unwrap_err().kind(),
        ErrorKind::User(UserError::BodyNotAllowed)
    );
    conn.finish(&HeaderMap::new()).unwrap();
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n"
    );
    assert!(conn.is_idle());
}

#[test]
fn expect_continue_is_sent_when_the_body_is_read() {
    let mut conn = ServerConnection::new();
    conn.receive(b"PUT / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
    assert!(matches!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::Request(_))
    ));
    assert!(!conn.has_output());
    assert!(conn.poll_event().unwrap().is_none());
    assert_eq!(output(&mut conn), "HTTP/1.1 100 Continue\r\n\r\n");
    assert!(conn.poll_event().unwrap().is_none());
    assert!(!conn.has_output(), "sent once");
    conn.receive(b"ok");
    assert_eq!(events(&mut conn).len(), 2);
    respond(&mut conn, StatusCode::OK, b"");
    assert!(conn.is_idle());
}

#[test]
fn refused_expect_continue_closes() {
    let mut conn = ServerConnection::new();
    conn.receive(b"PUT / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
    assert!(matches!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::Request(_))
    ));
    respond(&mut conn, StatusCode::EXPECTATION_FAILED, b"");
    assert!(conn.is_closed());
}

#[test]
fn unread_body_is_drained_after_the_response() {
    let mut conn = ServerConnection::new();
    conn.receive(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\n");
    assert!(matches!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::Request(_))
    ));
    respond(&mut conn, StatusCode::OK, b"");
    assert_eq!(
        conn.send_response(ResponseHead::new(StatusCode::OK))
            .unwrap_err()
            .kind(),
        ErrorKind::User(UserError::NoMessage)
    );
    conn.receive(b"abcGET /next HTTP/1.1\r\nHost: h\r\n\r\n");
    let got = events(&mut conn);
    assert_eq!(got[0], ServerEvent::Data(b"abc".to_vec()));
    assert_eq!(path(&got[2]), "/next");
}

#[test]
fn bad_request_gets_an_error_response() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
    );
    let error = conn.poll_event().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TransferEncoding);
    assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));
    assert!(!conn.wants_read());
    respond(&mut conn, error.status().unwrap(), b"");
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    assert!(conn.is_closed());
}

#[test]
fn error_after_the_response_closes() {
    let mut conn = ServerConnection::new();
    conn.receive(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n");
    events(&mut conn);
    respond(&mut conn, StatusCode::OK, b"");
    conn.receive(b"zz\r\n");
    assert_eq!(conn.poll_event().unwrap_err().kind(), ErrorKind::Chunk);
    assert!(conn.is_closed());
}

#[test]
fn eof_in_the_middle_of_a_body() {
    let mut conn = ServerConnection::new();
    conn.receive(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\na");
    events(&mut conn);
    conn.receive_eof();
    assert_eq!(
        conn.poll_event().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn upgrade_hands_over_the_rest() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade, HTTP2-Settings\r\n\
          Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\nPRI * HTTP/2.0",
    );
    assert!(matches!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::Request(_))
    ));
    let mut head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
    head.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("Upgrade"));
    head.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("h2c"));
    conn.send_response(head).unwrap();
    assert!(!conn.is_upgraded(), "the request end is not read yet");
    assert_eq!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::End(HeaderMap::new()))
    );
    assert!(conn.is_upgraded());
    assert!(!conn.wants_read());
    let upgraded = conn.take_upgraded().unwrap();
    assert_eq!(
        upgraded.output,
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: h2c\r\n\r\n"
    );
    assert_eq!(upgraded.input, b"PRI * HTTP/2.0");
}

#[test]
fn unrequested_switch_is_refused() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    events(&mut conn);
    let head = switching();
    assert_eq!(
        conn.send_response(head).unwrap_err().kind(),
        ErrorKind::User(UserError::InvalidHead)
    );
    assert!(conn.take_upgraded().is_none());
}

#[test]
fn connect_tunnel() {
    let mut conn = ServerConnection::new();
    conn.receive(b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n\x16\x03");
    events(&mut conn);
    conn.send_response(ResponseHead::new(StatusCode::OK))
        .unwrap();
    let upgraded = conn.take_upgraded().unwrap();
    assert_eq!(upgraded.output, b"HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(upgraded.input, b"\x16\x03");
}

#[test]
fn interim_responses() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    events(&mut conn);
    let mut hints = ResponseHead::new(StatusCode::EARLY_HINTS);
    hints.headers.append(
        HeaderName::from_static("link"),
        HeaderValue::from_static("</s.css>"),
    );
    conn.send_response(hints).unwrap();
    respond(&mut conn, StatusCode::OK, b"");
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 103 Early Hints\r\nlink: </s.css>\r\n\r\n\
         HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"
    );
}

#[test]
fn misuse_is_reported() {
    let mut conn = ServerConnection::new();
    assert_eq!(
        conn.send_response(ResponseHead::new(StatusCode::OK))
            .unwrap_err()
            .kind(),
        ErrorKind::User(UserError::NoMessage)
    );
    assert!(conn.send_data(b"x").is_err());
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    events(&mut conn);
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(1));
    head.headers.append(
        HeaderName::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    assert_eq!(
        conn.send_response(head).unwrap_err().kind(),
        ErrorKind::User(UserError::InvalidHead)
    );
    respond(&mut conn, StatusCode::OK, b"");
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(1));
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    events(&mut conn);
    conn.send_response(head).unwrap();
    assert_eq!(
        conn.finish(&HeaderMap::new()).unwrap_err().kind(),
        ErrorKind::User(UserError::BodyTooShort)
    );
}

#[test]
fn pipelined_input_is_bounded() {
    let limits = Limits {
        max_head_size: 64,
        ..Limits::DEFAULT
    };
    let mut conn = ServerConnection::with_limits(limits);
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    events(&mut conn);
    assert!(conn.wants_read());
    conn.receive(&[b'x'; 64]);
    assert!(!conn.wants_read());
}

#[test]
fn leading_empty_lines_cannot_pin_the_connection() {
    let limits = Limits {
        max_head_size: 64,
        ..Limits::DEFAULT
    };
    let mut conn = ServerConnection::with_limits(limits);
    let mut bytes = b"\r\nGET / HTTP/1.1\r\nHost: h\r\nX: ".to_vec();
    bytes.resize(64, b'a');
    conn.receive(&bytes);
    assert!(!conn.wants_read());
    assert_eq!(
        conn.poll_event().unwrap_err().kind(),
        ErrorKind::HeadTooLarge
    );
}

#[test]
fn error_while_switching_closes() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"POST / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: x\r\n\
          Transfer-Encoding: chunked\r\n\r\n",
    );
    events(&mut conn);
    conn.send_response(switching()).unwrap();
    conn.receive(b"zz\r\n");
    assert_eq!(conn.poll_event().unwrap_err().kind(), ErrorKind::Chunk);
    assert!(conn.is_closed());
}

#[test]
fn refused_expect_continue_says_close() {
    let mut conn = ServerConnection::new();
    conn.receive(b"PUT / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n");
    assert!(matches!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::Request(_))
    ));
    respond(&mut conn, StatusCode::UNAUTHORIZED, b"");
    assert!(output(&mut conn).contains("connection: close\r\n"));
    assert!(conn.is_closed());
}

#[test]
fn http10_upgrade_is_ignored() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.0\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n");
    events(&mut conn);
    assert_eq!(
        conn.send_response(switching()).unwrap_err().kind(),
        ErrorKind::User(UserError::InvalidHead)
    );
}

#[test]
fn framing_fields_are_refused_where_forbidden() {
    for (request, status) in [
        (
            &b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"[..],
            StatusCode::NO_CONTENT,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
            StatusCode::EARLY_HINTS,
        ),
        (b"CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\n\r\n", StatusCode::OK),
    ] {
        let mut conn = ServerConnection::new();
        conn.receive(request);
        events(&mut conn);
        let mut head = ResponseHead::new(status);
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
        assert_eq!(
            conn.send_response(head).unwrap_err().kind(),
            ErrorKind::User(UserError::InvalidHead)
        );
        assert!(!conn.has_output());
    }
}

#[test]
fn error_response_fits_the_request() {
    let mut conn = ServerConnection::new();
    conn.receive(b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n");
    let error = conn.poll_event().unwrap_err();
    conn.send_response(ResponseHead::new(error.status().unwrap()))
        .unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert_eq!(
        output(&mut conn),
        "HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n"
    );
    assert!(conn.is_closed());

    let mut conn = ServerConnection::new();
    conn.receive(b"HEAD / HTTP/1.1\r\nHost: h\r\nContent-Length: x\r\n\r\n");
    let error = conn.poll_event().unwrap_err();
    conn.send_response(ResponseHead::new(error.status().unwrap()))
        .unwrap();
    assert!(conn.send_data(b"x").is_err());
}

#[test]
fn refused_connect_closes() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\n\r\nGET /admin HTTP/1.1\r\nHost: i\r\n\r\n",
    );
    events(&mut conn);
    respond(&mut conn, StatusCode::FORBIDDEN, b"");
    assert!(conn.is_closed());
    assert!(conn.poll_event().unwrap().is_none());
}

#[test]
fn expect_without_body_persists() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\n\r\n");
    assert!(matches!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::Request(_))
    ));
    respond(&mut conn, StatusCode::OK, b"");
    assert_eq!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::End(HeaderMap::new()))
    );
    assert!(conn.is_idle());
}

#[test]
fn refused_interim_response_still_lets_continue_be_sent() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
    );
    assert!(matches!(
        conn.poll_event().unwrap(),
        Some(ServerEvent::Request(_))
    ));
    let mut head = ResponseHead::new(StatusCode::CONTINUE);
    head.headers.append(
        HeaderName::from_static("x"),
        HeaderValue::from_static(" bad"),
    );
    assert!(conn.send_response(head).is_err());
    assert!(!conn.has_output());
    respond(&mut conn, StatusCode::OK, b"");
    assert!(output(&mut conn).contains("connection: close\r\n"));
    assert!(conn.is_closed());
}

#[test]
fn refused_head_does_not_change_persistence() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    events(&mut conn);
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
    head.headers.append(
        HeaderName::from_static("x"),
        HeaderValue::from_static("\x01"),
    );
    assert!(conn.send_response(head).is_err());
    respond(&mut conn, StatusCode::OK, b"");
    assert!(conn.is_idle());
}

#[test]
fn no_switch_after_a_framing_error() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"POST / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: x\r\nContent-Length: z\r\n\r\n",
    );
    assert!(conn.poll_event().is_err());
    assert!(!conn.is_awaiting_request());
    assert_eq!(
        conn.send_response(switching()).unwrap_err().kind(),
        ErrorKind::User(UserError::InvalidHead)
    );
}

/// A 101 response that names the protocol.
fn switching() -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
    head.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("x"));
    head
}

#[test]
fn switch_needs_upgrade() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n");
    events(&mut conn);
    assert_eq!(
        conn.send_response(ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS))
            .unwrap_err()
            .kind(),
        ErrorKind::User(UserError::InvalidHead)
    );
    let mut empty = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
    empty
        .headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static(""));
    assert_eq!(
        conn.send_response(empty).unwrap_err().kind(),
        ErrorKind::User(UserError::InvalidHead)
    );
    conn.send_response(switching()).unwrap();
}

#[test]
fn no_transfer_encoding_to_http10_without_body() {
    for request in [
        &b"HEAD / HTTP/1.0\r\n\r\n"[..],
        &b"GET / HTTP/1.0\r\n\r\n"[..],
    ] {
        let mut conn = ServerConnection::new();
        conn.receive(request);
        events(&mut conn);
        let status = if request.starts_with(b"HEAD") {
            StatusCode::OK
        } else {
            StatusCode::NOT_MODIFIED
        };
        let mut head = ResponseHead::new(status);
        head.headers.append(
            HeaderName::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(
            conn.send_response(head).unwrap_err().kind(),
            ErrorKind::User(UserError::InvalidHead)
        );
    }
}

#[test]
fn error_response_without_length_is_close_delimited() {
    let mut conn = ServerConnection::new();
    conn.receive(b"GET / HTTP/1.0\r\nX : y\r\n\r\n");
    assert!(conn.poll_event().is_err());
    conn.send_response(ResponseHead::new(StatusCode::BAD_REQUEST))
        .unwrap();
    conn.send_data(b"bad").unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    let out = output(&mut conn);
    assert!(!out.contains("transfer-encoding"), "{out}");
    assert!(out.ends_with("\r\n\r\nbad"), "{out}");
    assert!(conn.is_closed());
}

// RFC 9931 §8, Figure 1: the client forwarded tunnel data before the
// response, and that data looks like a request of the client's own.
const SMUGGLED: &[u8] =
    b"POST /upload HTTP/1.1\r\nHost: proxy.example\r\nContent-Length: 0\r\n\r\n";

#[test]
fn refused_connect_closes_without_reading_further_requests() {
    for request in [
        &b"CONNECT no-such-destination.example:443 HTTP/1.1\r\n\
           Host: no-such-destination.example:443\r\n\r\n"[..],
        b"CONNECT no-such-destination.example:443 HTTP/1.1\r\n\
          Host: no-such-destination.example:443\r\nConnection: keep-alive\r\n\r\n",
        b"CONNECT no-such-destination.example:443 HTTP/1.0\r\n\
          Host: no-such-destination.example:443\r\nConnection: keep-alive\r\n\r\n",
    ] {
        for status in [
            StatusCode::GATEWAY_TIMEOUT,
            StatusCode::from_u16(407).unwrap(),
            StatusCode::FOUND,
        ] {
            let mut conn = ServerConnection::new();
            conn.receive(request);
            conn.receive(SMUGGLED);
            let got = events(&mut conn);
            assert_eq!(got.len(), 2, "the CONNECT request and its end only");
            let mut head = ResponseHead::new(status);
            head.headers
                .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
            conn.send_response(head).unwrap();
            conn.finish(&HeaderMap::new()).unwrap();
            assert!(conn.is_closed());
            assert!(output(&mut conn).contains("connection: close\r\n"));
            assert!(events(&mut conn).is_empty());
            assert!(!conn.wants_read());
            assert!(conn.take_upgraded().is_none());
        }
    }
}

#[test]
fn refused_connect_after_an_interim_response_closes() {
    let mut conn = ServerConnection::new();
    conn.receive(b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n");
    conn.receive(SMUGGLED);
    events(&mut conn);
    conn.send_response(ResponseHead::new(StatusCode::from_u16(103).unwrap()))
        .unwrap();
    assert!(!conn.is_closed());
    let mut head = ResponseHead::new(StatusCode::FORBIDDEN);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
    conn.send_response(head).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert!(conn.is_closed());
    assert!(events(&mut conn).is_empty());
}

#[test]
fn refused_upgrade_keeps_the_connection() {
    let mut conn = ServerConnection::new();
    conn.receive(
        b"GET /a HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n\
          GET /b HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    let got = events(&mut conn);
    assert_eq!(path(&got[0]), "/a");
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
    conn.send_response(head).unwrap();
    conn.finish(&HeaderMap::new()).unwrap();
    assert!(!output(&mut conn).contains("connection: close"));
    assert!(!conn.is_closed());
    let got = events(&mut conn);
    assert_eq!(path(&got[0]), "/b");
}

#[test]
fn optimistic_bytes_after_a_refused_upgrade_fail_to_parse() {
    // RFC 9931 §6.1: a TLS record starts with 22 (handshake), which no
    // method contains. RFC 9113 §3.4: the h2c preface ends HTTP/1.1.
    for (upgrade, early, kind) in [
        (
            "TLS/1.2",
            &b"\x16\x03\x01\x00\x05hello"[..],
            ErrorKind::Method,
        ),
        (
            "h2c",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            ErrorKind::Version,
        ),
    ] {
        let mut conn = ServerConnection::new();
        conn.receive(
            format!(
                "GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: {upgrade}\r\n\r\n"
            )
            .as_bytes(),
        );
        conn.receive(early);
        assert_eq!(events(&mut conn).len(), 2);
        let mut head = ResponseHead::new(StatusCode::OK);
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
        conn.send_response(head).unwrap();
        conn.finish(&HeaderMap::new()).unwrap();
        assert_eq!(conn.poll_event().unwrap_err().kind(), kind, "{upgrade}");
        assert!(conn.poll_event().unwrap().is_none());
    }
}

#[test]
fn connect_with_content_is_refused() {
    for framing in ["Content-Length: 5", "Transfer-Encoding: chunked"] {
        let mut conn = ServerConnection::new();
        conn.receive(
            format!("CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n{framing}\r\n\r\n").as_bytes(),
        );
        conn.receive(SMUGGLED);
        let error = conn.poll_event().unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST), "{framing}");
        conn.send_response(ResponseHead::new(StatusCode::BAD_REQUEST))
            .unwrap();
        conn.finish(&HeaderMap::new()).unwrap();
        assert!(conn.is_closed());
        assert!(conn.take_upgraded().is_none());
    }
}
