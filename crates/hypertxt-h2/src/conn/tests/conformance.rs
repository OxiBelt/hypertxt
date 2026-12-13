//! RFC 9113 rules on fields and content that the other tests do not cover.

use whitetext_core::{ResponseHead, StatusCode};

use super::*;
use crate::conn::SendError;

fn request_event(s: &mut Connection) -> RequestHead {
    let ev = events(s);
    match ev.into_iter().next() {
        Some(Event::Request { head, .. }) => head,
        other => panic!("{other:?}"),
    }
}

#[test]
fn cookies_are_joined() {
    // RFC 9113 §8.2.3: split cookie fields reach the application as one.
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let mut req = get("/");
    field(&mut req.headers, "cookie", "a=1");
    field(&mut req.headers, "cookie", "b=2");
    field(&mut req.headers, "x-other", "y");
    c.send_request(&req, true).unwrap();
    pump(&mut c, &mut s);
    let head = request_event(&mut s);
    let cookies: Vec<_> = head.headers.get_all("cookie").collect();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].as_bytes(), b"a=1; b=2");
    assert!(cookies[0].is_sensitive());
    assert_eq!(head.headers.get("x-other").unwrap().as_bytes(), b"y");
}

#[test]
fn connection_options_are_not_sent() {
    // RFC 9113 §8.2.2 with RFC 9110 §7.6.1: fields that `connection`
    // names are connection-specific too.
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let mut req = get("/");
    field(&mut req.headers, "connection", "keep-alive, X-Foo");
    field(&mut req.headers, "x-foo", "1");
    field(&mut req.headers, "x-bar", "2");
    c.send_request(&req, true).unwrap();
    pump(&mut c, &mut s);
    let head = request_event(&mut s);
    assert!(!head.headers.contains("x-foo"));
    assert!(!head.headers.contains("connection"));
    assert_eq!(head.headers.get("x-bar").unwrap().as_bytes(), b"2");
}

#[test]
fn http_requests_need_an_authority() {
    // RFC 9113 §8.3.1: http and https requests carry :authority or host.
    let (mut c, _) = connected(Config::default(), Config::default());
    let mut req = get("/");
    req.authority = None;
    assert!(matches!(
        c.send_request(&req, true),
        Err(SendError::InvalidHead(_))
    ));
    field(&mut req.headers, "host", "example.com");
    assert!(c.send_request(&req, true).is_ok());

    let mut p = Peer::server(Config::default());
    p.headers(
        1,
        &[(":method", "GET"), (":scheme", "http"), (":path", "/")],
        true,
    );
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    assert!(events(&mut p.conn).is_empty());
    // With host instead it is a request.
    p.headers(
        3,
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("host", "example.com"),
        ],
        true,
    );
    p.flush().unwrap();
    assert!(matches!(&events(&mut p.conn)[..], [Event::Request { .. }]));
}

#[test]
fn sent_content_matches_content_length() {
    // RFC 9113 §8.1.1: content that does not add up to content-length
    // makes the message malformed, so it is not sent.
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    let mut head = ResponseHead::new(StatusCode::OK);
    field(&mut head.headers, "content-length", "5");
    assert_eq!(
        s.send_response(id, &head, true),
        Err(SendError::ContentLength)
    );
    s.send_response(id, &head, false).unwrap();
    assert_eq!(
        s.send_data(id, b"abcdef", false),
        Err(SendError::ContentLength)
    );
    assert_eq!(s.send_data(id, b"abc", true), Err(SendError::ContentLength));
    assert_eq!(
        s.send_trailers(id, &HeaderMap::new()),
        Err(SendError::ContentLength)
    );
    assert_eq!(s.send_data(id, b"abc", false), Ok(3));
    assert_eq!(s.send_data(id, b"de", true), Ok(2));

    // A response to HEAD declares a length and sends nothing.
    let mut req = get("/");
    req.method = Method::HEAD;
    let id = c.send_request(&req, true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.send_response(id, &head, false).unwrap();
    assert_eq!(s.send_data(id, b"x", true), Err(SendError::ContentLength));
    assert_eq!(s.send_data(id, b"", true), Ok(0));
}

#[test]
fn cookie_joining_skips_empty_crumbs_and_keeps_sensitivity() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let mut req = get("/");
    let long = "x".repeat(100);
    let mut secret = HeaderValue::from_bytes(format!("a={long}").as_bytes()).unwrap();
    secret.set_sensitive(true);
    req.headers.append(HeaderName::COOKIE, secret);
    field(&mut req.headers, "cookie", "");
    field(&mut req.headers, "cookie", &format!("b={long}"));
    c.send_request(&req, true).unwrap();
    pump(&mut c, &mut s);
    let head = request_event(&mut s);
    let cookie = head.headers.get("cookie").unwrap();
    assert_eq!(cookie.as_bytes(), format!("a={long}; b={long}").as_bytes());
    assert!(cookie.is_sensitive());
}

#[test]
fn bodiless_responses_and_tunnels() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let mut head = ResponseHead::new(StatusCode::NO_CONTENT);
    field(&mut head.headers, "content-length", "5");
    // 204 and 304 send no content whatever content-length says.
    for status in [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
        head.status = status;
        let id = c.send_request(&get("/"), true).unwrap();
        pump(&mut c, &mut s);
        events(&mut s);
        s.send_response(id, &head, false).unwrap();
        assert_eq!(s.send_data(id, b"x", true), Err(SendError::ContentLength));
        assert_eq!(s.send_trailers(id, &HeaderMap::new()), Ok(()));
    }
    // Trailers once all of the declared content was sent.
    head.status = StatusCode::OK;
    let id = c.send_request(&get("/"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    s.send_response(id, &head, false).unwrap();
    assert_eq!(s.send_data(id, b"hello", false), Ok(5));
    assert_eq!(s.send_trailers(id, &HeaderMap::new()), Ok(()));

    // A 2xx to CONNECT has no content-length; the tunnel is unbounded.
    let mut connect = RequestHead::new(Method::CONNECT, PathAndQuery::from_bytes(b"/").unwrap());
    connect.path = None;
    connect.authority = Some(Authority::from_bytes(b"example.com:443").unwrap());
    let id = c.send_request(&connect, false).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    assert!(matches!(
        s.send_response(id, &head, false),
        Err(SendError::InvalidHead(_))
    ));
    s.send_response(id, &ResponseHead::new(StatusCode::OK), false)
        .unwrap();
    assert_eq!(s.send_data(id, &[0; 100], false), Ok(100));
}
