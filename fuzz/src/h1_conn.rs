//! `h1_server_conn` and `h1_client_conn`: the HTTP/1.1 connection state
//! machines of `whitetext-h1`, driven by a program of operations.
//!
//! Input: a limits selector byte, then operations, each an operation byte
//! and its arguments: peer bytes given in fuzzed pieces (only while the
//! connection [`wants_read`](ServerConnection::wants_read), as a caller
//! must), end of input, polling, sending messages and bodies, closing and
//! taking an upgraded transport.
//!
//! Besides not panicking, the connections must keep what they buffer from
//! the peer bounded (no body piece larger than the input buffer can hold),
//! make progress on every event, write heads that parse back, and report
//! responses only for requests that were sent.

use whitetext_core::{
    Authority, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, ResponseHead,
    Scheme, StatusCode, Version,
};
use whitetext_h1::Limits;
use whitetext_h1::conn::{ClientConnection, ClientEvent, ServerConnection, ServerEvent};
use whitetext_h1::parse::{parse_request, parse_response};
use whitetext_h1::write::TargetForm;

use crate::h1_limits;
use crate::input::{Input, put_field, put_short_field};

/// The most operations one input runs.
const MAX_OPS: usize = 4096;
/// More events than any input can produce: reaching it means `poll_event`
/// does not settle.
const MAX_EVENTS: usize = 1 << 20;

/// Operation bytes, shared by both programs where the operation exists.
mod op {
    pub(super) const RECEIVE_SHORT: u8 = 0;
    pub(super) const RECEIVE: u8 = 1;
    pub(super) const EOF: u8 = 2;
    pub(super) const POLL: u8 = 3;
    pub(super) const SEND_HEAD: u8 = 4;
    pub(super) const SEND_DATA: u8 = 5;
    pub(super) const FINISH: u8 = 6;
    pub(super) const TAKE_OUTPUT: u8 = 7;
    pub(super) const CLOSE: u8 = 8;
    pub(super) const TAKE_UPGRADED: u8 = 9;
    pub(super) const COUNT: u8 = 10;
}

/// What the peer has fed a connection, for the buffering bound.
#[derive(Default)]
struct Feed {
    largest_piece: usize,
}

impl Feed {
    /// The most body data one event may carry: the input buffer holds
    /// less than `max_head_size` bytes before each piece the caller adds.
    fn bound(&self, limits: &Limits) -> usize {
        limits.max_head_size + self.largest_piece
    }
}

/// The `h1_server_conn` fuzz target.
pub fn h1_server_conn(data: &[u8]) {
    let mut input = Input::new(data);
    let limits = h1_limits(input.byte());
    let mut conn = ServerConnection::with_limits(limits);
    let mut feed = Feed::default();
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.byte() % op::COUNT {
            op::RECEIVE_SHORT | op::RECEIVE => {
                let bytes = if input.bool() {
                    input.short_field()
                } else {
                    input.field()
                };
                if conn.wants_read() {
                    feed.largest_piece = feed.largest_piece.max(bytes.len());
                    conn.receive(bytes);
                }
            }
            op::EOF => conn.receive_eof(),
            op::POLL => poll_server(&mut conn, &limits, &feed),
            op::SEND_HEAD => {
                let head = response_head(&mut input);
                let status = head.status;
                drop(conn.take_output());
                if conn.send_response(head).is_ok() {
                    check_response_written(&conn.take_output(), status);
                }
            }
            op::SEND_DATA => {
                let _ = conn.send_data(input.short_field());
            }
            op::FINISH => {
                let _ = conn.finish(&trailers(input.byte()));
            }
            op::TAKE_OUTPUT => drop(conn.take_output()),
            op::CLOSE => conn.close(),
            _ => {
                if let Some(upgraded) = conn.take_upgraded() {
                    drop(upgraded);
                    assert!(conn.is_closed() && conn.take_upgraded().is_none());
                }
            }
        }
        if conn.is_closed() {
            assert!(!conn.wants_read());
        }
    }
    conn.receive_eof();
    poll_server(&mut conn, &limits, &feed);
}

fn poll_server(conn: &mut ServerConnection, limits: &Limits, feed: &Feed) {
    for _ in 0..MAX_EVENTS {
        match conn.poll_event() {
            Ok(Some(ServerEvent::Data(data))) => {
                assert!(!data.is_empty(), "empty body piece");
                assert!(data.len() <= feed.bound(limits), "unbounded buffering");
            }
            Ok(Some(ServerEvent::Request(head))) => {
                assert!(matches!(head.version, Version::Http10 | Version::Http11));
            }
            Ok(Some(ServerEvent::End(_))) => {}
            Ok(None) | Err(_) => return,
        }
    }
    panic!("poll_event does not settle");
}

/// A response head from the next bytes: a status and framing choices.
fn response_head(input: &mut Input<'_>) -> ResponseHead {
    const STATUSES: [u16; 10] = [200, 100, 101, 103, 204, 304, 404, 500, 299, 199];
    let status = StatusCode::from_u16(*input.pick(&STATUSES)).unwrap();
    let mut head = ResponseHead::new(status);
    let flags = input.byte();
    if flags & 1 != 0 {
        let length = u64::from(input.byte());
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
    }
    if flags & 2 != 0 {
        head.headers.append(
            HeaderName::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    if flags & 4 != 0 {
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
    }
    if flags & 8 != 0 {
        head.headers
            .append(HeaderName::UPGRADE, HeaderValue::from_static("h2c"));
    }
    head
}

/// Trailers chosen by `selector`: none, a plain field, or one a trailer
/// section must not carry.
fn trailers(selector: u8) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    match selector % 3 {
        1 => trailers.append(
            HeaderName::from_static("x-checksum"),
            HeaderValue::from_static("abc"),
        ),
        2 => trailers.append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(1)),
        _ => {}
    }
    trailers
}

/// The bytes `send_response` wrote must be one response head with the
/// status sent (or nothing, for an interim response to HTTP/1.0).
fn check_response_written(out: &[u8], status: StatusCode) {
    if out.is_empty() {
        assert!(status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS);
        return;
    }
    let (head, len) = parse_response(out, &Limits::DEFAULT)
        .expect("a written response head parses")
        .expect("a written response head is complete");
    assert_eq!(len, out.len());
    assert_eq!(head.status, status);
    assert_eq!(head.version, Version::Http11);
}

/// The `h1_client_conn` fuzz target.
pub fn h1_client_conn(data: &[u8]) {
    let mut input = Input::new(data);
    let selector = input.byte();
    let limits = h1_limits(selector);
    let form = if selector & 0x40 != 0 {
        TargetForm::Absolute
    } else {
        TargetForm::Origin
    };
    let mut conn = ClientConnection::with_options(limits, form);
    let mut feed = Feed::default();
    // The method of the request whose response is awaited.
    let mut awaiting: Option<Method> = None;
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.byte() % op::COUNT {
            op::RECEIVE_SHORT | op::RECEIVE => {
                let bytes = if input.bool() {
                    input.short_field()
                } else {
                    input.field()
                };
                if conn.wants_read() {
                    feed.largest_piece = feed.largest_piece.max(bytes.len());
                    conn.receive(bytes);
                }
            }
            op::EOF => conn.receive_eof(),
            op::POLL => poll_client(&mut conn, &limits, &feed, &mut awaiting),
            op::SEND_HEAD => {
                let ready = conn.is_ready();
                let head = request_head(&mut input);
                drop(conn.take_output());
                let result = conn.send_request(head.clone());
                // Every head of `request_head` is valid.
                assert_eq!(result.is_ok(), ready, "is_ready disagrees: {result:?}");
                if result.is_ok() {
                    check_request_written(&conn.take_output(), &head);
                    awaiting = Some(head.method);
                }
            }
            op::SEND_DATA => {
                let _ = conn.send_data(input.short_field());
            }
            op::FINISH => {
                let _ = conn.finish(&trailers(input.byte()));
            }
            op::TAKE_OUTPUT => drop(conn.take_output()),
            op::CLOSE => conn.close(),
            _ => {
                if let Some(upgraded) = conn.take_upgraded() {
                    drop(upgraded);
                    assert!(conn.is_closed() && conn.take_upgraded().is_none());
                }
            }
        }
        if conn.is_closed() {
            assert!(!conn.wants_read() && !conn.is_ready());
        }
    }
    conn.receive_eof();
    poll_client(&mut conn, &limits, &feed, &mut awaiting);
}

fn poll_client(
    conn: &mut ClientConnection,
    limits: &Limits,
    feed: &Feed,
    awaiting: &mut Option<Method>,
) {
    for _ in 0..MAX_EVENTS {
        let event = match conn.poll_event() {
            Ok(Some(event)) => event,
            Ok(None) | Err(_) => return,
        };
        let Some(method) = awaiting.as_ref() else {
            panic!("response event without a request: {event:?}");
        };
        match event {
            ClientEvent::Data(data) => {
                assert!(!data.is_empty(), "empty body piece");
                assert!(data.len() <= feed.bound(limits), "unbounded buffering");
            }
            ClientEvent::Informational(head) => {
                assert!(head.status.is_informational());
                assert_ne!(head.status, StatusCode::SWITCHING_PROTOCOLS);
            }
            ClientEvent::Response(head) => {
                let status = head.status;
                assert!(!status.is_informational() || status == StatusCode::SWITCHING_PROTOCOLS);
                // A switch of protocols has no body and no end event.
                if status == StatusCode::SWITCHING_PROTOCOLS
                    || (*method == Method::CONNECT && status.is_success())
                {
                    *awaiting = None;
                }
            }
            ClientEvent::End(_) => *awaiting = None,
        }
    }
    panic!("poll_event does not settle");
}

/// A valid request head chosen by the next bytes.
fn request_head(input: &mut Input<'_>) -> RequestHead {
    let authority = Authority::from_bytes(b"example.com:8080").unwrap();
    let path = PathAndQuery::from_bytes(b"/index?q=1").unwrap();
    let choice = input.byte();
    let mut head = match choice % 8 {
        0 => RequestHead::new(Method::GET, path),
        1 => RequestHead::new(Method::HEAD, path),
        2 => {
            let mut head = RequestHead::new(Method::POST, path);
            let length = u64::from(input.byte());
            head.headers
                .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
            head
        }
        3 => {
            let mut head = RequestHead::new(Method::PUT, path);
            head.headers.append(
                HeaderName::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
            head
        }
        4 => {
            let mut head = RequestHead::new(Method::CONNECT, PathAndQuery::ROOT);
            head.path = None;
            head
        }
        5 => {
            let mut head = RequestHead::new(Method::GET, path);
            head.headers
                .append(HeaderName::UPGRADE, HeaderValue::from_static("h2c"));
            head.headers
                .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
            head
        }
        6 => RequestHead::new(Method::OPTIONS, PathAndQuery::ASTERISK),
        _ => {
            let mut head = RequestHead::new(Method::GET, path);
            head.version = Version::Http10;
            head.headers.append(
                HeaderName::CONNECTION,
                HeaderValue::from_static("keep-alive"),
            );
            head
        }
    };
    head.authority = Some(authority);
    if choice & 0x10 != 0 && head.method != Method::CONNECT {
        head.scheme = Some(Scheme::HTTP);
    }
    if choice & 0x20 != 0 {
        head.headers
            .append(HeaderName::EXPECT, HeaderValue::from_static("100-continue"));
    }
    if choice & 0x40 != 0 {
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
    }
    head
}

/// The bytes `send_request` wrote must be one request head for `sent`.
fn check_request_written(out: &[u8], sent: &RequestHead) {
    let (head, len) = parse_request(out, &Limits::DEFAULT)
        .expect("a written request head parses")
        .expect("a written request head is complete");
    assert_eq!(len, out.len());
    assert_eq!(head.method, sent.method);
    assert_eq!(head.authority, sent.authority);
    assert_eq!(head.path, sent.path);
}

/// Seeds for `h1_server_conn`: requests fed whole and in pieces, answered.
pub(crate) fn server_seeds() -> Vec<Vec<u8>> {
    const REQUESTS: [&[u8]; 5] = [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello",
        b"PUT /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\
          Expect: 100-continue\r\n\r\n5;ext=1\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n",
        b"GET /chat HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\nPRI",
        b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n",
    ];
    let mut seeds = Vec::new();
    for (i, request) in REQUESTS.iter().enumerate() {
        for selector in [0, 0xff] {
            let mut seed = vec![selector, op::RECEIVE];
            if i % 2 == 0 {
                seed.push(0);
                put_field(&mut seed, request);
            } else {
                // In pieces of up to 16 bytes, polling after each.
                for piece in request.chunks(16) {
                    seed.extend_from_slice(&[op::RECEIVE_SHORT, 1]);
                    put_short_field(&mut seed, piece);
                    seed.push(op::POLL);
                }
            }
            seed.push(op::POLL);
            // 200 with a chunked body, or a 101 switch.
            // A 101 names its protocol (flag 8 adds `Upgrade`).
            let (status, flags) = if i == 3 { (2, 8) } else { (0, 0) };
            seed.extend_from_slice(&[op::SEND_HEAD, status, flags]);
            seed.extend_from_slice(&[op::SEND_DATA]);
            put_short_field(&mut seed, b"body");
            seed.extend_from_slice(&[op::FINISH, 1, op::POLL, op::TAKE_OUTPUT]);
            seed.extend_from_slice(&[op::POLL, op::TAKE_UPGRADED, op::EOF, op::POLL]);
            seeds.push(seed);
        }
    }
    seeds
}

/// Seeds for `h1_client_conn`: requests answered by responses.
pub(crate) fn client_seeds() -> Vec<Vec<u8>> {
    const RESPONSES: [&[u8]; 5] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
          5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: upgrade\r\n\r\nxyz",
        b"HTTP/1.0 200 OK\r\n\r\nbody until close",
        b"HTTP/1.1 204 No Content\r\n\r\n",
    ];
    // GET, PUT chunked, GET with upgrade, HTTP/1.0 GET, HEAD.
    const REQUESTS: [u8; 5] = [0, 3, 5, 7, 1];
    let mut seeds = Vec::new();
    for (response, request) in RESPONSES.iter().zip(REQUESTS) {
        for selector in [0, 0xff] {
            let mut seed = vec![selector, op::SEND_HEAD, request];
            seed.extend_from_slice(&[op::SEND_DATA]);
            put_short_field(&mut seed, b"hello");
            seed.extend_from_slice(&[op::FINISH, 0, op::TAKE_OUTPUT, op::RECEIVE, 0]);
            put_field(&mut seed, response);
            seed.extend_from_slice(&[op::POLL, op::TAKE_UPGRADED, op::SEND_HEAD, 0]);
            seed.extend_from_slice(&[op::FINISH, 0, op::EOF, op::POLL]);
            seeds.push(seed);
        }
    }
    seeds
}
