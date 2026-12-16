use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::header::{HeaderName, HeaderValue};
use crate::method::Method;
use crate::protocol::Protocol;
use crate::status::StatusCode;
use crate::uri::{Authority, PathAndQuery, Scheme};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| {
            let text = core::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

/// Figure 8 of RFC 9292.
const FIGURE_8: &str = "00034745 54056874 74707300 0a2f6865 6c6c6f2e 74787440 6c0a7573
    65722d61 67656e74 34637572 6c2f372e 31362e33 206c6962 6375726c 2f372e31 362e3320
    4f70656e 53534c2f 302e392e 376c207a 6c69622f 312e322e 3304686f 73740f77 77772e65
    78616d70 6c652e63 6f6d0f61 63636570 742d6c61 6e677561 67650665 6e2c206d 690000";

/// Figure 9 of RFC 9292.
const FIGURE_9: &str = "02034745 54056874 74707300 0a2f6865 6c6c6f2e 7478740a 75736572
    2d616765 6e743463 75726c2f 372e3136 2e33206c 69626375 726c2f37 2e31362e 33204f70
    656e5353 4c2f302e 392e376c 207a6c69 622f312e 322e3304 686f7374 0f777777 2e657861
    6d706c65 2e636f6d 0f616363 6570742d 6c616e67 75616765 06656e2c 206d6900 00000000
    00000000 00000000";

/// Figure 11 of RFC 9292.
const FIGURE_11: &str = "03406607 72756e6e 696e670a 22736c65 65702031 35220040 67046c69
    6e6b233c 2f737479 6c652e63 73733e3b 2072656c 3d707265 6c6f6164 3b206173 3d737479
    6c65046c 696e6b24 3c2f7363 72697074 2e6a733e 3b207265 6c3d7072 656c6f61 643b2061
    733d7363 72697074 0040c804 64617465 1d4d6f6e 2c203237 204a756c 20323030 39203132
    3a32383a 35332047 4d540673 65727665 72064170 61636865 0d6c6173 742d6d6f 64696669
    65641d57 65642c20 3232204a 756c2032 30303920 31393a31 353a3536 20474d54 04657461
    67142233 34616133 38372d64 2d313536 38656230 30220d61 63636570 742d7261 6e676573
    05627974 65730e63 6f6e7465 6e742d6c 656e6774 68023531 04766172 790f4163 63657074
    2d456e63 6f64696e 670c636f 6e74656e 742d7479 70650a74 6578742f 706c6169 6e003348
    656c6c6f 20576f72 6c642120 4d792063 6f6e7465 6e742069 6e636c75 64657320 61207472
    61696c69 6e672043 524c462e 0d0a0000";

/// Figure 13 of RFC 9292.
const FIGURE_13: &str = "0140c800 1d546869 7320636f 6e74656e 7420636f 6e746169 6e732043
    524c462e 0d0a0d07 74726169 6c657204 74657874";

fn sample_request() -> BinaryRequest {
    let mut head = RequestHead::new(
        Method::GET,
        PathAndQuery::from_bytes(b"/hello.txt").unwrap(),
    );
    head.scheme = Some(Scheme::HTTPS);
    for (name, value) in [
        (
            "user-agent",
            "curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3",
        ),
        ("host", "www.example.com"),
        ("accept-language", "en, mi"),
    ] {
        head.headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_static(value),
        );
    }
    BinaryRequest::new(head)
}

#[test]
fn request_examples() {
    let expected = sample_request();
    for figure in [FIGURE_8, FIGURE_9] {
        let BinaryMessage::Request(request) = decode(&hex(figure)).unwrap() else {
            panic!("not a request");
        };
        assert_eq!(request, expected);
        assert_eq!(request.head.authority, None);
    }
    let mut known = Vec::new();
    expected.encode(Framing::KnownLength, &mut known).unwrap();
    assert_eq!(known, hex(FIGURE_8));
    let mut indeterminate = Vec::new();
    expected
        .encode(Framing::IndeterminateLength, &mut indeterminate)
        .unwrap();
    let figure_9 = hex(FIGURE_9);
    // Figure 9 has 10 bytes of padding.
    assert_eq!(indeterminate, figure_9[..figure_9.len() - 10]);
    // The last two bytes can be truncated (§5.1).
    for cut in 1..=2 {
        assert_eq!(
            decode(&known[..known.len() - cut]),
            Ok(BinaryMessage::Request(expected.clone()))
        );
    }
    assert!(decode(&known[..known.len() - 3]).is_err());
}

#[test]
fn response_examples() {
    let BinaryMessage::Response(response) = decode(&hex(FIGURE_11)).unwrap() else {
        panic!("not a response");
    };
    assert_eq!(response.informational.len(), 2);
    assert_eq!(response.informational[0].status.as_u16(), 102);
    assert_eq!(
        response.informational[0].headers.get("running").unwrap(),
        "\"sleep 15\""
    );
    assert_eq!(response.informational[1].status.as_u16(), 103);
    assert_eq!(response.informational[1].headers.get_all("link").count(), 2);
    assert_eq!(response.head.status, StatusCode::OK);
    assert_eq!(response.head.headers.len(), 8);
    assert_eq!(
        response.content,
        b"Hello World! My content includes a trailing CRLF.\r\n"
    );
    assert!(response.trailers.is_empty());
    let mut again = Vec::new();
    response
        .encode(Framing::IndeterminateLength, &mut again)
        .unwrap();
    assert_eq!(again, hex(FIGURE_11));

    let BinaryMessage::Response(chunked) = decode(&hex(FIGURE_13)).unwrap() else {
        panic!("not a response");
    };
    assert_eq!(chunked.content, b"This content contains CRLF.\r\n");
    assert_eq!(chunked.trailers.get("trailer").unwrap(), "text");
    let mut again = Vec::new();
    chunked.encode(Framing::KnownLength, &mut again).unwrap();
    assert_eq!(again, hex(FIGURE_13));
}

#[test]
fn content_and_trailers_round_trip() {
    let mut head = RequestHead::new(
        Method::POST,
        PathAndQuery::from_bytes(b"/submit?q=1").unwrap(),
    );
    head.scheme = Some(Scheme::HTTP);
    head.authority = Some(Authority::from_bytes(b"example.com:8080").unwrap());
    let mut request = BinaryRequest::new(head);
    request.content = vec![0; 300];
    request.trailers.append(
        HeaderName::from_static("digest"),
        HeaderValue::from_static("x"),
    );
    for framing in [Framing::KnownLength, Framing::IndeterminateLength] {
        let mut bytes = Vec::new();
        request.encode(framing, &mut bytes).unwrap();
        assert_eq!(decode(&bytes), Ok(BinaryMessage::Request(request.clone())));
        // Padding.
        bytes.extend_from_slice(&[0; 7]);
        assert_eq!(decode(&bytes), Ok(BinaryMessage::Request(request.clone())));
        bytes.push(1);
        assert!(decode(&bytes).is_err());
    }
}

#[test]
fn connection_fields_are_left_out() {
    let mut head = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/").unwrap());
    head.scheme = Some(Scheme::HTTP);
    for (name, value) in [
        ("connection", "close, x-hop"),
        ("x-hop", "1"),
        ("transfer-encoding", "chunked"),
        ("te", "trailers"),
        ("accept", "*/*"),
    ] {
        head.headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_static(value),
        );
    }
    let mut bytes = Vec::new();
    BinaryRequest::new(head)
        .encode(Framing::KnownLength, &mut bytes)
        .unwrap();
    let BinaryMessage::Request(decoded) = decode(&bytes).unwrap() else {
        panic!();
    };
    let names: Vec<&str> = decoded
        .head
        .headers
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names, ["accept"]);
    // They are kept when received (§3.6).
    let mut with = hex("00 03474554 0468747470 00 012f 11 0a636f6e6e656374696f6e 05636c6f7365");
    with.extend_from_slice(&[0, 0]);
    let BinaryMessage::Request(decoded) = decode(&with).unwrap() else {
        panic!();
    };
    assert_eq!(decoded.head.headers.get("connection").unwrap(), "close");
}

#[test]
fn extended_connect_and_connect() {
    let mut head = RequestHead::new(Method::CONNECT, PathAndQuery::from_bytes(b"/chat").unwrap());
    head.scheme = Some(Scheme::HTTPS);
    head.authority = Some(Authority::from_bytes(b"example.com").unwrap());
    head.protocol = Some(Protocol::WEBSOCKET);
    head.headers.append(
        HeaderName::from_static("origin"),
        HeaderValue::from_static("x"),
    );
    let request = BinaryRequest::new(head);
    let mut bytes = Vec::new();
    request
        .encode(Framing::IndeterminateLength, &mut bytes)
        .unwrap();
    assert_eq!(decode(&bytes), Ok(BinaryMessage::Request(request.clone())));

    let mut connect = RequestHead::new(Method::CONNECT, PathAndQuery::from_bytes(b"/").unwrap());
    connect.path = None;
    connect.authority = Some(Authority::from_bytes(b"example.com:443").unwrap());
    let connect = BinaryRequest::new(connect);
    let mut bytes = Vec::new();
    connect.encode(Framing::KnownLength, &mut bytes).unwrap();
    assert_eq!(decode(&bytes), Ok(BinaryMessage::Request(connect)));

    // `:protocol` belongs to CONNECT, which then needs an authority (RFC
    // 8441 §4).
    let mut get = request.head.clone();
    get.method = Method::GET;
    let mut no_authority = request.head.clone();
    no_authority.authority = None;
    for head in [get, no_authority] {
        let request = BinaryRequest::new(head);
        assert!(
            request
                .encode(Framing::KnownLength, &mut Vec::new())
                .is_err()
        );
    }
    // GET https://x/ with `:protocol: a`.
    let bytes = hex("00 03474554 056874747073 0178 012f 0c 093a70726f746f636f6c 0161");
    assert!(decode(&bytes).is_err());
    // The same as CONNECT decodes.
    let mut connect = bytes.clone();
    connect.splice(1..5, hex("07434f4e4e454354"));
    assert!(decode(&connect).is_ok());
}

#[test]
fn values_with_surrounding_whitespace_are_not_encoded() {
    for value in [" x", "x\t"] {
        let mut request = BinaryRequest::new(RequestHead::new(Method::GET, PathAndQuery::ROOT));
        request.head.scheme = Some(Scheme::HTTP);
        let (name, value) = field("x-a", value);
        request.trailers.append(name, value);
        assert!(
            request
                .encode(Framing::KnownLength, &mut Vec::new())
                .is_err()
        );
    }
}

/// A known-length GET for `http` `/` with the header section `fields`.
fn get_with(fields: &[u8]) -> Vec<u8> {
    let mut bytes = hex("00 03474554 0468747470 00 012f");
    bytes.push(u8::try_from(fields.len()).unwrap());
    bytes.extend_from_slice(fields);
    bytes
}

#[test]
fn invalid_messages() {
    for (bytes, why) in [
        (hex("04"), "framing indicator"),
        (hex(""), "empty"),
        (hex("00 03474554 0468747470"), "truncated control data"),
        (hex("00 03472045 0468747470 00 012f"), "method"),
        (hex("00 03474554 00 00 012f"), "no scheme"),
        (hex("00 03474554 0468747470 00 00"), "no path"),
        (
            hex("00 07434f4e4e454354 0468747470 00 00"),
            "CONNECT with a scheme",
        ),
        (
            hex("00 07434f4e4e454354 00 00 00"),
            "CONNECT without an authority",
        ),
        (get_with(&hex("01 41 0161")), "uppercase name"),
        (get_with(&hex("01 61 022061")), "leading space"),
        (get_with(&hex("01 61 026109")), "trailing tab"),
        (get_with(&hex("01 61 03610d61")), "CR"),
        (get_with(&hex("00 0161")), "empty name"),
        (get_with(&hex("07 3a6d6574686f64 03474554")), ":method"),
        (get_with(&hex("07 3a737461747573 03323030")), ":status"),
        (
            get_with(&hex("01 61 0161 09 3a70726f746f636f6c 0161")),
            ":protocol after a field",
        ),
        (get_with(&hex("01 61")), "truncated field line"),
        (get_with(&hex("01 61 0561")), "field value past the section"),
        (
            hex("00 03474554 0468747470 00 012f 00 05 6869"),
            "truncated content",
        ),
        (hex("01 4064 00"), "a 100 without a final response"),
        (hex("01 4258"), "status 600"),
        (hex("01 40 63"), "status 99"),
        (
            hex("03 40c8 0161 0161"),
            "unterminated indeterminate section",
        ),
    ] {
        assert!(decode(&bytes).is_err(), "{why}");
    }
    // A response with 1xx as its final status cannot be encoded.
    let mut response = BinaryResponse::new(ResponseHead::new(StatusCode::CONTINUE));
    assert!(
        response
            .encode(Framing::KnownLength, &mut Vec::new())
            .is_err()
    );
    response.head = ResponseHead::new(StatusCode::OK);
    response.informational = vec![ResponseHead::new(StatusCode::OK)];
    assert!(
        response
            .encode(Framing::KnownLength, &mut Vec::new())
            .is_err()
    );
    // Neither can a request without a scheme, or a CONNECT with a path.
    let no_scheme = BinaryRequest::new(RequestHead::new(Method::GET, PathAndQuery::ROOT));
    assert!(
        no_scheme
            .encode(Framing::KnownLength, &mut Vec::new())
            .is_err()
    );
    let mut connect = RequestHead::new(Method::CONNECT, PathAndQuery::ROOT);
    connect.authority = Some(Authority::from_bytes(b"example.com:443").unwrap());
    assert!(
        BinaryRequest::new(connect)
            .encode(Framing::KnownLength, &mut Vec::new())
            .is_err()
    );
}

#[test]
fn truncation_at_section_boundaries() {
    // Empty content and trailers after the header section (§3.8).
    let BinaryMessage::Response(response) = decode(&hex("01 40c8 00")).unwrap() else {
        panic!();
    };
    assert_eq!(
        response,
        BinaryResponse::new(ResponseHead::new(StatusCode::OK))
    );
    assert_eq!(
        decode(&hex("03 40c8 00")),
        Ok(BinaryMessage::Response(BinaryResponse::new(
            ResponseHead::new(StatusCode::OK)
        )))
    );
    // The header section itself may not be truncated, nor an interim
    // response's.
    for truncated in ["01 40c8", "03 40c8", "01 4064", "03 4064 00 40c8"] {
        assert!(decode(&hex(truncated)).is_err(), "{truncated}");
    }
    assert!(decode(&hex("00 03474554 0468747470 00 012f")).is_err());
    assert!(decode(&hex("00 03474554 0468747470 00 012f 00")).is_ok());
    // Indeterminate content cut inside or after a chunk, and a section
    // after a field line: only empty parts may be truncated.
    assert!(decode(&hex("03 40c8 00 05 6869")).is_err());
    assert!(decode(&hex("03 40c8 00 02 6869")).is_err());
    assert!(decode(&hex("03 40c8 0161 0161")).is_err());
    let BinaryMessage::Response(response) = decode(&hex("03 40c8 00 02 6869 00")).unwrap() else {
        panic!();
    };
    assert_eq!(response.content, b"hi");
}

fn field(name: &str, value: &'static str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_bytes(name.as_bytes()).unwrap(),
        HeaderValue::from_static(value),
    )
}

#[test]
fn remove_connection_fields_keeps_the_rest() {
    let mut fields = HeaderMap::new();
    for (name, value) in [
        field("connection", "x-hop"),
        field("x-hop", "1"),
        field("keep-alive", "timeout=5"),
        field("upgrade", "h2c"),
        field("accept", "*/*"),
        field("x-hop", "2"),
    ] {
        fields.append(name, value);
    }
    remove_connection_fields(&mut fields);
    let names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["accept"]);
}

#[test]
fn requests_are_prepared_for_forwarding() {
    // The authority comes from Host, and Content-Length must match.
    let mut head = RequestHead::new(Method::POST, PathAndQuery::from_bytes(b"/").unwrap());
    head.scheme = Some(Scheme::HTTP);
    for (name, value) in [
        field("host", "example.com:8080"),
        field("content-length", "3, 3"),
        field("te", "trailers"),
    ] {
        head.headers.append(name, value);
    }
    let mut request = BinaryRequest::new(head);
    request.content = b"abc".to_vec();
    let mut ready = request.clone();
    ready.prepare_forwarding().unwrap();
    assert_eq!(
        ready.head.authority.as_ref().map(Authority::as_str),
        Some("example.com:8080")
    );
    assert!(!ready.head.headers.contains("te"));
    assert!(ready.head.headers.contains("content-length"));

    // With trailers, Content-Length goes, so HTTP/1.1 can send them.
    let mut with_trailers = request.clone();
    let (name, value) = field("x-checksum", "1");
    with_trailers.trailers.append(name, value);
    with_trailers.prepare_forwarding().unwrap();
    assert!(!with_trailers.head.headers.contains("content-length"));

    for length in ["4", "3, 4", "", "-3", "x"] {
        let mut wrong = request.clone();
        let (name, value) = field("content-length", length);
        wrong.head.headers.insert(name, value);
        assert!(wrong.prepare_forwarding().is_err(), "{length:?}");
    }
    // A list of equal lengths is left as one value.
    let mut list = request.clone();
    let (name, value) = field("content-length", "3, 3,");
    list.head.headers.insert(name, value);
    list.prepare_forwarding().unwrap();
    assert_eq!(list.head.headers.get("content-length").unwrap(), "3");
    // Several Host fields, or one that is not the authority, fail.
    let mut two_hosts = request.clone();
    let (name, value) = field("host", "other.example");
    two_hosts.head.headers.append(name, value);
    assert!(two_hosts.prepare_forwarding().is_err());
    let mut authority = request.clone();
    authority.head.authority = Some(Authority::from_bytes(b"EXAMPLE.com:8080").unwrap());
    authority.prepare_forwarding().unwrap();
    // The scheme's default port is the same as none.
    let mut default_port = BinaryRequest::new(RequestHead::new(Method::GET, PathAndQuery::ROOT));
    default_port.head.scheme = Some(Scheme::HTTPS);
    default_port.head.authority = Some(Authority::from_bytes(b"example.com").unwrap());
    let (name, value) = field("host", "example.com:443");
    default_port.head.headers.append(name, value);
    default_port.clone().prepare_forwarding().unwrap();
    default_port.head.scheme = Some(Scheme::HTTP);
    assert!(default_port.prepare_forwarding().is_err());
    authority.head.authority = Some(Authority::from_bytes(b"other.example").unwrap());
    assert!(authority.prepare_forwarding().is_err());
    let mut bad_host = BinaryRequest::new(RequestHead::new(Method::GET, PathAndQuery::ROOT));
    let (name, value) = field("host", "a b");
    bad_host.head.headers.append(name, value);
    assert!(bad_host.prepare_forwarding().is_err());
}

#[test]
fn responses_are_prepared_for_forwarding() {
    let mut head = ResponseHead::new(StatusCode::OK);
    let (name, value) = field("content-length", "10");
    head.headers.append(name, value);
    let mut interim = ResponseHead::new(StatusCode::from_u16(103).unwrap());
    let (name, value) = field("connection", "close");
    interim.headers.append(name, value);
    let mut response = BinaryResponse::new(head);
    response.informational.push(interim);
    // A response to HEAD keeps the length of the content it would have.
    let mut to_head = response.clone();
    to_head.prepare_forwarding(&Method::HEAD).unwrap();
    assert!(to_head.informational[0].headers.is_empty());
    assert!(to_head.head.headers.contains("content-length"));
    // A response to GET must hold that content.
    assert!(response.clone().prepare_forwarding(&Method::GET).is_err());
    response.content = vec![b'x'; 10];
    response.clone().prepare_forwarding(&Method::GET).unwrap();
    assert!(response.prepare_forwarding(&Method::HEAD).is_err());
    let mut not_modified = BinaryResponse::new(ResponseHead::new(StatusCode::NOT_MODIFIED));
    let (name, value) = field("x-checksum", "1");
    not_modified.trailers.append(name, value);
    assert!(not_modified.prepare_forwarding(&Method::GET).is_err());
    // A 204 has no content and no Content-Length.
    let mut no_content = BinaryResponse::new(ResponseHead::new(StatusCode::NO_CONTENT));
    no_content.clone().prepare_forwarding(&Method::GET).unwrap();
    no_content.content = b"x".to_vec();
    assert!(no_content.clone().prepare_forwarding(&Method::GET).is_err());
    no_content.content.clear();
    let (name, value) = field("content-length", "0");
    no_content.head.headers.append(name, value);
    assert!(no_content.prepare_forwarding(&Method::GET).is_err());
    // Nor does an interim response have a Content-Length.
    let mut interim = ResponseHead::new(StatusCode::from_u16(103).unwrap());
    let (name, value) = field("content-length", "0");
    interim.headers.append(name, value);
    let mut early = BinaryResponse::new(ResponseHead::new(StatusCode::OK));
    early.informational.push(interim);
    assert!(early.prepare_forwarding(&Method::GET).is_err());
}
