use super::*;
use whitetext_core::Scheme;

fn request(bytes: &[u8]) -> Result<RequestHead, Error> {
    match parse_request(bytes, &Limits::DEFAULT)? {
        Some((head, len)) => {
            assert_eq!(len, bytes.len(), "whole input taken");
            Ok(head)
        }
        None => panic!("incomplete: {:?}", String::from_utf8_lossy(bytes)),
    }
}

fn request_err(bytes: &[u8]) -> ErrorKind {
    request(bytes).unwrap_err().kind()
}

fn response(bytes: &[u8]) -> Result<ResponseHead, Error> {
    match parse_response(bytes, &Limits::DEFAULT)? {
        Some((head, len)) => {
            assert_eq!(len, bytes.len());
            Ok(head)
        }
        None => panic!("incomplete"),
    }
}

#[test]
fn origin_form() {
    let head = request(b"GET /a?b HTTP/1.1\r\nHost: example.com\r\nX-A:  1 \r\n\r\n").unwrap();
    assert_eq!(head.method, Method::GET);
    assert_eq!(head.version, Version::Http11);
    assert_eq!(head.scheme, None);
    assert_eq!(head.authority.unwrap().as_str(), "example.com");
    assert_eq!(head.path.unwrap().as_str(), "/a?b");
    assert_eq!(head.headers.get("x-a").unwrap(), "1");
}

#[test]
fn other_forms() {
    let head = request(b"GET http://h:8/x HTTP/1.1\r\nHost: other\r\n\r\n").unwrap();
    assert_eq!(head.scheme, Some(Scheme::HTTP));
    assert_eq!(head.authority.unwrap().as_str(), "h:8");
    let head = request(b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n").unwrap();
    assert_eq!(
        (head.authority.unwrap().port(), head.path),
        (Some(443), None)
    );
    let head = request(b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n").unwrap();
    assert!(head.path.unwrap().is_asterisk());
    assert_eq!(
        request_err(b"GET * HTTP/1.1\r\nHost: h\r\n\r\n"),
        ErrorKind::Target
    );
    assert_eq!(
        request_err(b"CONNECT h HTTP/1.1\r\nHost: h\r\n\r\n"),
        ErrorKind::Target
    );
    assert_eq!(
        request_err(b"CONNECT /x HTTP/1.1\r\nHost: h\r\n\r\n"),
        ErrorKind::Target
    );
    assert_eq!(
        request_err(b"GET x HTTP/1.1\r\nHost: h\r\n\r\n"),
        ErrorKind::Target
    );
    assert_eq!(
        request_err(b"GET http://h/#f HTTP/1.1\r\nHost: h\r\n\r\n"),
        ErrorKind::Target
    );
}

#[test]
fn host_rules() {
    assert_eq!(request_err(b"GET / HTTP/1.1\r\n\r\n"), ErrorKind::Host);
    assert_eq!(
        request_err(b"GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n"),
        ErrorKind::Host
    );
    assert_eq!(
        request_err(b"GET / HTTP/1.1\r\nHost: a@b\r\n\r\n"),
        ErrorKind::Host
    );
    assert_eq!(
        request_err(b"GET http://h/ HTTP/1.1\r\nHost: a b\r\n\r\n"),
        ErrorKind::Host
    );
    let head = request(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    assert_eq!((head.version, head.authority), (Version::Http10, None));
    let head = request(b"GET / HTTP/1.1\r\nHost:\r\n\r\n").unwrap();
    assert_eq!(head.authority, None);
}

#[test]
fn leading_empty_lines_count_toward_the_limit() {
    let limits = Limits {
        max_head_size: 32,
        ..Limits::DEFAULT
    };
    let mut bytes = b"\r\n".repeat(5);
    bytes.extend_from_slice(b"GET / HTTP/1.1\r\nHost: h\r\n");
    assert_eq!(
        parse_request(&bytes, &limits).unwrap_err().kind(),
        ErrorKind::HeadTooLarge
    );
    // Without them the request fits.
    assert!(parse_request(&bytes[10..], &limits).is_ok());
}

#[test]
fn leading_empty_lines() {
    let bytes = b"\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n";
    let (_, len) = parse_request(bytes, &Limits::DEFAULT).unwrap().unwrap();
    assert_eq!(len, bytes.len());
}

#[test]
fn start_line_errors() {
    for bad in [
        &b"GET  / HTTP/1.1\r\nHost: h\r\n\r\n"[..],
        b"GET / HTTP/1.1 \r\nHost: h\r\n\r\n",
        b"GET /\r\nHost: h\r\n\r\n",
        b"GET / http/1.1\r\nHost: h\r\n\r\n",
        b"GET\t/ HTTP/1.1\r\nHost: h\r\n\r\n",
    ] {
        assert_eq!(request_err(bad), ErrorKind::StartLine, "{bad:?}");
    }
    assert_eq!(
        request_err(b"G@T / HTTP/1.1\r\nHost: h\r\n\r\n"),
        ErrorKind::Method
    );
    assert_eq!(
        request_err(b"GET / HTTP/2.0\r\nHost: h\r\n\r\n"),
        ErrorKind::Version
    );
    // A higher minor version is read as HTTP/1.1 (RFC 9110 §6.2).
    assert_eq!(
        request(b"GET / HTTP/1.2\r\nHost: h\r\n\r\n")
            .unwrap()
            .version,
        Version::Http11
    );
    assert_eq!(
        response(b"HTTP/1.9 200 OK\r\n\r\n").unwrap().version,
        Version::Http11
    );
    assert_eq!(
        request_err(b"GET /a\x01 HTTP/1.1\r\nHost: h\r\n\r\n"),
        ErrorKind::Target
    );
}

#[test]
fn field_errors() {
    for bad in [
        &b"GET / HTTP/1.1\r\nHost: h\r\nA : b\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: h\r\nA: b\r\n c\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\n A: b\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nA\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\n: b\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nA: b\x00c\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nA: b\x7fc\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nA: b\x1bc\r\n\r\n",
    ] {
        assert_eq!(request_err(bad), ErrorKind::Field, "{bad:?}");
    }
    let head = request(b"GET / HTTP/1.1\r\nHost: h\r\nA: \xffb\tc\r\n\r\n").unwrap();
    assert_eq!(head.headers.get("a").unwrap().as_bytes(), b"\xffb\tc");
}

#[test]
fn line_endings() {
    for bad in [
        &b"GET / HTTP/1.1\nHost: h\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: h\n\n",
        b"GET / HTTP/1.1\r\nHost: h\r\n\n",
        b"GET / HTTP/1.1\r\nHost: h\rX: y\r\n\r\n",
        b"\nGET / HTTP/1.1\r\nHost: h\r\n\r\n",
    ] {
        let err = parse_request(bad, &Limits::DEFAULT).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::LineEnding, "{bad:?}");
    }
}

#[test]
fn incomplete_heads() {
    let whole = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    for end in 0..whole.len() {
        assert_eq!(
            parse_request(&whole[..end], &Limits::DEFAULT),
            Ok(None),
            "{end}"
        );
    }
}

#[test]
fn limits() {
    let limits = Limits {
        max_head_size: 32,
        max_fields: 2,
        ..Limits::DEFAULT
    };
    // A request line that alone exceeds the limit is a 414.
    let long = b"GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n";
    let error = parse_request(long, &limits).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RequestLineTooLong);
    assert_eq!(error.status(), Some(StatusCode::URI_TOO_LONG));
    let fields = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaa\r\n";
    assert_eq!(
        parse_request(fields, &limits).unwrap_err().kind(),
        ErrorKind::HeadTooLarge
    );
    let many = b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n";
    let limits = Limits {
        max_fields: 2,
        ..Limits::DEFAULT
    };
    assert_eq!(
        parse_request(many, &limits).unwrap_err().kind(),
        ErrorKind::TooManyFields
    );
}

#[test]
fn responses() {
    let head = response(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.headers.get("content-length").unwrap(), "0");
    let head = response(b"HTTP/1.0 404 \r\n\r\n").unwrap();
    assert_eq!(
        (head.status, head.version),
        (StatusCode::NOT_FOUND, Version::Http10)
    );
    let head = response(b"HTTP/1.1 599\r\n\r\n").unwrap();
    assert_eq!(head.status.as_u16(), 599);
    let head = response(b"HTTP/1.1 200 Very OK \xe2\x9c\x93\r\n\r\n").unwrap();
    assert_eq!(head.status, StatusCode::OK);
    for (bad, kind) in [
        (&b"HTTP/1.1 20 OK\r\n\r\n"[..], ErrorKind::Status),
        (b"HTTP/1.1 2000 OK\r\n\r\n", ErrorKind::Status),
        (b"HTTP/1.1 099 OK\r\n\r\n", ErrorKind::Status),
        (b"HTTP/1.1 200 O\x01K\r\n\r\n", ErrorKind::StartLine),
        (b"HTTP/1.1\r\n\r\n", ErrorKind::StartLine),
        (b"HTTP/3.0 200 OK\r\n\r\n", ErrorKind::Version),
        (b"\r\nHTTP/1.1 200 OK\r\n\r\n", ErrorKind::StartLine),
    ] {
        assert_eq!(response(bad).unwrap_err().kind(), kind, "{bad:?}");
    }
}

#[test]
fn trailers() {
    let limits = Limits::DEFAULT;
    assert_eq!(
        parse_trailers(b"\r\n", &limits),
        Ok(Some((HeaderMap::new(), 2)))
    );
    let (fields, len) = parse_trailers(b"A: 1\r\nB: 2\r\n\r\nrest", &limits)
        .unwrap()
        .unwrap();
    assert_eq!((fields.len(), len), (2, 14));
    assert_eq!(parse_trailers(b"A: 1\r\n", &limits), Ok(None));
    assert_eq!(
        parse_trailers(b"A 1\r\n\r\n", &limits).unwrap_err().kind(),
        ErrorKind::Field
    );
}

#[test]
fn response_line_folding() {
    let head = response(b"HTTP/1.1 200 OK\r\nX: a \r\n  b\r\n\tc\r\nY: d\r\n \r\n\r\n").unwrap();
    assert_eq!(head.headers.get("x").unwrap().as_bytes(), b"a b c");
    assert_eq!(head.headers.get("y").unwrap().as_bytes(), b"d");
    // A fold before any field, and folds in requests, stay errors.
    assert!(response(b"HTTP/1.1 200 OK\r\n a\r\n\r\n").is_err());
    assert_eq!(
        request_err(b"GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n"),
        ErrorKind::Field
    );
}

#[test]
fn request_line_limit_counts_the_line_only() {
    let limits = Limits {
        max_head_size: 32,
        ..Limits::DEFAULT
    };
    // Empty lines fill the limit: 431, not 414.
    let mut bytes = b"\r\n".repeat(15);
    bytes.extend_from_slice(b"GE");
    assert_eq!(
        parse_request(&bytes, &limits).unwrap_err().kind(),
        ErrorKind::HeadTooLarge
    );
    // An incomplete line under the limit waits for more.
    assert_eq!(parse_request(b"GET /aaaa", &limits), Ok(None));
}

#[test]
fn folded_lines_are_not_fields() {
    let limits = Limits {
        max_fields: 2,
        ..Limits::DEFAULT
    };
    let bytes = b"HTTP/1.1 200 OK\r\nA: 1\r\n 2\r\n 3\r\nB: 4\r\n\r\n";
    let (head, _) = parse_response(bytes, &limits).unwrap().unwrap();
    assert_eq!(head.headers.get("a").unwrap().as_bytes(), b"1 2 3");
    // A folded length is still checked as a whole.
    let bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n 5\r\n\r\n";
    let (head, _) = parse_response(bytes, &Limits::DEFAULT).unwrap().unwrap();
    assert!(crate::framing::response_framing(&Method::GET, &head).is_err());
}

#[test]
fn bytes_that_cannot_start_a_request_fail_at_once() {
    // RFC 9931 §6.1: a TLS record (content type 22) sent before a refused
    // upgrade is refused without waiting for an end of head.
    for (partial, kind) in [
        (&b"\x16\x03\x01\x02\x00\x01"[..], ErrorKind::Method),
        (b"\r\n\x16", ErrorKind::Method),
        (b"GE\x00", ErrorKind::Method),
        (b"GET\t", ErrorKind::StartLine),
    ] {
        assert_eq!(
            parse_request(partial, &Limits::DEFAULT).unwrap_err().kind(),
            kind,
            "{partial:?}"
        );
    }
    for partial in [&b"GE"[..], b"GET", b"GET ", b"GET\r", b"PRI * HTTP/2.0"] {
        assert!(parse_request(partial, &Limits::DEFAULT).unwrap().is_none());
    }
}
