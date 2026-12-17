use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::Protocol;
use crate::capsule::Capsule;
use crate::method::Method;
use crate::uri::{Authority, PathAndQuery, Scheme};

const WELL_KNOWN: &str = "https://example.org/.well-known/masque/tcp/{target_host}/{target_port}/";
const QUERY: &str = "https://example.com/proxy{?target_host,target_port}";

fn target(s: &str) -> Target {
    s.parse().unwrap()
}

#[test]
fn templates_of_the_draft() {
    let template = Template::parse(QUERY).unwrap();
    // Figure 2 and Figure 5.
    for (target_str, path) in [
        (
            "192.0.2.1:443",
            "/proxy?target_host=192.0.2.1&target_port=443",
        ),
        (
            "[2001:db8::1]:443",
            "/proxy?target_host=2001%3Adb8%3A%3A1&target_port=443",
        ),
    ] {
        let uri = template.expand(&target(target_str)).unwrap();
        assert_eq!(uri.path_and_query().as_str(), path);
        assert_eq!(template.match_target(path).unwrap(), target(target_str));
    }
    let names = template
        .match_target("/proxy?target_host=example.net&target_port=22")
        .unwrap();
    assert_eq!(
        names.host,
        TargetHost::Name(alloc::string::String::from("example.net"))
    );
}

#[test]
fn default_template() {
    let template = Template::default_for(
        &Scheme::HTTPS,
        &Authority::from_bytes(b"proxy.example:8443").unwrap(),
    )
    .unwrap();
    assert_eq!(
        template.as_str(),
        "https://proxy.example:8443/.well-known/masque/tcp/{target_host}/{target_port}/"
    );
    assert_eq!(template.scheme(), &Scheme::HTTPS);
    assert_eq!(template.authority().as_str(), "proxy.example:8443");
    let uri = template.expand(&target("192.0.2.1:80")).unwrap();
    assert_eq!(
        uri.to_string(),
        "https://proxy.example:8443/.well-known/masque/tcp/192.0.2.1/80/"
    );
    assert_eq!(Template::parse(WELL_KNOWN).unwrap().to_string(), WELL_KNOWN);
}

#[test]
fn templates_follow_the_rules_of_udp_proxying() {
    for template in [
        "/masque/{target_host}/{target_port}",
        "https://{target_host}.example.org/{target_port}",
        "https://example.org/{target_host}",
        "https://example.org/{+target_host}/{target_port}",
        "https://example.org/{target_host}{/target_port}",
        "https://example.org/{target_host:3}/{target_port}",
        "https://example.org/{target_host}/{target_port}#x",
        "https://example.org/caf\u{e9}/{target_host}/{target_port}",
    ] {
        assert!(Template::parse(template).is_err(), "{template}");
    }
}

#[test]
fn invalid_targets() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    for (path, error) in [
        (
            "/.well-known/masque/tcp/192.0.2.1/0/",
            TargetError::InvalidPort,
        ),
        (
            "/.well-known/masque/tcp/192.0.2.1/65536/",
            TargetError::InvalidPort,
        ),
        (
            "/.well-known/masque/tcp/192.0.2.1//",
            TargetError::InvalidPort,
        ),
        ("/.well-known/masque/tcp//443/", TargetError::InvalidHost),
        (
            "/.well-known/masque/tcp/%5B2001%3Adb8%3A%3A1%5D/443/",
            TargetError::InvalidHost,
        ),
        (
            "/.well-known/masque/tcp/fe80%3A%3A1%25eth0/443/",
            TargetError::InvalidHost,
        ),
        (
            "/.well-known/masque/udp/192.0.2.1/443/",
            TargetError::NoMatch,
        ),
    ] {
        assert_eq!(template.match_target(path), Err(error), "{path}");
    }
}

fn h1_request(path: &str, token: &'static str) -> RequestHead {
    let mut head = RequestHead::new(
        Method::GET,
        PathAndQuery::from_bytes(path.as_bytes()).unwrap(),
    );
    head.version = Version::Http11;
    for (name, value) in [
        (HeaderName::HOST, "example.com"),
        (HeaderName::CONNECTION, "Upgrade"),
        (HeaderName::UPGRADE, token),
        (HeaderName::CAPSULE_PROTOCOL, "?1"),
    ] {
        head.headers.append(name, HeaderValue::from_static(value));
    }
    head
}

#[test]
fn http1_requests() {
    let template = Template::parse(QUERY).unwrap();
    let path = "/proxy?target_host=192.0.2.1&target_port=443";
    for token in Token::ALL {
        let head = h1_request(path, token.as_str());
        assert!(is_connect_tcp(&head));
        assert_eq!(
            check_request(&head, &template),
            Ok(Request {
                target: target("192.0.2.1:443"),
                token
            })
        );
    }
    let valid = h1_request(path, UPGRADE_TOKEN);
    let mut post = valid.clone();
    post.method = Method::POST;
    let mut two_hosts = valid.clone();
    two_hosts
        .headers
        .append(HeaderName::HOST, HeaderValue::from_static("example.com"));
    let mut no_connection = valid.clone();
    no_connection.headers.remove(HeaderName::CONNECTION);
    let mut content = valid.clone();
    content
        .headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("0"));
    let both = h1_request(path, "connect-tcp, connect-tcp-12");
    for head in [post, two_hosts, no_connection, content, both] {
        assert_eq!(
            check_request(&head, &template),
            Err(RequestError::Malformed),
            "{head:?}"
        );
    }
    let udp = h1_request(path, "connect-udp");
    assert!(!is_connect_tcp(&udp));
    assert_eq!(
        check_request(&udp, &template),
        Err(RequestError::NotConnectTcp)
    );
    // Tokens compare case-insensitively.
    assert!(check_request(&h1_request(path, "Connect-TCP"), &template).is_ok());
    let mut http10 = valid;
    http10.version = Version::Http10;
    assert!(!is_connect_tcp(&http10));
    let error = check_request(&h1_request("/other", UPGRADE_TOKEN), &template).unwrap_err();
    assert_eq!(error, RequestError::Target(TargetError::NoMatch));
    assert_eq!(error.status(), StatusCode::NOT_FOUND);
    assert_eq!(RequestError::Malformed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        RequestError::Target(TargetError::InvalidPort).status(),
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn http2_requests() {
    let template = Template::parse(QUERY).unwrap();
    let mut head = RequestHead::new(
        Method::CONNECT,
        PathAndQuery::from_bytes(b"/proxy?target_host=2001%3Adb8%3A%3A1&target_port=443").unwrap(),
    );
    head.version = Version::Http2;
    head.protocol = Some(Protocol::CONNECT_TCP);
    head.scheme = Some(Scheme::HTTPS);
    head.authority = Some(Authority::from_bytes(b"example.com").unwrap());
    assert_eq!(
        check_request(&head, &template),
        Ok(Request {
            target: target("[2001:db8::1]:443"),
            token: Token::ConnectTcp,
        })
    );
    let mut interop = head.clone();
    interop.protocol = Some(Protocol::from_bytes(b"connect-tcp-12").unwrap());
    assert_eq!(
        check_request(&interop, &template).map(|r| r.token),
        Ok(Token::Interop)
    );
    let mut no_authority = head.clone();
    no_authority.authority = None;
    let mut no_scheme = head.clone();
    no_scheme.scheme = None;
    let mut get = head.clone();
    get.method = Method::GET;
    for head in [no_authority, no_scheme, get] {
        assert_eq!(
            check_request(&head, &template),
            Err(RequestError::Malformed)
        );
    }
    let mut websocket = head;
    websocket.protocol = Some(Protocol::WEBSOCKET);
    assert_eq!(
        check_request(&websocket, &template),
        Err(RequestError::NotConnectTcp)
    );
}

#[test]
fn responses() {
    let mut h1 = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
    h1.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("Upgrade"));
    h1.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("connect-tcp"));
    assert!(check_response(&h1, Version::Http11, Token::ConnectTcp));
    assert!(!check_response(&h1, Version::Http11, Token::Interop));
    let ok = ResponseHead::new(StatusCode::OK);
    assert!(!check_response(&ok, Version::Http11, Token::ConnectTcp));
    assert!(check_response(&ok, Version::Http2, Token::ConnectTcp));
    // HTTP/1.0 has no upgrades: neither a 101 nor a 2xx opens a tunnel.
    assert!(!check_response(&ok, Version::Http10, Token::ConnectTcp));
    assert!(!check_response(&h1, Version::Http10, Token::ConnectTcp));
    for status in [StatusCode::NO_CONTENT, StatusCode::BAD_GATEWAY] {
        let head = ResponseHead::new(status);
        assert!(!check_response(&head, Version::Http2, Token::ConnectTcp));
    }
    let mut sized = ResponseHead::new(StatusCode::OK);
    sized
        .headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("0"));
    assert!(!check_response(&sized, Version::Http2, Token::ConnectTcp));
}

#[test]
fn http1_refusals_are_not_stored() {
    let mut not_found = ResponseHead::new(StatusCode::NOT_FOUND);
    not_found.headers.append(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static("max-age=60"),
    );
    not_found
        .headers
        .append(HeaderName::EXPIRES, HeaderValue::from_static("0"));
    not_found
        .headers
        .append(HeaderName::ETAG, HeaderValue::from_static("\"a\""));
    prepare_response(&mut not_found, Version::Http11);
    assert!(!not_found.headers.contains(HeaderName::EXPIRES));
    assert!(!not_found.headers.contains(HeaderName::ETAG));
    let values: Vec<_> = not_found
        .headers
        .get_all(HeaderName::CACHE_CONTROL)
        .map(|v| v.as_bytes().to_vec())
        .collect();
    assert_eq!(values, vec![b"no-store".to_vec()]);
    for (status, version) in [
        (StatusCode::BAD_GATEWAY, Version::Http11),
        (StatusCode::SWITCHING_PROTOCOLS, Version::Http11),
        (StatusCode::NOT_FOUND, Version::Http2),
    ] {
        let mut head = ResponseHead::new(status);
        prepare_response(&mut head, version);
        assert!(!head.headers.contains(HeaderName::CACHE_CONTROL));
    }
}

#[test]
fn moving_from_classic_connect() {
    let h1 = classic_connect_refusal(Version::Http11);
    assert_eq!(h1.status, StatusCode::UPGRADE_REQUIRED);
    assert!(suggests_connect_tcp(&h1, Version::Http11, false));
    let h2 = classic_connect_refusal(Version::Http2);
    assert_eq!(h2.status, StatusCode::NOT_IMPLEMENTED);
    assert!(h2.headers.get(HeaderName::UPGRADE).is_none());
    assert!(suggests_connect_tcp(&h2, Version::Http2, true));
    assert!(!suggests_connect_tcp(&h2, Version::Http2, false));
    assert!(suggests_connect_tcp(&h2, Version::Http11, false));
    let mut websocket = ResponseHead::new(StatusCode::UPGRADE_REQUIRED);
    websocket
        .headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("websocket"));
    assert!(!suggests_connect_tcp(&websocket, Version::Http11, false));
    let mut interop = ResponseHead::new(StatusCode::UPGRADE_REQUIRED);
    interop.headers.append(
        HeaderName::UPGRADE,
        HeaderValue::from_static("websocket, Connect-TCP-12"),
    );
    assert!(suggests_connect_tcp(&interop, Version::Http11, false));
    let forbidden = ResponseHead::new(StatusCode::FORBIDDEN);
    assert!(!suggests_connect_tcp(&forbidden, Version::Http11, true));
}

#[test]
fn tokens() {
    assert_eq!(Token::default().as_str(), "connect-tcp");
    assert_eq!(Token::Interop.to_string(), "connect-tcp-12");
    assert_eq!(Token::from_name("CONNECT-TCP"), Some(Token::ConnectTcp));
    assert_eq!(Token::from_name("connect-tcp-11"), None);
    assert_eq!(Protocol::CONNECT_TCP.as_str(), UPGRADE_TOKEN);
}

/// Decodes `stream` handed over in pieces of `step` bytes, as a caller
/// that keeps what was not consumed: the payload, the events other than
/// payload, and the result of `finish`.
fn decode_in_steps(
    stream: &[u8],
    step: usize,
    max: usize,
) -> (Vec<u8>, Vec<Event<'static>>, Result<(), StreamError>) {
    let mut decoder = Decoder::new(max);
    let mut payload = Vec::new();
    let mut others = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut fed = 0;
    loop {
        let (n, event) = match decoder.decode(&pending) {
            Ok(decoded) => decoded,
            Err(error) => return (payload, others, Err(error)),
        };
        let event = event.map(|event| match event {
            Event::Data(bytes) => {
                payload.extend_from_slice(bytes);
                None
            }
            Event::Fin => Some(Event::Fin),
            Event::Capsule(capsule) => Some(Event::Capsule(capsule)),
            Event::Skipped {
                capsule_type,
                length,
            } => Some(Event::Skipped {
                capsule_type,
                length,
            }),
        });
        pending.drain(..n);
        let found = event.is_some();
        if let Some(Some(event)) = event {
            others.push(event);
        }
        if n == 0 && !found {
            if fed == stream.len() {
                break;
            }
            let end = (fed + step).min(stream.len());
            pending.extend_from_slice(&stream[fed..end]);
            fed = end;
        }
    }
    let end = decoder.finish(pending.len());
    (payload, others, end)
}

#[test]
fn payload_in_any_pieces() {
    let mut stream = Vec::new();
    let mut encoder = Encoder::new();
    encoder.encode_data(b"abc", &mut stream).unwrap();
    // Figure 1: type, length, payload.
    assert_eq!(stream, b"\x08\x03abc");
    encoder.encode_data(b"", &mut stream).unwrap();
    Capsule::new(0x2a, b"ext".to_vec())
        .encode(&mut stream)
        .unwrap();
    Capsule::new(0x2b, vec![7; 100])
        .encode(&mut stream)
        .unwrap();
    encoder.encode_data(&[b'x'; 300], &mut stream).unwrap();
    encoder.encode_final_data(b"end", &mut stream).unwrap();
    // Other capsule types may follow FINAL_DATA.
    Capsule::new(0x2c, Vec::new()).encode(&mut stream).unwrap();
    assert!(encoder.is_finished());
    let mut expected = b"abc".to_vec();
    expected.extend_from_slice(&[b'x'; 300]);
    expected.extend_from_slice(b"end");
    for step in [1, 2, 3, 7, 64, stream.len()] {
        let (payload, others, end) = decode_in_steps(&stream, step, 16);
        assert_eq!(payload, expected, "step {step}");
        assert_eq!(
            others,
            vec![
                Event::Capsule(Capsule::new(0x2a, b"ext".to_vec())),
                Event::Skipped {
                    capsule_type: 0x2b,
                    length: 100
                },
                Event::Fin,
                Event::Capsule(Capsule::new(0x2c, Vec::new())),
            ],
            "step {step}"
        );
        assert_eq!(end, Ok(()), "step {step}");
    }
}

#[test]
fn an_empty_final_data_is_a_fin() {
    let mut decoder = Decoder::new(16);
    assert_eq!(decoder.decode(b"\x09"), Ok((0, None)));
    assert_eq!(decoder.decode(b"\x09\x00"), Ok((2, Some(Event::Fin))));
    assert!(decoder.is_finished());
    assert_eq!(decoder.finish(0), Ok(()));
    assert_eq!(decoder.decode(b""), Ok((0, None)));
}

#[test]
fn payload_is_not_buffered() {
    // A DATA capsule of 2^30 bytes hands its payload on as it arrives.
    let mut decoder = Decoder::new(16);
    let header = b"\x08\xc0\x00\x00\x00\x40\x00\x00\x00";
    assert_eq!(decoder.decode(header), Ok((9, None)));
    assert_eq!(decoder.decode(b"xyz"), Ok((3, Some(Event::Data(b"xyz")))));
    assert_eq!(decoder.finish(0), Err(StreamError::Truncated));
}

#[test]
fn invalid_streams() {
    for (stream, error) in [
        (&b"\x09\x00\x08\x00"[..], StreamError::DataAfterFin),
        (b"\x09\x01a\x09\x00", StreamError::DataAfterFin),
        (b"\x08\x03ab", StreamError::Truncated),
        (b"\x08\x03abc\x2a\x05abc", StreamError::Truncated),
        (b"\x08", StreamError::Truncated),
        (b"\x08\x03abc", StreamError::Unfinished),
        (b"", StreamError::Unfinished),
    ] {
        let (_, _, end) = decode_in_steps(stream, 1, 16);
        assert_eq!(end, Err(error), "{stream:?}");
    }
    // Errors stick.
    let mut decoder = Decoder::new(16);
    assert_eq!(decoder.decode(b"\x09\x00"), Ok((2, Some(Event::Fin))));
    assert_eq!(decoder.decode(b"\x08\x00"), Err(StreamError::DataAfterFin));
    assert_eq!(decoder.decode(b""), Err(StreamError::DataAfterFin));
    assert_eq!(decoder.finish(0), Err(StreamError::DataAfterFin));
    // All of FINAL_DATA arrived: the end is clean even before the Fin
    // event is taken, which comes from a call that consumes nothing.
    let mut decoder = Decoder::new(16);
    assert_eq!(decoder.decode(b"\x09\x01a"), Ok((2, None)));
    assert_eq!(decoder.decode(b"a"), Ok((1, Some(Event::Data(b"a")))));
    assert_eq!(decoder.finish(0), Ok(()));
    assert_eq!(decoder.finish(1), Err(StreamError::Truncated));
    assert_eq!(decoder.decode(b""), Ok((0, Some(Event::Fin))));
    assert_eq!(decoder.finish(0), Ok(()));
}

#[test]
fn nothing_after_final_data() {
    let mut encoder = Encoder::new();
    let mut out = Vec::new();
    encoder.encode_final_data(b"", &mut out).unwrap();
    assert_eq!(out, b"\x09\x00");
    assert_eq!(
        encoder.encode_data(b"late", &mut out),
        Err(StreamError::DataAfterFin)
    );
    assert_eq!(
        encoder.encode_final_data(b"", &mut out),
        Err(StreamError::DataAfterFin)
    );
    assert_eq!(out, b"\x09\x00");
    let mut header = Vec::new();
    Encoder::new()
        .encode_header(70_000, false, &mut header)
        .unwrap();
    assert_eq!(header, b"\x08\x80\x01\x11\x70");
}
