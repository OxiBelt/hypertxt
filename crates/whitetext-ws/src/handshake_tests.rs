use alloc::string::ToString;
use alloc::vec::Vec;

use whitetext_core::{Authority, PathAndQuery};

use super::*;

/// The nonce of the example in §1.3, "the sample nonce".
const NONCE: [u8; 16] = *b"the sample nonce";
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn target() -> RequestHead {
    let mut head = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/chat").unwrap());
    head.authority = Some(Authority::from_bytes(b"server.example.com").unwrap());
    head
}

fn field(head: &mut ResponseHead, name: &HeaderName, value: &str) {
    head.headers.append(
        name.clone(),
        HeaderValue::from_bytes(value.as_bytes()).unwrap(),
    );
}

fn get(headers: &HeaderMap, name: &HeaderName) -> Vec<String> {
    values(headers, name)
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_example_of_the_rfc() {
    assert_eq!(accept_key(KEY.as_bytes()), ACCEPT);
    let client = ClientHandshake::http1(NONCE)
        .with_protocols(["chat", "superchat"])
        .unwrap();
    assert_eq!(client.key(), Some(KEY));
    let mut request = target();
    client.apply(&mut request);
    assert_eq!(request.method, Method::GET);
    assert_eq!(request.version, Version::Http11);
    let h = &request.headers;
    assert_eq!(get(h, &HeaderName::UPGRADE), ["websocket"]);
    assert_eq!(get(h, &HeaderName::CONNECTION), ["Upgrade"]);
    assert_eq!(get(h, &SEC_WEBSOCKET_KEY), [KEY]);
    assert_eq!(get(h, &SEC_WEBSOCKET_VERSION), ["13"]);
    assert_eq!(get(h, &SEC_WEBSOCKET_PROTOCOL), ["chat, superchat"]);

    let server = ServerHandshake::read(&request).unwrap();
    assert!(ServerHandshake::is_websocket(&request));
    assert!(!server.is_extended_connect());
    assert_eq!(
        server.protocols().collect::<Vec<_>>(),
        ["chat", "superchat"]
    );
    let response = server.response(Some("chat")).unwrap();
    assert_eq!(response.status, StatusCode::SWITCHING_PROTOCOLS);
    let h = &response.headers;
    assert_eq!(get(h, &SEC_WEBSOCKET_ACCEPT), [ACCEPT]);
    assert_eq!(get(h, &SEC_WEBSOCKET_PROTOCOL), ["chat"]);
    assert_eq!(client.check(&response), Ok(Some("chat".into())));
    assert_eq!(
        server.response(Some("other")),
        Err(HandshakeError::InvalidProtocol)
    );
    let plain = server.response(None).unwrap();
    assert_eq!(client.check(&plain), Ok(None));
}

#[test]
fn over_http2() {
    let client = ClientHandshake::http2().with_protocols(["chat"]).unwrap();
    assert_eq!(client.key(), None);
    let mut request = target();
    client.apply(&mut request);
    assert_eq!(request.scheme, Some(Scheme::HTTP));
    assert_eq!(request.method, Method::CONNECT);
    assert_eq!(request.protocol, Some(Protocol::WEBSOCKET));
    assert!(!request.headers.contains(SEC_WEBSOCKET_KEY));
    assert!(!request.headers.contains(HeaderName::UPGRADE));

    let server = ServerHandshake::read(&request).unwrap();
    assert!(server.is_extended_connect());
    let response = server.response(Some("chat")).unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert!(!response.headers.contains(SEC_WEBSOCKET_ACCEPT));
    assert_eq!(client.check(&response), Ok(Some("chat".into())));

    let mut refused = ResponseHead::new(StatusCode::NOT_FOUND);
    refused.version = Version::Http2;
    assert_eq!(
        client.check(&refused),
        Err(HandshakeError::Status(StatusCode::NOT_FOUND))
    );
    // An extended CONNECT in HTTP/1.1 is not a handshake.
    request.version = Version::Http11;
    assert_eq!(
        ServerHandshake::read(&request),
        Err(HandshakeError::NotWebSocket)
    );
}

#[test]
fn servers_refuse_invalid_requests() {
    let valid = || {
        let mut request = target();
        ClientHandshake::http1(NONCE).apply(&mut request);
        request
    };
    assert!(ServerHandshake::read(&valid()).is_ok());
    let check = |change: &dyn Fn(&mut RequestHead), error| {
        let mut request = valid();
        change(&mut request);
        assert_eq!(ServerHandshake::read(&request), Err(error), "{request:?}");
    };
    let set = |name: HeaderName, value: &'static str| {
        move |r: &mut RequestHead| {
            r.headers.remove(&name);
            if !value.is_empty() {
                r.headers
                    .append(name.clone(), HeaderValue::from_static(value));
            }
        }
    };
    use HandshakeError::*;
    check(&|r| r.method = Method::POST, NotWebSocket);
    check(&|r| r.version = Version::Http10, NotWebSocket);
    check(&|r| r.version = Version::Http2, NotWebSocket);
    // `Upgrade` in HTTP/1.0 is ignored: the request is served normally.
    let mut old = valid();
    old.version = Version::Http10;
    assert!(!ServerHandshake::is_websocket(&old));
    check(&set(HeaderName::UPGRADE, ""), NotWebSocket);
    check(&set(HeaderName::UPGRADE, "h2c"), NotWebSocket);
    check(&set(HeaderName::CONNECTION, "keep-alive"), NotWebSocket);
    check(&|r| r.authority = None, MissingHost);
    check(&set(SEC_WEBSOCKET_KEY, ""), InvalidKey);
    check(
        &set(SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ"),
        InvalidKey,
    );
    check(&set(SEC_WEBSOCKET_KEY, "c2hvcnQ="), InvalidKey);
    check(
        &|r| {
            r.headers
                .append(SEC_WEBSOCKET_KEY, HeaderValue::from_static(KEY));
        },
        InvalidKey,
    );
    check(&set(SEC_WEBSOCKET_VERSION, ""), UnsupportedVersion);
    check(&set(SEC_WEBSOCKET_VERSION, "8"), UnsupportedVersion);
    check(&set(SEC_WEBSOCKET_VERSION, "13, 8"), UnsupportedVersion);
    check(&set(SEC_WEBSOCKET_PROTOCOL, "chat, a b"), InvalidProtocol);
    check(&set(SEC_WEBSOCKET_PROTOCOL, "chat, a/b"), InvalidProtocol);

    // Case, lists and whitespace are fine.
    let mut request = valid();
    set(HeaderName::UPGRADE, "foo, WebSocket")(&mut request);
    set(HeaderName::CONNECTION, "keep-alive, upgrade")(&mut request);
    set(SEC_WEBSOCKET_VERSION, " 13 ")(&mut request);
    set(SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate")(&mut request);
    let server = ServerHandshake::read(&request).unwrap();
    // Extensions offered are ignored.
    let response = server.response(None).unwrap();
    assert!(!response.headers.contains(SEC_WEBSOCKET_EXTENSIONS));

    let response = UnsupportedVersion.response();
    assert_eq!(response.status, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(get(&response.headers, &SEC_WEBSOCKET_VERSION), ["13"]);
    assert_eq!(get(&response.headers, &HeaderName::UPGRADE), ["websocket"]);
    assert_eq!(get(&response.headers, &HeaderName::CONNECTION), ["upgrade"]);
    assert_eq!(InvalidKey.response().status, StatusCode::BAD_REQUEST);
}

#[test]
fn clients_refuse_invalid_responses() {
    let client = ClientHandshake::http1(NONCE)
        .with_protocols(["chat"])
        .unwrap();
    let valid = || {
        let mut request = target();
        client.apply(&mut request);
        ServerHandshake::read(&request)
            .unwrap()
            .response(None)
            .unwrap()
    };
    assert_eq!(client.check(&valid()), Ok(None));
    use HandshakeError::*;
    let check = |change: &dyn Fn(&mut ResponseHead), error| {
        let mut response = valid();
        change(&mut response);
        assert_eq!(client.check(&response), Err(error), "{response:?}");
    };
    check(&|r| r.status = StatusCode::OK, Status(StatusCode::OK));
    check(
        &|r| {
            r.headers.remove(HeaderName::UPGRADE);
        },
        InvalidUpgrade,
    );
    check(&|r| field(r, &HeaderName::UPGRADE, "h2c"), InvalidUpgrade);
    check(
        &|r| {
            r.headers.remove(HeaderName::CONNECTION);
        },
        InvalidUpgrade,
    );
    check(
        &|r| {
            r.headers.remove(SEC_WEBSOCKET_ACCEPT);
        },
        InvalidAccept,
    );
    check(&|r| field(r, &SEC_WEBSOCKET_ACCEPT, ACCEPT), InvalidAccept);
    check(
        &|r| {
            r.headers.remove(SEC_WEBSOCKET_ACCEPT);
            field(r, &SEC_WEBSOCKET_ACCEPT, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo");
        },
        InvalidAccept,
    );
    check(
        &|r| field(r, &SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate"),
        UnexpectedExtension,
    );
    check(
        &|r| field(r, &SEC_WEBSOCKET_PROTOCOL, "superchat"),
        InvalidProtocol,
    );
    check(
        &|r| field(r, &SEC_WEBSOCKET_PROTOCOL, "chat, chat"),
        InvalidProtocol,
    );
    // Each field at most once, even empty.
    check(
        &|r| {
            field(r, &SEC_WEBSOCKET_PROTOCOL, "chat");
            r.headers
                .append(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(""));
        },
        InvalidProtocol,
    );
    check(
        &|r| {
            for _ in 0..2 {
                r.headers
                    .append(SEC_WEBSOCKET_EXTENSIONS, HeaderValue::from_static(""));
            }
        },
        UnexpectedExtension,
    );
    // Case and whitespace in what may vary are fine.
    let mut response = valid();
    response.headers.remove(HeaderName::UPGRADE);
    field(&mut response, &HeaderName::UPGRADE, "WebSocket");
    field(&mut response, &HeaderName::CONNECTION, "keep-alive");
    assert_eq!(client.check(&response), Ok(None));

    assert_eq!(
        ClientHandshake::http1(NONCE).with_protocols(["a b"]),
        Err(InvalidProtocol)
    );
    assert_eq!(
        ClientHandshake::http1(NONCE).with_protocols([""]),
        Err(InvalidProtocol)
    );
    assert_eq!(
        ClientHandshake::http1(NONCE).with_protocols(["a", "b", "a"]),
        Err(InvalidProtocol)
    );
}

#[test]
fn applying_replaces_earlier_fields() {
    let mut request = target();
    request.headers.append(
        SEC_WEBSOCKET_EXTENSIONS,
        HeaderValue::from_static("permessage-deflate"),
    );
    let client = ClientHandshake::http1(NONCE);
    client.apply(&mut request);
    client.apply(&mut request);
    assert_eq!(get(&request.headers, &SEC_WEBSOCKET_KEY), [KEY]);
    assert_eq!(get(&request.headers, &SEC_WEBSOCKET_VERSION), ["13"]);
    assert!(!request.headers.contains(SEC_WEBSOCKET_EXTENSIONS));
    assert_eq!(get(&request.headers, &HeaderName::UPGRADE), ["websocket"]);
}

#[test]
fn repeated_subprotocols_count_once() {
    let mut request = target();
    ClientHandshake::http1(NONCE).apply(&mut request);
    for value in ["chat, superchat", "chat"] {
        request.headers.append(
            SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
    let server = ServerHandshake::read(&request).unwrap();
    assert_eq!(
        server.protocols().collect::<Vec<_>>(),
        ["chat", "superchat"]
    );
}
