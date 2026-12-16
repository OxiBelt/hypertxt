use alloc::string::ToString;

use whitetext_core::Version;

use super::*;
use crate::handshake::ClientHandshake;

fn parse(s: &str) -> WebSocketUri {
    WebSocketUri::parse(s.as_bytes()).unwrap()
}

fn reason(s: &str) -> Reason {
    WebSocketUri::parse(s.as_bytes()).unwrap_err().0
}

#[test]
fn components_of_ws_and_wss_uris() {
    let uri = parse("ws://example.com/chat?room=1");
    assert!(!uri.is_secure());
    assert_eq!(uri.scheme(), "ws");
    assert_eq!(uri.host(), "example.com");
    assert_eq!(uri.port(), 80);
    assert_eq!(uri.resource_name().as_str(), "/chat?room=1");
    assert_eq!(uri.http_scheme(), Scheme::HTTP);
    assert_eq!(uri.to_string(), "ws://example.com/chat?room=1");

    let uri = parse("WSS://[::1]:8443/");
    assert!(uri.is_secure());
    assert_eq!(uri.scheme(), "wss");
    assert_eq!(uri.host(), "[::1]");
    assert_eq!(uri.port(), 8443);
    assert_eq!(uri.http_scheme(), Scheme::HTTPS);
    assert_eq!(uri.to_string(), "wss://[::1]:8443/");

    assert_eq!(parse("wss://example.com").port(), 443);
    assert_eq!(parse("ws://example.com:").port(), 80);
}

#[test]
fn resource_names() {
    // "/" for an empty path, "?" only before a non-empty query (§3).
    assert_eq!(parse("ws://a").resource_name().as_str(), "/");
    assert_eq!(parse("ws://a?x=1").resource_name().as_str(), "/?x=1");
    assert_eq!(parse("ws://a/p?").resource_name().as_str(), "/p");
    assert_eq!(parse("ws://a?").resource_name().as_str(), "/");
    assert_eq!(parse("ws://a/p%23q").resource_name().as_str(), "/p%23q");
}

#[test]
fn invalid_uris() {
    // Fragments MUST NOT be used (§3), even empty ones.
    assert_eq!(reason("ws://a/chat#top"), Reason::Fragment);
    assert_eq!(reason("ws://a/#"), Reason::Fragment);
    for scheme in [
        "http://a/",
        "https://a/",
        "wsx://a/",
        "w://a/",
        "a/",
        "",
        "ws",
    ] {
        assert_eq!(reason(scheme), Reason::Scheme, "{scheme}");
    }
    for syntax in [
        "ws:a/",
        "ws:/a/",
        "ws:///p",
        "ws://user@a/",
        "ws://a:99999/",
        "ws://a b/",
        "ws://a/p q",
        "ws://a/\u{e9}",
        "ws://[zz]/",
    ] {
        assert_eq!(reason(syntax), Reason::Syntax, "{syntax}");
    }
    assert!(WebSocketUri::parse(b"ws://a/\xff").is_err());
    assert_eq!("ws://a/".parse::<WebSocketUri>(), Ok(parse("ws://a/")));
    assert_eq!(WebSocketUri::try_from("ws://a/"), Ok(parse("ws://a/")));
}

#[test]
fn from_parts() {
    let authority = Authority::from_bytes(b"a:1").unwrap();
    let uri = WebSocketUri::from_parts(true, authority.clone(), PathAndQuery::ROOT).unwrap();
    assert_eq!(uri.to_string(), "wss://a:1/");
    assert!(WebSocketUri::from_parts(false, authority, PathAndQuery::ASTERISK).is_err());
}

#[test]
fn well_known_uris() {
    // RFC 8307 and RFC 8615 §3.
    assert_eq!(
        parse("ws://a/.well-known/example").well_known_name(),
        Some("example")
    );
    assert_eq!(
        parse("wss://a/.well-known/example/more?x").well_known_name(),
        Some("example")
    );
    for not in [
        "ws://a/.well-known/",
        "ws://a/.well-known",
        "ws://a/.well-known//x",
        "ws://a/foo/.well-known/example",
        "ws://a/?/.well-known/example",
        "ws://a/.WELL-KNOWN/example",
        "ws://a/.well-known/./x",
        "ws://a/.well-known/..",
        "ws://a/.well-known/%2e%2E",
        "ws://a/.well-known/acme/../../admin",
        "ws://a/x/../.well-known/acme",
        "ws://a/.well-known/a\"b",
        "ws://a/.well-known/%zz",
    ] {
        assert_eq!(parse(not).well_known_name(), None, "{not}");
    }

    let authority = Authority::from_bytes(b"example.com").unwrap();
    let uri = WebSocketUri::well_known(false, authority.clone(), "example").unwrap();
    assert_eq!(uri.to_string(), "ws://example.com/.well-known/example");
    assert_eq!(uri.well_known_name(), Some("example"));
    // Three dots, or a dot with more, are ordinary names.
    for name in ["...", ".a", "a.", "%2E%2E%2E"] {
        let uri = WebSocketUri::well_known(false, authority.clone(), name).unwrap();
        assert_eq!(uri.well_known_name(), Some(name));
    }
    let uri = WebSocketUri::well_known(true, authority.clone(), "a%2Fb:c@d").unwrap();
    assert_eq!(uri.to_string(), "wss://example.com/.well-known/a%2Fb:c@d");
    for name in [
        "", "a/b", "a?b", "a#b", "a b", "%2", "%zz", "\u{e9}", "a\"b", ".", "..", "%2E", ".%2e",
    ] {
        assert_eq!(
            WebSocketUri::well_known(false, authority.clone(), name),
            Err(InvalidWebSocketUri(Reason::WellKnownName)),
            "{name:?}"
        );
    }
}

#[test]
fn request_heads_open_the_handshake() {
    let mut head = parse("ws://example.com:8080/chat?x=1").request_head();
    assert_eq!(head.method, Method::GET);
    assert_eq!(head.scheme, Some(Scheme::HTTP));
    assert_eq!(
        head.authority.as_ref().unwrap().as_str(),
        "example.com:8080"
    );
    assert_eq!(head.path.as_ref().unwrap().as_str(), "/chat?x=1");
    ClientHandshake::http1([0; 16]).apply(&mut head);
    assert_eq!(head.version, Version::Http11);

    let mut head = parse("wss://example.com/").request_head();
    ClientHandshake::http2().apply(&mut head);
    // RFC 8441 §5: `https` for `wss`.
    assert_eq!(head.scheme, Some(Scheme::HTTPS));
}

#[test]
fn errors_display() {
    for (reason, text) in [
        (Reason::Scheme, "the URI scheme is not ws or wss"),
        (Reason::Fragment, "a WebSocket URI has a fragment"),
        (Reason::Syntax, "invalid WebSocket URI"),
        (Reason::WellKnownName, "invalid well-known URI name"),
    ] {
        assert_eq!(InvalidWebSocketUri(reason).to_string(), text);
    }
    assert_eq!(
        alloc::format!("{:?}", parse("ws://a/b")),
        "WebSocketUri(ws://a/b)"
    );
}
