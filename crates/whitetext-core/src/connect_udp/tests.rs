use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use super::*;
use crate::Protocol;
use crate::header::{HeaderName, HeaderValue};
use crate::method::Method;
use crate::uri::{Authority, PathAndQuery, Scheme};
use crate::uri_template::Variables;

const WELL_KNOWN: &str = "https://example.org/.well-known/masque/udp/{target_host}/{target_port}/";

fn target(s: &str) -> Target {
    s.parse().unwrap()
}

#[test]
fn templates_of_the_rfc() {
    for (template, request) in [
        (WELL_KNOWN, "/.well-known/masque/udp/192.0.2.6/443/"),
        (
            "https://proxy.example.org:4443/masque?h={target_host}&p={target_port}",
            "/masque?h=192.0.2.6&p=443",
        ),
        (
            "https://proxy.example.org:4443/masque{?target_host,target_port}",
            "/masque?target_host=192.0.2.6&target_port=443",
        ),
    ] {
        let template = Template::parse(template).unwrap();
        let uri = template.expand(&target("192.0.2.6:443")).unwrap();
        assert_eq!(uri.path_and_query().as_str(), request);
        assert_eq!(
            template.match_target(request).unwrap(),
            target("192.0.2.6:443")
        );
    }
}

#[test]
fn invalid_templates() {
    for template in [
        // Not absolute, no authority or no path.
        "/masque/{target_host}/{target_port}",
        "https:///{target_host}/{target_port}",
        "https://example.org{?target_host,target_port}",
        // A variable in the authority.
        "https://{target_host}.example.org/{target_port}",
        // Missing variables.
        "https://example.org/{target_host}",
        "https://example.org/{target_port}/{host}",
        // Operators and level 4 modifiers.
        "https://example.org/{+target_host}/{target_port}",
        "https://example.org/{target_host}/{target_port}{#x}",
        "https://example.org/{target_host}{.target_port}",
        "https://example.org/{target_host}{/target_port}",
        "https://example.org/{target_host}{;target_port}",
        "https://example.org/{target_host:3}/{target_port}",
        "https://example.org/{target_host*}/{target_port}",
        // A fragment, a space, non-ASCII, a broken expression.
        "https://example.org/{target_host}/{target_port}#f",
        "https://example.org/ {target_host}/{target_port}",
        "https://example.org/\u{e9}/{target_host}/{target_port}",
        "https://example.org/{target_host/{target_port}",
    ] {
        assert!(Template::parse(template).is_err(), "{template}");
    }
    let error = Template::parse("https://example.org/{target_host}").unwrap_err();
    assert_eq!(error.reason(), "no target_host or target_port");
}

#[test]
fn default_template() {
    let template = Template::default_for(
        &Scheme::HTTP,
        &Authority::from_bytes(b"proxy.example:8080").unwrap(),
    )
    .unwrap();
    assert_eq!(
        template.as_str(),
        "http://proxy.example:8080/.well-known/masque/udp/{target_host}/{target_port}/"
    );
    assert_eq!(template.scheme(), &Scheme::HTTP);
    assert_eq!(template.authority().as_str(), "proxy.example:8080");
    let uri = template.expand(&target("dns.example:53")).unwrap();
    assert_eq!(
        uri.to_string(),
        "http://proxy.example:8080/.well-known/masque/udp/dns.example/53/"
    );
}

#[test]
fn ipv6_colons_are_encoded() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    let uri = template.expand(&target("[2001:db8::42]:443")).unwrap();
    assert_eq!(
        uri.path_and_query().as_str(),
        "/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/"
    );
    let found = template
        .match_target("/.well-known/masque/udp/2001%3adb8%3A%3A42/443/")
        .unwrap();
    assert_eq!(
        found.host,
        TargetHost::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42))
    );
    assert_eq!(
        found.socket_addr().unwrap().to_string(),
        "[2001:db8::42]:443"
    );
    assert_eq!(found.to_string(), "[2001:db8::42]:443");
}

#[test]
fn invalid_targets() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    for (path, error) in [
        (
            "/.well-known/masque/udp/192.0.2.6/0/",
            TargetError::InvalidPort,
        ),
        (
            "/.well-known/masque/udp/192.0.2.6/65536/",
            TargetError::InvalidPort,
        ),
        (
            "/.well-known/masque/udp/192.0.2.6/%2B443/",
            TargetError::InvalidPort,
        ),
        (
            "/.well-known/masque/udp/192.0.2.6//",
            TargetError::InvalidPort,
        ),
        ("/.well-known/masque/udp//443/", TargetError::InvalidHost),
        // A zone identifier, an encoded slash, non-ASCII, brackets.
        (
            "/.well-known/masque/udp/fe80%3A%3A1%25eth0/443/",
            TargetError::InvalidHost,
        ),
        (
            "/.well-known/masque/udp/a%2Fb/443/",
            TargetError::InvalidHost,
        ),
        (
            "/.well-known/masque/udp/caf%C3%A9/443/",
            TargetError::InvalidHost,
        ),
        (
            "/.well-known/masque/udp/%5B%3A%3A1%5D/443/",
            TargetError::InvalidHost,
        ),
        ("/.well-known/masque/udp/%zz/443/", TargetError::InvalidHost),
        // Not the template.
        (
            "/.well-known/masque/udp/192.0.2.6/443",
            TargetError::NoMatch,
        ),
        (
            "/.well-known/masque/udp/192.0.2.6/443/x",
            TargetError::NoMatch,
        ),
        (
            "/.well-known/masque/tcp/192.0.2.6/443/",
            TargetError::NoMatch,
        ),
        ("/.well-known/masque/udp/a,b/443/", TargetError::NoMatch),
        // The unencoded wildcard belongs to RFC 9484 only.
        ("/.well-known/masque/udp/*/443/", TargetError::NoMatch),
    ] {
        assert_eq!(template.match_target(path), Err(error), "{path}");
    }
}

#[test]
fn query_expressions_in_any_order() {
    let template =
        Template::parse("http://proxy.example/masque{?target_host,target_port}").unwrap();
    assert_eq!(
        template.match_target("/masque?target_port=53&target_host=dns.example"),
        Ok(target("dns.example:53"))
    );
    for path in [
        "/masque?target_host=dns.example",
        "/masque?target_host=a&target_host=b&target_port=53",
        "/masque?target_host=a&target_port=53&other=1",
        "/masque",
    ] {
        assert!(template.match_target(path).is_err(), "{path}");
    }
}

#[test]
fn other_variables() {
    let template =
        Template::parse("http://proxy.example/{tenant}/udp/{target_host}/{target_port}").unwrap();
    let mut extra = Variables::new();
    extra.set("tenant", "blue team");
    extra.set("target_host", "ignored");
    let uri = template
        .expand_with(&target("192.0.2.1:53"), &extra)
        .unwrap();
    assert_eq!(
        uri.path_and_query().as_str(),
        "/blue%20team/udp/192.0.2.1/53"
    );
    let vars = template
        .match_variables("/blue%20team/udp/192.0.2.1/53")
        .unwrap();
    assert_eq!(vars["tenant"], "blue%20team");
    // An undefined variable expands to nothing.
    let uri = template.expand(&target("192.0.2.1:53")).unwrap();
    assert_eq!(uri.path_and_query().as_str(), "//udp/192.0.2.1/53");
}

#[test]
fn literals_end_simple_values() {
    let template = Template::parse("http://proxy.example/u/{target_host}-{target_port}").unwrap();
    assert_eq!(
        template.match_target("/u/192.0.2.1-53"),
        Ok(target("192.0.2.1:53"))
    );
}

#[test]
fn targets() {
    assert_eq!(
        target("192.0.2.1:53").host,
        TargetHost::Ipv4(Ipv4Addr::new(192, 0, 2, 1))
    );
    assert_eq!(
        target("Example.COM:53").host,
        TargetHost::Name("Example.COM".into())
    );
    for invalid in [
        "::1:53", "[::1]", "host:0", "host:x", ":53", "a/b:53", "[::1:53",
    ] {
        assert!(invalid.parse::<Target>().is_err(), "{invalid}");
    }
    assert!(Target::new(TargetHost::Name(" ".into()), 1).is_err());
    assert_eq!(
        Target::from_variables("192.0.2.1", "00053").unwrap().port,
        53
    );
}

fn h1_request(path: &str) -> RequestHead {
    let mut head = RequestHead::new(
        Method::GET,
        PathAndQuery::from_bytes(path.as_bytes()).unwrap(),
    );
    head.version = Version::Http11;
    for (name, value) in [
        (HeaderName::HOST, "example.org"),
        (HeaderName::CONNECTION, "Upgrade"),
        (HeaderName::UPGRADE, "connect-udp"),
        (HeaderName::CAPSULE_PROTOCOL, "?1"),
    ] {
        head.headers.append(name, HeaderValue::from_static(value));
    }
    head
}

#[test]
fn http1_requests() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    let path = "/.well-known/masque/udp/192.0.2.6/443/";
    assert!(is_connect_udp(&h1_request(path)));
    assert_eq!(
        check_request(&h1_request(path), &template),
        Ok(target("192.0.2.6:443"))
    );
    let mut post = h1_request(path);
    post.method = Method::POST;
    let mut two_hosts = h1_request(path);
    two_hosts
        .headers
        .append(HeaderName::HOST, HeaderValue::from_static("other"));
    let mut no_connection = h1_request(path);
    no_connection.headers.remove(HeaderName::CONNECTION);
    let mut two_tokens = h1_request(path);
    two_tokens.headers.remove(HeaderName::UPGRADE);
    two_tokens.headers.append(
        HeaderName::UPGRADE,
        HeaderValue::from_static("connect-udp, h2c"),
    );
    let mut content = h1_request(path);
    content
        .headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("0"));
    for head in [post, two_hosts, no_connection, two_tokens, content] {
        assert_eq!(
            check_request(&head, &template),
            Err(RequestError::Malformed),
            "{head:?}"
        );
    }
    let mut http10 = h1_request(path);
    http10.version = Version::Http10;
    assert_eq!(
        check_request(&http10, &template),
        Err(RequestError::NotConnectUdp)
    );
    let error = check_request(&h1_request("/other"), &template).unwrap_err();
    assert_eq!(error, RequestError::Target(TargetError::NoMatch));
    assert_eq!(error.status(), StatusCode::NOT_FOUND);
    assert_eq!(RequestError::Malformed.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn http2_requests() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    let mut head = RequestHead::new(
        Method::CONNECT,
        PathAndQuery::from_bytes(b"/.well-known/masque/udp/192.0.2.6/443/").unwrap(),
    );
    head.version = Version::Http2;
    head.protocol = Some(Protocol::CONNECT_UDP);
    head.scheme = Some(Scheme::HTTPS);
    head.authority = Some(Authority::from_bytes(b"example.org").unwrap());
    assert_eq!(check_request(&head, &template), Ok(target("192.0.2.6:443")));
    let mut no_authority = head.clone();
    no_authority.authority = None;
    let mut get = head.clone();
    get.method = Method::GET;
    for head in [no_authority, get] {
        assert_eq!(
            check_request(&head, &template),
            Err(RequestError::Malformed)
        );
    }
    let mut websocket = head;
    websocket.protocol = Some(Protocol::WEBSOCKET);
    assert_eq!(
        check_request(&websocket, &template),
        Err(RequestError::NotConnectUdp)
    );
}

#[test]
fn responses() {
    let mut h1 = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
    h1.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
    h1.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("connect-udp"));
    assert!(check_response(&h1, Version::Http11));
    let mut other = h1.clone();
    other.headers.remove(HeaderName::UPGRADE);
    other
        .headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("connect-ip"));
    assert!(!check_response(&other, Version::Http11));
    assert!(!check_response(
        &ResponseHead::new(StatusCode::OK),
        Version::Http11
    ));
    assert!(check_response(
        &ResponseHead::new(StatusCode::OK),
        Version::Http2
    ));
    assert!(!check_response(
        &ResponseHead::new(StatusCode::NO_CONTENT),
        Version::Http2
    ));
    assert!(!check_response(
        &ResponseHead::new(StatusCode::NOT_FOUND),
        Version::Http2
    ));
    let mut typed = ResponseHead::new(StatusCode::OK);
    typed.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    assert!(!check_response(&typed, Version::Http2));
}

#[test]
fn datagrams() {
    let mut out = Vec::new();
    encode_udp_payload(b"", &mut out).unwrap();
    assert_eq!(out, [0]);
    assert_eq!(decode_datagram(&out), Ok(Datagram::Udp(b"")));
    let max = [1; MAX_UDP_PAYLOAD + 1];
    let mut out = Vec::new();
    encode_udp_payload(&max[..MAX_UDP_PAYLOAD], &mut out).unwrap();
    assert_eq!(
        decode_datagram(&out),
        Ok(Datagram::Udp(&max[..MAX_UDP_PAYLOAD]))
    );
    assert_eq!(
        encode_udp_payload(&max, &mut Vec::new()),
        Err(DatagramError::TooLong)
    );
    let mut long = vec![0];
    long.extend_from_slice(&max);
    assert_eq!(decode_datagram(&long), Err(DatagramError::TooLong));
    assert_eq!(decode_datagram(b""), Err(DatagramError::Truncated));
    assert_eq!(decode_datagram(b"\x40"), Err(DatagramError::Truncated));
    assert_eq!(
        decode_datagram(b"\x40\x02xy"),
        Ok(Datagram::Other {
            context_id: 2,
            payload: b"xy"
        })
    );
    // Only UDP payloads are bounded.
    let mut other = vec![0x02];
    other.extend_from_slice(&max);
    assert!(matches!(
        decode_datagram(&other),
        Ok(Datagram::Other { context_id: 2, .. })
    ));
}
