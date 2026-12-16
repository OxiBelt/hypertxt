use alloc::string::ToString;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::*;

fn parse(value: &str) -> Result<Forwarded, InvalidForwarded> {
    Forwarded::parse(value.as_bytes())
}

#[test]
fn rfc_examples() {
    // RFC 7239 §4.
    let f = parse(r#"for="_gazonk""#).unwrap();
    assert_eq!(f.first_for(), Some(&Node::obfuscated("_gazonk").unwrap()));

    let f = parse(r#"For="[2001:db8:cafe::17]:4711""#).unwrap();
    let addr: Ipv6Addr = "2001:db8:cafe::17".parse().unwrap();
    assert_eq!(
        f.first_for().unwrap().socket_addr(),
        Some(SocketAddr::new(IpAddr::V6(addr), 4711))
    );

    let f = parse("for=192.0.2.60;proto=http;by=203.0.113.43").unwrap();
    let e = &f.elements()[0];
    assert_eq!(
        e.forwarded_for().unwrap().ip(),
        Some(Ipv4Addr::new(192, 0, 2, 60).into())
    );
    assert_eq!(
        e.by().unwrap().ip(),
        Some(Ipv4Addr::new(203, 0, 113, 43).into())
    );
    assert_eq!(e.proto(), Some(&Scheme::HTTP));

    let f = parse("for=192.0.2.43, for=198.51.100.17").unwrap();
    assert_eq!(f.elements().len(), 2);
    assert_eq!(
        f.elements()[1].forwarded_for().unwrap().ip(),
        Some(Ipv4Addr::new(198, 51, 100, 17).into())
    );

    // §6.3.
    let f = parse("for=_hidden, for=_SEVKISEK").unwrap();
    assert_eq!(
        f.elements()[1].forwarded_for().unwrap().name(),
        &NodeName::Obfuscated("_SEVKISEK".into())
    );
}

#[test]
fn lists_over_lines_are_one_list() {
    // RFC 7239 §7.1: the three forms are equivalent.
    let one = parse(r#"for=192.0.2.43,for="[2001:db8:cafe::17]",for=unknown"#).unwrap();
    let spaced = parse(r#"for=192.0.2.43, for="[2001:db8:cafe::17]", for=unknown"#).unwrap();
    let lines = Forwarded::parse_lines([
        &b"for=192.0.2.43"[..],
        br#"for="[2001:db8:cafe::17]", for=unknown"#,
    ])
    .unwrap();
    assert_eq!(one, spaced);
    assert_eq!(one, lines);
    assert_eq!(one.elements()[2].forwarded_for(), Some(&Node::unknown()));

    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::FORWARDED,
        HeaderValue::from_static("for=192.0.2.43"),
    );
    headers.append(
        HeaderName::FORWARDED,
        HeaderValue::from_static(r#"for="[2001:db8:cafe::17]", for=unknown"#),
    );
    assert_eq!(Forwarded::from_headers(&headers).unwrap(), one);
    assert!(
        Forwarded::from_headers(&HeaderMap::new())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn parameters() {
    let f = parse(
        r#"by="_proxy:_p1";for="192.0.2.1:8080";host="example.com:8443";proto=HTTPS;ext="a b""#,
    )
    .unwrap();
    let e = &f.elements()[0];
    assert_eq!(
        e.by(),
        Some(
            &Node::obfuscated("_proxy")
                .unwrap()
                .with_port(NodePort::obfuscated("_p1").unwrap())
        )
    );
    assert_eq!(
        e.forwarded_for().unwrap().socket_addr(),
        Some(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 8080)))
    );
    assert_eq!(e.host().unwrap().as_str(), "example.com:8443");
    assert_eq!(e.proto(), Some(&Scheme::HTTPS));
    assert_eq!(e.extension("EXT"), Some(&b"a b"[..]));
    assert_eq!(e.extensions().collect::<Vec<_>>(), [("ext", &b"a b"[..])]);
    // Parameter names are case-insensitive; `unknown` too.
    let f = parse("FOR=UNKNOWN;Host=example.com").unwrap();
    assert_eq!(f.first_for(), Some(&Node::unknown()));
    // Whitespace around `;` and empty parameters and elements.
    let f = parse(" , for=unknown ; ; proto=http ,, by=unknown ,").unwrap();
    assert_eq!(f.elements().len(), 2);
    assert_eq!(f.elements()[0].proto(), Some(&Scheme::HTTP));
    assert_eq!(f.elements()[1].by(), Some(&Node::unknown()));
    // A trailing `;` is an empty parameter, which is allowed.
    assert!(parse("for=unknown;").is_ok());
    // Elements of only `;` are dropped, so that what is read writes back.
    assert!(parse(";").unwrap().is_empty());
    let f = parse("; , for=unknown, ;;").unwrap();
    assert_eq!(f.elements().len(), 1);
    let mut with_empty = Forwarded::new();
    with_empty.push(Element::new());
    assert!(with_empty.is_empty());
    assert_eq!(with_empty.to_header_value(), None);
    with_empty.push(Element::new().with_for(Node::unknown()));
    with_empty.push(Element::new());
    assert_eq!(with_empty.elements().len(), 1);
    let value = with_empty.to_header_value().unwrap();
    assert_eq!(value.as_bytes(), b"for=unknown");
}

#[test]
fn invalid_values() {
    for value in [
        // A parameter twice in one element (§4).
        "for=unknown;for=unknown",
        "for=unknown;For=_x",
        "x=1;X=2",
        // No value, or not a token or quoted string.
        "for",
        "for=",
        "for=[::1]",
        "for=\"unterminated",
        // An IPv6 address without brackets, or a port without quotes is
        // still a valid quoted value; these are not.
        "for=\"2001:db8::1\"",
        "for=\"[2001:db8::1]x\"",
        "for=\"[fe80::1%25eth0]\"",
        "for=\"[v1.x]\"",
        // Leading zeros, five-digit ports above 65535, six digits.
        "for=192.0.2.01",
        "for=\"192.0.2.1:65536\"",
        "for=\"192.0.2.1:000001\"",
        "for=\"192.0.2.1:\"",
        // Names that are neither addresses, `unknown` nor obfuscated.
        "for=example.com",
        "for=_",
        "for=\"_a b\"",
        "for=\"_x:_\"",
        // `host` must be uri-host [":" port], `proto` a URI scheme.
        "host=\"a b\"",
        "host=\"example.com:x\"",
        "proto=1http",
        "proto=\"ht tp\"",
        // Garbage between elements.
        "for=unknown for=unknown",
    ] {
        assert_eq!(parse(value), Err(InvalidForwarded), "{value}");
    }
}

#[test]
fn nodes() {
    assert_eq!(
        Node::parse(b"192.0.2.43:47011").unwrap(),
        Node::from(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 43), 47011)))
    );
    assert_eq!(Node::parse(b"unknown:_p").unwrap().ip(), None);
    assert_eq!(Node::parse(b"192.0.2.43:_p").unwrap().socket_addr(), None);
    assert!(Node::obfuscated("hidden").is_err());
    assert!(NodePort::obfuscated("_").is_err());
    // RFC 5952 text form.
    let v6: Ipv6Addr = "2001:DB8:0:0:0:0:0:1".parse().unwrap();
    assert_eq!(Node::from(IpAddr::V6(v6)).to_string(), "[2001:db8::1]");
}

#[test]
fn serialization() {
    let peer = SocketAddr::from((Ipv6Addr::LOCALHOST, 4711));
    let element = Element::new()
        .with_for(Node::from(peer))
        .with_by(Node::obfuscated("_edge").unwrap())
        .with_host(Authority::from_bytes(b"[::1]:8080").unwrap())
        .with_proto(Scheme::HTTP)
        .with_extension("Secret", "a\"b")
        .unwrap()
        .with_extension("plain", "token")
        .unwrap();
    let value = element.to_header_value();
    assert_eq!(
        value.as_bytes(),
        br#"for="[::1]:4711";by=_edge;host="[::1]:8080";proto=http;secret="a\"b";plain=token"#
    );
    // Round trip.
    let parsed = Forwarded::parse(value.as_bytes()).unwrap();
    assert_eq!(parsed.elements(), core::slice::from_ref(&element));

    let mut list = Forwarded::new();
    assert_eq!(list.to_header_value(), None);
    list.push(Element::new().with_for(Node::unknown()));
    list.push(element);
    let value = list.to_header_value().unwrap();
    assert!(value.as_bytes().starts_with(b"for=unknown, for="));
    assert_eq!(Forwarded::parse(value.as_bytes()).unwrap(), list);

    assert!(Element::new().with_extension("for", "x").is_err());
    assert!(Element::new().with_extension("a b", "x").is_err());
    assert!(Element::new().with_extension("x", "\n").is_err());
}

#[test]
fn append_adds_a_line() {
    let mut headers = HeaderMap::new();
    assert_eq!(append(&mut headers, &Element::new()), Err(InvalidForwarded));
    assert!(headers.is_empty());
    append(&mut headers, &Element::new().with_for(Node::unknown())).unwrap();
    append(&mut headers, &Element::new().with_proto(Scheme::HTTP)).unwrap();
    assert_eq!(headers.get_all(HeaderName::FORWARDED).count(), 2);
    let f = Forwarded::from_headers(&headers).unwrap();
    assert_eq!(f.elements().len(), 2);
}
