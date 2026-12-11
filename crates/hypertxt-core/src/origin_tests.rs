use alloc::string::ToString;

use super::*;

fn of(text: &str) -> Origin {
    match Reference::parse(text.as_bytes()) {
        Ok(uri) => Origin::of(&uri),
        Err(err) => panic!("{text:?}: {err}"),
    }
}

#[test]
fn computes_tuple_origins() {
    let o = of("HTTP://User@Example.COM/a?b#c");
    assert!(!o.is_opaque());
    assert_eq!(o.scheme().map(Scheme::as_str), Some("http"));
    assert_eq!(o.host(), Some(&Host::Name("example.com".into())));
    assert_eq!(o.port(), Some(80));
    assert_eq!(o.to_string(), "http://example.com");
    assert_eq!(
        of("https://example.com:8443/").to_string(),
        "https://example.com:8443"
    );
    assert_eq!(
        of("wss://example.com:443/").to_string(),
        "wss://example.com"
    );
    assert_eq!(of("ws://[::1]:80/").to_string(), "ws://[::1]");
    assert_eq!(of("http://192.0.2.1:/").to_string(), "http://192.0.2.1");
    assert_eq!(
        of("foo://example.com:7/").to_string(),
        "foo://example.com:7"
    );
    assert_eq!(
        of("http://%41%2f%7E.Example/").to_string(),
        "http://a%2F~.example"
    );
    // Normalization can turn a registered name into an IPv4 address.
    assert!(of("http://%31.2.3.4/").same_origin(&of("http://1.2.3.4/")));
    assert!(of("http://[V1.A]/").same_origin(&of("http://[v1.a]/")));
}

#[test]
fn gives_opaque_origins_to_uris_without_host_and_port() {
    for text in [
        "/relative",
        "//example.com/",
        "file:///etc/passwd",
        "urn:isbn:0",
        "data:text/plain,x",
        "foo://example.com/",
        "http://example.com:65536/",
        "http:///x",
    ] {
        let o = of(text);
        assert!(o.is_opaque(), "{text:?}");
        assert_eq!(o.to_string(), "null");
        assert!(!o.same_origin(&o), "{text:?}");
        assert_eq!(o.scheme(), None);
        assert_eq!(o.host(), None);
        assert_eq!(o.port(), None);
    }
}

#[test]
fn compares_origins() {
    // RFC 6454 §3.2.1, the examples.
    let base = of("http://example.com/");
    for same in [
        "http://example.com/",
        "http://example.com:80/",
        "http://example.com/path/file",
    ] {
        assert!(base.same_origin(&of(same)), "{same:?}");
    }
    for other in [
        "http://example.com:8080/",
        "http://www.example.com/",
        "https://example.com:80/",
        "https://example.com/",
        "http://example.org/",
        "http://ietf.org/",
    ] {
        assert!(!base.same_origin(&of(other)), "{other:?}");
    }
    let uri = Reference::parse(b"HTTP://EXAMPLE.com:80/x").unwrap();
    assert!(base.contains(&uri));
    assert!(!Origin::opaque().same_origin(&base));
    assert!(!base.same_origin(&Origin::opaque()));
}

#[test]
fn builds_origins() {
    let o = Origin::new(Scheme::HTTPS, Host::Name("Example.COM".into()), 443).unwrap();
    assert_eq!(o.to_string(), "https://example.com");
    let v4 = Origin::new(Scheme::HTTP, Host::Name("%31.2.3.4".into()), 80).unwrap();
    assert_eq!(v4.host(), Some(&Host::Ipv4([1, 2, 3, 4].into())));
    let future = Origin::new(Scheme::HTTP, Host::Future("V1.AB".into()), 80).unwrap();
    assert_eq!(future.to_string(), "http://[v1.ab]");
    for bad in [
        Host::Name("".into()),
        Host::Name("\u{e9}x".into()),
        Host::Name("a b/c".into()),
        Host::Name("a\r\nb".into()),
        Host::Future("v1.x]:9 http://evil".into()),
    ] {
        assert_eq!(
            Origin::new(Scheme::HTTP, bad.clone(), 80).err(),
            Some(InvalidOrigin),
            "{bad:?}"
        );
    }
    let v4 = Origin::new(Scheme::HTTP, Host::Ipv4([192, 0, 2, 1].into()), 8080).unwrap();
    assert_eq!(v4.to_string(), "http://192.0.2.1:8080");
    assert_eq!(v4.to_header_value().as_bytes(), b"http://192.0.2.1:8080");
    assert_eq!(Origin::opaque().to_header_value().as_bytes(), b"null");
}

#[test]
fn parses_serialized_origins() {
    for (text, serialized) in [
        ("http://example.com", "http://example.com"),
        ("HTTPS://Example.COM:443", "https://example.com"),
        ("http://example.com:8080", "http://example.com:8080"),
        ("http://[::1]", "http://[::1]"),
        ("http://[2001:db8::1]:8080", "http://[2001:db8::1]:8080"),
        ("foo://h:1", "foo://h:1"),
        ("null", "null"),
    ] {
        let parsed = Origin::parse(text.as_bytes()).unwrap();
        assert_eq!(parsed.to_string(), serialized, "{text:?}");
    }
    for bad in [
        "",
        "example.com",
        "http://",
        "http://example.com/",
        "http://example.com:",
        "http://example.com:x",
        "http://example.com:65536",
        "http://user@example.com",
        "http://[::1",
        "foo://h",
        "1http://h",
        "Null",
        "http://a b",
    ] {
        assert_eq!(
            Origin::parse(bad.as_bytes()).err(),
            Some(InvalidOrigin),
            "{bad:?}"
        );
    }
    assert_eq!(InvalidOrigin.to_string(), "invalid serialized origin");
}

#[test]
fn parses_and_writes_the_origin_field() {
    let list = OriginList::parse_lines(["  https://a.example http://b.example:81\t"])
        .unwrap()
        .unwrap();
    assert!(!list.is_null());
    let names: Vec<_> = list.origins().iter().map(ToString::to_string).collect();
    assert_eq!(names, ["https://a.example", "http://b.example:81"]);
    assert_eq!(
        list.to_header_value().as_bytes(),
        b"https://a.example http://b.example:81"
    );

    assert!(OriginList::parse(b"\r\nnull").is_err());
    let null = OriginList::parse(b"null").unwrap();
    assert!(null.is_null());
    assert!(null.origins().is_empty());
    assert_eq!(null.to_header_value().as_bytes(), b"null");

    assert!(
        OriginList::parse_lines(core::iter::empty::<&[u8]>())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        OriginList::parse_lines(["null", "null"]).err(),
        Some(ParseError::Repeated)
    );
    for bad in [
        "",
        "null null",
        "http://a  http://b",
        "http://a,http://b",
        "http://a null",
    ] {
        assert_eq!(
            OriginList::parse(bad.as_bytes()).err(),
            Some(ParseError::Syntax),
            "{bad:?}"
        );
    }
    assert_eq!(ParseError::Syntax.to_string(), "invalid Origin field value");
    assert_eq!(ParseError::Repeated.to_string(), "repeated Origin field");

    let mixed = OriginList::new([of("http://a/"), Origin::opaque()]);
    assert!(mixed.is_null());
    assert_eq!(mixed.to_header_value().as_bytes(), b"null");
    assert!(OriginList::new([]).is_null());
    assert_eq!(HeaderName::ORIGIN.as_str(), "origin");
}

use crate::header::HeaderName;
