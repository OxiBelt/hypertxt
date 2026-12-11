use super::*;
use crate::uri::Host;
use crate::uri::percent;
use alloc::format;
use alloc::vec;
use core::net::{Ipv4Addr, Ipv6Addr};

fn r(text: &str) -> Reference {
    Reference::parse(text.as_bytes()).unwrap()
}

#[test]
fn components() {
    let uri = r("HTTPS://user:pw@[::1]:8080/a/b?q=1/?#f/?");
    assert_eq!(uri.scheme(), Some("https"));
    assert_eq!(uri.userinfo(), Some("user:pw"));
    assert_eq!(
        (uri.host(), uri.port(), uri.port_u16()),
        (Some("[::1]"), Some("8080"), Some(8080))
    );
    assert_eq!(
        (uri.path(), uri.query(), uri.fragment()),
        ("/a/b", Some("q=1/?"), Some("f/?"))
    );
    assert_eq!(uri.to_string(), "https://user:pw@[::1]:8080/a/b?q=1/?#f/?");
    assert_eq!(
        format!("{uri:?}"),
        "\"https://<redacted>@[::1]:8080/a/b?q=1/?#f/?\""
    );
    assert!(!uri.is_absolute() && !uri.is_relative());

    let uri = r("file:///etc/hosts");
    assert_eq!((uri.host(), uri.path()), (Some(""), "/etc/hosts"));
    let uri = r("mailto:a@example.com");
    assert!(uri.is_absolute() && !uri.has_authority());
    assert_eq!(uri.path(), "a@example.com");
    let uri = r("//h:/p");
    assert!(uri.is_relative());
    assert_eq!((uri.port(), uri.port_u16()), (Some(""), None));
    assert_eq!(r("h:99999").path(), "99999");
    assert_eq!(r("//h:99999").port_u16(), None);
    for (text, path) in [
        ("", ""),
        ("a/b", "a/b"),
        ("./a:b", "./a:b"),
        ("?q", ""),
        ("#f", ""),
    ] {
        assert_eq!(r(text).path(), path, "{text}");
        assert_eq!(r(text).to_string(), text);
    }
}

#[test]
fn refused() {
    for bad in [
        "a b",
        "a:b c",
        "1a:b",
        "a:b#c#d",
        "/%",
        "/%4",
        "/%zz",
        "a:b\u{e9}",
        "a<b",
        "//u@v@h",
        "//[::1",
        "//[x]",
        "//h:8a",
        "//h:1:2",
        "a:b c",
        "//h%",
        "a@b:c",
        ":x",
        "//h/\\",
    ] {
        assert!(Reference::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn resolution_examples() {
    // RFC 3986 §5.4.1 and §5.4.2.
    let base = r("http://a/b/c/d;p?q");
    for (reference, target) in [
        ("g:h", "g:h"),
        ("g", "http://a/b/c/g"),
        ("./g", "http://a/b/c/g"),
        ("g/", "http://a/b/c/g/"),
        ("/g", "http://a/g"),
        ("//g", "http://g"),
        ("?y", "http://a/b/c/d;p?y"),
        ("g?y", "http://a/b/c/g?y"),
        ("#s", "http://a/b/c/d;p?q#s"),
        ("g#s", "http://a/b/c/g#s"),
        ("g?y#s", "http://a/b/c/g?y#s"),
        (";x", "http://a/b/c/;x"),
        ("g;x", "http://a/b/c/g;x"),
        ("g;x?y#s", "http://a/b/c/g;x?y#s"),
        ("", "http://a/b/c/d;p?q"),
        (".", "http://a/b/c/"),
        ("./", "http://a/b/c/"),
        ("..", "http://a/b/"),
        ("../", "http://a/b/"),
        ("../g", "http://a/b/g"),
        ("../..", "http://a/"),
        ("../../", "http://a/"),
        ("../../g", "http://a/g"),
        ("../../../g", "http://a/g"),
        ("../../../../g", "http://a/g"),
        ("/./g", "http://a/g"),
        ("/../g", "http://a/g"),
        ("g.", "http://a/b/c/g."),
        (".g", "http://a/b/c/.g"),
        ("g..", "http://a/b/c/g.."),
        ("..g", "http://a/b/c/..g"),
        ("./../g", "http://a/b/g"),
        ("./g/.", "http://a/b/c/g/"),
        ("g/./h", "http://a/b/c/g/h"),
        ("g/../h", "http://a/b/c/h"),
        ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
        ("g;x=1/../y", "http://a/b/c/y"),
        ("g?y/./x", "http://a/b/c/g?y/./x"),
        ("g?y/../x", "http://a/b/c/g?y/../x"),
        ("g#s/./x", "http://a/b/c/g#s/./x"),
        ("g#s/../x", "http://a/b/c/g#s/../x"),
        // Strict parsers (§5.4.2).
        ("http:g", "http:g"),
    ] {
        let resolved = r(reference).resolve(&base).unwrap();
        assert_eq!(resolved.to_string(), target, "{reference}");
        assert_eq!(r(target), resolved, "{reference}");
    }
}

#[test]
fn resolution_edges() {
    // The base needs a scheme; its fragment is not used.
    assert!(r("g").resolve(&r("//a/b")).is_err());
    assert_eq!(
        r("").resolve(&r("http://a/b#f")).unwrap().to_string(),
        "http://a/b"
    );
    // An empty base path with an authority merges under `/`.
    assert_eq!(
        r("g").resolve(&r("http://a")).unwrap().to_string(),
        "http://a/g"
    );
    // Without an authority, a path cannot start with `//`.
    let odd = r("..//g").resolve(&r("x:/a/b")).unwrap();
    assert_eq!(odd.to_string(), "x:/.//g");
    assert_eq!(r(&odd.to_string()), odd);
    assert_eq!(r("./b:c").resolve(&r("x:y")).unwrap().to_string(), "x:b:c");
    assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
    assert_eq!(remove_dot_segments("mid/content=5/../6"), "mid/6");
}

#[test]
fn normalization() {
    // RFC 3986 §6.2.2 and §6.2.3 examples.
    for (text, normal) in [
        ("HTTP://www.EXAMPLE.com/", "http://www.example.com/"),
        ("example://a/b/c/%7Bfoo%7D", "example://a/b/c/%7Bfoo%7D"),
        (
            "eXAMPLE://a/./b/../b/%63/%7bfoo%7d",
            "example://a/b/c/%7Bfoo%7D",
        ),
        ("http://example.com", "http://example.com/"),
        ("http://example.com:/", "http://example.com/"),
        ("http://example.com:80/", "http://example.com/"),
        ("http://example.com:080/", "http://example.com/"),
        ("urn:example:a/../b", "urn:example:a/../b"),
        ("foo:/a/../b", "foo:/b"),
        ("https://example.com:443?q", "https://example.com/?q"),
        ("https://example.com:80/", "https://example.com:80/"),
        (
            "http://%7E%41@H%c3%A9:8080/%2e%2E/a?%7e%2f#%7E",
            "http://~A@h%C3%A9:8080/a?~%2F#~",
        ),
        ("ftp://h:/", "ftp://h/"),
        ("ftp://h:21", "ftp://h:21"),
        ("foo://h:70000/", "foo://h:70000/"),
        ("//h:99999/x", "//h:99999/x"),
        ("http://h:70000/", "http://h:70000/"),
        ("../a/./b", "../a/./b"),
        ("/a/./b/..", "/a/"),
    ] {
        let normalized = r(text).normalized();
        assert_eq!(normalized.to_string(), normal, "{text}");
        assert_eq!(normalized.normalized(), normalized, "{text}");
        assert_eq!(r(normal), normalized, "{text}");
    }
}

#[test]
fn request_targets() {
    let uri = r("HTTP://h:81/p?q#f").to_uri().unwrap();
    assert_eq!(uri.to_string(), "http://h:81/p?q");
    assert_eq!(r("http://h").to_uri().unwrap().to_string(), "http://h/");
    for bad in [
        "/p",
        "//h/p",
        "http://u@h/",
        "http:/p",
        "http://h:65536/",
        "http:///p",
    ] {
        assert!(r(bad).to_uri().is_err(), "{bad}");
    }
    let uri = Uri::from_bytes(b"http://h/a{b}%zz?c|d").unwrap();
    let reference = Reference::from(&uri);
    assert_eq!(reference.to_string(), "http://h/a%7Bb%7D%25zz?c%7Cd");
    assert_eq!(r(&reference.to_string()), reference);
    let origin = Reference::from(&Uri::from_bytes(b"/x?y").unwrap());
    assert_eq!(origin.to_string(), "/x?y");
    let origin = Reference::from(&Uri::from_bytes(b"//h:/p").unwrap());
    assert_eq!((origin.host(), origin.path()), (None, "/.//h:/p"));
    let mut fragment = r("/x");
    fragment.set_fragment(Some("a/?b")).unwrap();
    assert_eq!(fragment.to_string(), "/x#a/?b");
    assert!(fragment.set_fragment(Some("a#b")).is_err());
}

#[test]
fn lenient() {
    let uri = Reference::parse_lenient("http://h/a b/\u{e9}?x=<1>%zz#f#g".as_bytes()).unwrap();
    assert_eq!(
        uri.to_string(),
        "http://h/a%20b/%C3%A9?x=%3C1%3E%25zz#f%23g"
    );
    assert_eq!(Reference::parse_lenient(b"/a%41"), Ok(r("/a%41")));
    assert!(Reference::parse_lenient(b"//h:x").is_err());
    let uri = Reference::parse_lenient(b"http://[::1]:8/p[0]?a[]=1#[x]").unwrap();
    assert_eq!(uri.to_string(), "http://[::1]:8/p%5B0%5D?a%5B%5D=1#%5Bx%5D");
    let uri = Reference::parse_lenient(b"//[v1.x]/a?[").unwrap();
    assert_eq!(uri.to_string(), "//[v1.x]/a?%5B");
    assert_eq!(
        Reference::parse_lenient(b"a[b]").unwrap().path(),
        "a%5Bb%5D"
    );
}

#[test]
fn hosts() {
    assert_eq!(
        Host::parse(b"192.0.2.1"),
        Ok(Host::Ipv4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(Host::parse(b"[::1]"), Ok(Host::Ipv6(Ipv6Addr::LOCALHOST)));
    assert_eq!(Host::parse(b"[v7.a:b]"), Ok(Host::Future("v7.a:b".into())));
    assert_eq!(
        Host::parse(b"1.2.3.256"),
        Ok(Host::Name("1.2.3.256".into()))
    );
    assert_eq!(Host::parse(b"01.2.3.4"), Ok(Host::Name("01.2.3.4".into())));
    assert_eq!(Host::parse(b""), Ok(Host::Name("".into())));
    assert_eq!(
        Host::parse(b"[2001:DB8::0:1]").unwrap().to_string(),
        "[2001:db8::1]"
    );
    for bad in [&b"[::1"[..], b"[1.2.3.4]", b"a b", b"a:1", b"%4"] {
        assert!(Host::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn percent_encoding() {
    assert_eq!(
        percent::encode(b"a b/c?d%", &percent::PATH),
        "a%20b/c%3Fd%25"
    );
    assert_eq!(percent::encode(b"a b/c?d", &percent::QUERY), "a%20b/c?d");
    assert_eq!(percent::encode(b"u@h:p", &percent::USERINFO), "u%40h:p");
    assert_eq!(
        percent::encode(b"u@h:p", &percent::USERINFO_PART),
        "u%40h%3Ap"
    );
    assert_eq!(
        percent::encode("\u{e9}~".as_bytes(), &percent::NON_UNRESERVED),
        "%C3%A9~"
    );
    assert_eq!(
        percent::encode(b"a\"b c", &percent::CONTROLS_AND_SPACE),
        "a%22b%20c"
    );
    let set = percent::AsciiSet::MINIMAL.add(b'x').remove(b'%');
    assert!(set.contains(b'x') && set.contains(b'%') && set.contains(0x80) && !set.contains(b'y'));
    assert_eq!(percent::encode(b"x%y", &set), "%78%25y");
    assert_eq!(
        percent::decode(b"%41%2f%2F+"),
        Ok(vec![b'A', b'/', b'/', b'+'])
    );
    for bad in [&b"%"[..], b"%4", b"%g0", b"a%"] {
        assert!(percent::decode(bad).is_err(), "{bad:?}");
    }
    for byte in 0..=255u8 {
        let encoded = percent::encode(&[byte], &percent::NON_UNRESERVED);
        assert_eq!(percent::decode(encoded.as_bytes()), Ok(vec![byte]));
    }
}
