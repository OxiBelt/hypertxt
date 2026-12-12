use super::*;
use alloc::string::ToString;

#[test]
fn schemes() {
    assert_eq!(Scheme::from_bytes(b"HTTP"), Ok(Scheme::HTTP));
    assert_eq!(Scheme::from_bytes(b"Web+Dav").unwrap().as_str(), "web+dav");
    assert_eq!(Scheme::HTTPS.default_port(), Some(443));
    for bad in [&b""[..], b"1http", b"ht tp", b"h:"] {
        assert!(Scheme::from_bytes(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn authorities() {
    let a = Authority::from_bytes(b"example.com:8080").unwrap();
    assert_eq!((a.host(), a.port()), ("example.com", Some(8080)));
    let a = Authority::from_bytes(b"[::1]:443").unwrap();
    assert_eq!((a.host(), a.port()), ("[::1]", Some(443)));
    let a = Authority::from_bytes(b"x%41y").unwrap();
    assert_eq!((a.host(), a.port()), ("x%41y", None));
    assert_eq!(Authority::from_bytes(b"h:").unwrap().port(), None);
    for good in [
        &b"[::]"[..],
        b"[1:2:3:4:5:6:7:8]",
        b"[1::8]",
        b"[fe80::1:2]:80",
        b"[::ffff:192.0.2.1]",
        b"[1:2:3:4:5:6:1.2.3.4]",
        b"[v1.x:y]",
        b"a%41",
    ] {
        assert!(Authority::from_bytes(good).is_ok(), "{good:?}");
    }
    for bad in [
        &b""[..],
        b":80",
        b"user@host",
        b"host:65536",
        b"host:8a",
        b"a:1:2",
        b"[::1",
        b"[]",
        b"[::1]x",
        b"[!$]",
        b"[1:2:3:4:5:6:7:8:9]",
        b"[1::2::3]",
        b"[12345::]",
        b"[::256.0.0.1]",
        b"[v.x]",
        b"[1.2.3.4::]",
        b"[1:1.2.3.4::]",
        b"%00",
        b"a%7f",
        b"ho st",
        b"x%4",
        b"host/",
    ] {
        assert!(Authority::from_bytes(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn paths() {
    let p = PathAndQuery::from_bytes(b"/a/b?c=d&e").unwrap();
    assert_eq!((p.path(), p.query()), ("/a/b", Some("c=d&e")));
    assert_eq!(PathAndQuery::from_bytes(b"/").unwrap().query(), None);
    assert!(PathAndQuery::from_bytes(b"*").unwrap().is_asterisk());
    for bad in [
        &b""[..],
        b"a",
        b"/a b",
        b"/a#b",
        b"/\x7f",
        b"/\xc3\xa9",
        b"**",
    ] {
        assert!(PathAndQuery::from_bytes(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn uris() {
    let uri = Uri::from_bytes(b"HTTP://Example.com:81/x?y#frag").unwrap();
    assert_eq!(uri.scheme(), Some(&Scheme::HTTP));
    assert_eq!(uri.authority().unwrap().as_str(), "Example.com:81");
    assert_eq!(uri.path_and_query().as_str(), "/x?y");
    assert_eq!(uri.to_string(), "http://Example.com:81/x?y");
    let uri = Uri::from_bytes(b"http://h").unwrap();
    assert_eq!(uri.path_and_query(), &PathAndQuery::ROOT);
    let uri = Uri::from_bytes(b"http://h?q").unwrap();
    assert_eq!(uri.path_and_query().as_str(), "/?q");
    let uri = Uri::from_bytes(b"/only?path").unwrap();
    assert_eq!((uri.scheme(), uri.authority()), (None, None));
    for bad in [
        &b"http:/h"[..],
        b"http://",
        b"h",
        b"http://u@h/",
        b"http://h h",
    ] {
        assert!(Uri::from_bytes(bad).is_err(), "{bad:?}");
    }
}
