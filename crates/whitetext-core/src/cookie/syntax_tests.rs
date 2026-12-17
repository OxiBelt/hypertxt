//! Tests of `Set-Cookie` parsing (§5.6) and serialization (§4.1).

use alloc::string::ToString;
use alloc::vec::Vec;

use super::*;
use crate::date::HttpDate;
use crate::{HeaderMap, HeaderName, HeaderValue};

fn parse(line: &str) -> SetCookie {
    SetCookie::parse(line.as_bytes()).expect("parses")
}

fn kind(cookie: &SetCookie) -> Option<InvalidCookieKind> {
    cookie.to_header_value().err().map(|e| e.kind())
}

#[test]
fn parses_name_and_value_leniently() {
    let cookie = parse("  a b = c d \t; x");
    assert_eq!(cookie.name(), b"a b");
    assert_eq!(cookie.value(), b"c d");
    assert_eq!(parse("noequals").name(), b"");
    assert_eq!(parse("noequals").value(), b"noequals");
    assert_eq!(parse("=v").name(), b"");
    let cookie = parse("a=b=c");
    assert_eq!((cookie.name(), cookie.value()), (&b"a"[..], &b"b=c"[..]));
    // Quotes stay; percent-encodings are not decoded.
    assert_eq!(parse("a=\"q\"").value(), b"\"q\"");
    assert_eq!(parse("a=%20").value(), b"%20");
    // Commas do not separate cookies (RFC 2109 did).
    assert_eq!(parse("a=1, b=2").value(), b"1, b=2");
}

#[test]
fn ignores_control_characters_and_long_pairs() {
    assert_eq!(SetCookie::parse(b"a=b\x7f"), None);
    assert_eq!(SetCookie::parse(b"a=b; Path=/\x00"), None);
    assert!(SetCookie::parse(b"a=b\tc").is_some());
    let long = [b"a=".as_slice(), &[b'x'; MAX_NAME_VALUE]].concat();
    assert_eq!(SetCookie::parse(&long), None);
    let fits = [b"a=".as_slice(), &[b'x'; MAX_NAME_VALUE - 1]].concat();
    assert!(SetCookie::parse(&fits).is_some());
}

#[test]
fn parses_attributes() {
    let cookie = parse(
        "a=1; expires=Wed, 21 Oct 2015 07:28:00 GMT; MAX-AGE=-5; domain=..Example.COM; \
         path=/p; secure; HTTPONLY; SameSite=strict; Partitioned; Priority=High",
    );
    assert_eq!(cookie.expires(), HttpDate::from_unix_secs(1_445_412_480));
    assert_eq!(cookie.max_age(), Some(-5));
    assert_eq!(cookie.domain(), Some(&b".example.com"[..]));
    assert_eq!(cookie.path(), Some(&b"/p"[..]));
    assert!(cookie.secure() && cookie.http_only());
    assert_eq!(cookie.same_site(), SameSite::Strict);
    let extensions: Vec<_> = cookie.extensions().collect();
    assert_eq!(extensions, [&b"Partitioned"[..], b"Priority=High"]);
}

#[test]
fn ignores_malformed_attribute_values() {
    let cookie = parse("a=1; Max-Age=10; Max-Age=1x; Max-Age=; Max-Age=+5; Max-Age=--1");
    assert_eq!(cookie.max_age(), Some(10));
    let cookie = parse("a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Expires=never");
    assert_eq!(cookie.expires(), HttpDate::from_unix_secs(1_445_412_480));
    let long = alloc::format!("a=1; Path=/ok; Path=/{}", "x".repeat(MAX_ATTRIBUTE_VALUE));
    assert_eq!(parse(&long).path(), Some(&b"/ok"[..]));
    // An unknown SameSite value is the default enforcement; the last one
    // counts.
    assert_eq!(
        parse("a=1; SameSite=Lax; SameSite=bogus").same_site(),
        SameSite::Default
    );
    assert_eq!(
        parse("a=1; SameSite=bogus; SameSite=none").same_site(),
        SameSite::None
    );
    // Legacy attributes are unknown ones.
    let cookie = parse("a=1; Version=1; Comment=\"x\"");
    assert_eq!(cookie.extensions().count(), 2);
}

#[test]
fn writes_cookies() {
    let cookie = SetCookie::new("id", "a3fWa")
        .with_expires(HttpDate::from_unix_secs(1_445_412_480).unwrap())
        .with_max_age(2_592_000)
        .with_domain("example.com")
        .with_path("/docs")
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::None)
        .with_extension("Partitioned");
    let value = cookie.to_header_value().unwrap();
    assert!(value.is_sensitive());
    assert_eq!(
        value.as_bytes(),
        &b"id=a3fWa; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=2592000; \
           Domain=example.com; Path=/docs; Secure; HttpOnly; SameSite=None; Partitioned"[..]
    );
    assert_eq!(parse(value.to_str().unwrap()), cookie);
    let removal = SetCookie::removal("id").to_header_value().unwrap();
    assert_eq!(
        removal.as_bytes(),
        b"id=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    );
    assert_eq!(cookie.to_string(), "id=a3fWa");
}

#[test]
fn refuses_what_servers_must_not_send() {
    let cases = [
        (SetCookie::new("", "v"), InvalidCookieKind::Name),
        (SetCookie::new("a b", "v"), InvalidCookieKind::Name),
        (SetCookie::new("a", "x y"), InvalidCookieKind::Value),
        (SetCookie::new("a", "x,y"), InvalidCookieKind::Value),
        (SetCookie::new("a", "\"x"), InvalidCookieKind::Value),
        (
            SetCookie::new("a", "x").with_max_age(0),
            InvalidCookieKind::MaxAge,
        ),
        (
            SetCookie::new("a", "x").with_domain("..example.com"),
            InvalidCookieKind::Domain,
        ),
        (
            SetCookie::new("a", "x").with_domain("ex_ample.com"),
            InvalidCookieKind::Domain,
        ),
        (
            SetCookie::new("a", "x").with_path("/a;b"),
            InvalidCookieKind::Path,
        ),
        (
            SetCookie::new("a", "x").with_extension(" x"),
            InvalidCookieKind::Extension,
        ),
        (
            SetCookie::new("a", "x").with_extension("Path=/"),
            InvalidCookieKind::Extension,
        ),
        (
            SetCookie::new("a", "x")
                .with_extension("Partitioned")
                .with_extension("partitioned = 1"),
            InvalidCookieKind::Extension,
        ),
        (
            SetCookie::new("a", "x").with_same_site(SameSite::None),
            InvalidCookieKind::NotSecure,
        ),
        (
            SetCookie::new("__Secure-a", "x"),
            InvalidCookieKind::NotSecure,
        ),
        (
            SetCookie::new("__host-a", "x").with_secure(true),
            InvalidCookieKind::HostPrefix,
        ),
        (
            SetCookie::new("__Host-a", "x")
                .with_secure(true)
                .with_path("/")
                .with_domain("a.b"),
            InvalidCookieKind::HostPrefix,
        ),
        (
            SetCookie::new("a", "x".repeat(MAX_NAME_VALUE)),
            InvalidCookieKind::TooLong,
        ),
    ];
    for (cookie, expected) in cases {
        assert_eq!(kind(&cookie), Some(expected), "{cookie:?}");
    }
    assert_eq!(kind(&SetCookie::new("a", "\"x\"")), None);
    assert_eq!(kind(&SetCookie::new("a", "")), None);
    let host = SetCookie::new("__Host-a", "x")
        .with_secure(true)
        .with_path("/");
    assert_eq!(kind(&host), None);
}

#[test]
fn append_refuses_a_second_cookie_of_the_same_name() {
    let mut headers = HeaderMap::new();
    append_set_cookie(&mut headers, &SetCookie::new("a", "1")).unwrap();
    append_set_cookie(&mut headers, &SetCookie::new("b", "1")).unwrap();
    let again = append_set_cookie(&mut headers, &SetCookie::new("a", "2").with_path("/x"));
    assert_eq!(again.unwrap_err().kind(), InvalidCookieKind::Duplicate);
    assert_eq!(headers.get_all(HeaderName::SET_COOKIE).count(), 2);
}

#[test]
fn reads_request_cookies() {
    let mut headers = HeaderMap::new();
    headers.append(HeaderName::COOKIE, HeaderValue::from_static(" a=1 ;b = 2;"));
    headers.append(
        HeaderName::COOKIE,
        HeaderValue::from_static("$Version=1; c=\"3\""),
    );
    let pairs: Vec<_> = request_cookies(&headers)
        .map(|p| (p.name(), p.value()))
        .collect();
    assert_eq!(
        pairs,
        [
            (&b"a"[..], &b"1"[..]),
            (b"b", b"2"),
            (b"$Version", b"1"),
            (b"c", b"\"3\"")
        ]
    );
    let pair = request_cookies(&headers).next().unwrap();
    assert_eq!(alloc::format!("{pair:?}"), "CookiePair(a=…)");
}
