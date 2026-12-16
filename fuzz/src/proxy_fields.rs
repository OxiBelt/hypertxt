//! `proxy_fields`: the fields of proxies and the paths of well-known URIs:
//! `Forwarded` (RFC 7239), `Proxy-Status` (RFC 9209, RFC 9532),
//! `CDN-Loop` (RFC 8586) and `well_known` (RFC 8615).
//!
//! The input is a program: a selector byte, then up to three field lines
//! (or, for well-known URIs, one path). Whatever parses must be written
//! back to a value that parses to the same thing; reading a field from a
//! header map agrees with reading its lines; a well-known path splits into
//! a name that `WellKnown` accepts and that matches the path.

use whitetext_core::cdn_loop::{self, CdnLoop};
use whitetext_core::forwarded::Forwarded;
use whitetext_core::proxy_status::ProxyStatus;
use whitetext_core::well_known::{self, WellKnown};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

use crate::input::Input;

/// The `proxy_fields` fuzz target.
pub fn proxy_fields(data: &[u8]) {
    let mut input = Input::new(data);
    let selector = input.byte();
    if selector % 4 == 3 {
        if let Ok(path) = core::str::from_utf8(input.rest()) {
            well_known_path(path);
        }
        return;
    }
    let lines = (0..input.choose(4))
        .map(|_| input.short_field())
        .collect::<Vec<_>>();
    match selector % 4 {
        0 => forwarded(&lines),
        1 => proxy_status(&lines),
        _ => cdn_loop(&lines),
    }
}

fn headers(name: HeaderName, lines: &[&[u8]]) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(name.clone(), HeaderValue::from_bytes(line).ok()?);
    }
    Some(headers)
}

fn forwarded(lines: &[&[u8]]) {
    let parsed = Forwarded::parse_lines(lines.iter().copied());
    if let Some(headers) = headers(HeaderName::FORWARDED, lines) {
        assert_eq!(Forwarded::from_headers(&headers), parsed);
    }
    let Ok(parsed) = parsed else {
        return;
    };
    let Some(value) = parsed.to_header_value() else {
        assert!(parsed.is_empty());
        return;
    };
    assert_eq!(Forwarded::parse(value.as_bytes()), Ok(parsed.clone()));
    for element in parsed.elements() {
        let one = Forwarded::parse(element.to_header_value().as_bytes()).unwrap();
        assert_eq!(one.elements(), core::slice::from_ref(element));
    }
}

fn proxy_status(lines: &[&[u8]]) {
    let parsed = ProxyStatus::parse_lines(lines.iter().copied());
    if let Some(headers) = headers(HeaderName::PROXY_STATUS, lines) {
        assert_eq!(ProxyStatus::from_headers(&headers), parsed);
    }
    let Ok(parsed) = parsed else {
        return;
    };
    let Some(value) = parsed.to_header_value() else {
        assert!(parsed.is_empty());
        return;
    };
    assert_eq!(
        ProxyStatus::parse_lines([value.as_bytes()]),
        Ok(parsed.clone())
    );
    for member in parsed.members() {
        // Typed accessors never panic, whatever the parameters hold.
        let _ = (member.error(), member.next_hop(), member.received_status());
        let _ = (
            member.details(),
            member.next_protocol(),
            member.next_hop_aliases(),
        );
        let value = member.to_header_value().unwrap();
        let one = ProxyStatus::parse_lines([value.as_bytes()]).unwrap();
        assert_eq!(one.members(), core::slice::from_ref(member));
    }
}

fn cdn_loop(lines: &[&[u8]]) {
    let parsed = CdnLoop::parse_lines(lines.iter().copied());
    if let Some(headers) = headers(HeaderName::CDN_LOOP, lines) {
        assert_eq!(CdnLoop::from_headers(&headers), parsed);
        if let Ok(parsed) = &parsed {
            for info in parsed.entries() {
                // Lenient counting splits at commas in quoted strings too:
                // it may count more, never less.
                assert!(cdn_loop::count(&headers, info.id()) >= parsed.count(info.id()));
            }
        }
    }
    let Ok(parsed) = parsed else {
        return;
    };
    let mut written = HeaderMap::new();
    for info in parsed.entries() {
        cdn_loop::append(&mut written, info).unwrap();
        assert!(info.is(info.id()));
    }
    assert_eq!(CdnLoop::from_headers(&written), Ok(parsed));
}

fn well_known_path(path: &str) {
    let split = well_known::split(path);
    assert_eq!(well_known::is_well_known(path), split.is_some());
    let Some((name, rest)) = split else {
        return;
    };
    assert!(rest.is_empty() || rest.starts_with('/'));
    let known = WellKnown::new(name).unwrap();
    assert_eq!(known.name(), name);
    assert!(known.matches(path));
    assert_eq!(well_known::split(&known.path()), Some((name, "")));
}
