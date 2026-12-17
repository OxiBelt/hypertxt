//! `cookie_fields`: the cookie fields of draft-ietf-httpbis-rfc6265bis-22:
//! `Set-Cookie` as user agents parse it (§5.6) and servers write it
//! (§4.1), `cookie-date` (§5.1.1) and the `Cookie` field (§4.2).
//!
//! The input is a selector byte, then a field line (or, for the server
//! side, a name, a value and attributes as short fields).

use whitetext_core::cookie::{
    self, MAX_ATTRIBUTE_VALUE, MAX_NAME_VALUE, SameSite, SetCookie, parse_cookie_date,
};
use whitetext_core::date::HttpDate;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

use crate::input::Input;

/// The `cookie_fields` fuzz target.
pub fn cookie_fields(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 => set_cookie(input.rest()),
        1 => cookie_date(input.rest()),
        2 => cookie_lines(&mut input),
        _ => server_cookie(&mut input),
    }
}

/// A parsed `Set-Cookie` line keeps the limits of §5.6, and one that
/// servers may send parses back to itself.
fn set_cookie(line: &[u8]) {
    let ctl = line
        .iter()
        .any(|&b| matches!(b, 0x00..=0x08 | 0x0a..=0x1f | 0x7f));
    let Some(cookie) = SetCookie::parse(line) else {
        let pair = line.split(|&b| b == b';').next().unwrap_or(line);
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (&b""[..], pair),
        };
        let trimmed = trim(name).len() + trim(value).len();
        assert!(ctl || trimmed > MAX_NAME_VALUE, "refused a valid line");
        return;
    };
    assert!(!ctl);
    assert!(cookie.name().len() + cookie.value().len() <= MAX_NAME_VALUE);
    for part in [cookie.name(), cookie.value()] {
        assert!(!part.starts_with(b" ") && !part.starts_with(b"\t"));
        assert!(!part.ends_with(b" ") && !part.ends_with(b"\t"));
        assert!(!part.contains(&b';'));
    }
    assert!(!cookie.name().contains(&b'='));
    if let Some(domain) = cookie.domain() {
        assert!(domain.len() <= MAX_ATTRIBUTE_VALUE);
        assert!(!domain.iter().any(u8::is_ascii_uppercase));
    }
    if let Some(path) = cookie.path() {
        assert!(path.len() <= MAX_ATTRIBUTE_VALUE);
    }
    for av in cookie.extensions() {
        assert!(!av.contains(&b';'));
    }
    if let Ok(value) = cookie.to_header_value() {
        assert!(value.is_sensitive());
        assert_eq!(SetCookie::parse(value.as_bytes()).as_ref(), Some(&cookie));
    }
}

/// A date that parses is from year 1601 on, and its IMF-fixdate text
/// (which cookie-date reads too) parses to the same time.
fn cookie_date(text: &[u8]) {
    let Some(date) = parse_cookie_date(text) else {
        return;
    };
    let earliest = HttpDate::from_date_time(1601, 1, 1, 0, 0, 0).unwrap();
    assert!(date >= earliest);
    let written = date.to_header_value();
    assert_eq!(parse_cookie_date(written.as_bytes()), Some(date));
}

/// The pairs of several `Cookie` lines are those of each line in turn;
/// `find_cookie` returns the first of a name.
fn cookie_lines(input: &mut Input<'_>) {
    let lines: Vec<&[u8]> = (0..input.choose(4)).map(|_| input.short_field()).collect();
    let mut headers = HeaderMap::new();
    for line in &lines {
        let Ok(value) = HeaderValue::from_bytes(line) else {
            return;
        };
        headers.append(HeaderName::COOKIE, value);
    }
    let pairs: Vec<_> = cookie::request_cookies(&headers).collect();
    let each: Vec<_> = lines
        .iter()
        .flat_map(|line| cookie::parse_cookie_line(line))
        .collect();
    assert_eq!(pairs, each);
    for pair in &pairs {
        assert!(!pair.name().contains(&b';') && !pair.value().contains(&b';'));
        let first = pairs.iter().find(|p| p.name() == pair.name()).unwrap();
        assert_eq!(
            cookie::find_cookie(&headers, pair.name()),
            Some(first.value())
        );
    }
}

/// A cookie a server builds either fails the server rules or is written
/// as a line that a user agent parses back to it, and `append_set_cookie`
/// refuses the same name twice.
fn server_cookie(input: &mut Input<'_>) {
    let flags = input.byte();
    let mut cookie = SetCookie::new(input.short_field(), input.short_field());
    if flags & 1 != 0 {
        cookie = cookie.with_domain(input.short_field());
    }
    if flags & 2 != 0 {
        cookie = cookie.with_path(input.short_field());
    }
    if flags & 4 != 0 {
        cookie = cookie.with_max_age(i64::from(input.u32()) - 0x100);
    }
    if flags & 8 != 0
        && let Some(date) = HttpDate::from_unix_secs(i64::from(input.u32()) * 64)
    {
        cookie = cookie.with_expires(date);
    }
    if flags & 16 != 0 {
        cookie = cookie.with_extension(input.short_field());
    }
    let same_site = [
        SameSite::Default,
        SameSite::Strict,
        SameSite::Lax,
        SameSite::None,
    ];
    cookie = cookie
        .with_secure(flags & 32 != 0)
        .with_http_only(flags & 64 != 0)
        .with_same_site(same_site[usize::from(input.byte() % 4)]);
    let Ok(value) = cookie.to_header_value() else {
        return;
    };
    // User agents lowercase the domain.
    let expected = match cookie.domain() {
        Some(domain) => cookie.clone().with_domain(domain.to_ascii_lowercase()),
        None => cookie.clone(),
    };
    assert_eq!(SetCookie::parse(value.as_bytes()), Some(expected));
    let mut headers = HeaderMap::new();
    cookie::append_set_cookie(&mut headers, &cookie).unwrap();
    assert!(cookie::append_set_cookie(&mut headers, &cookie).is_err());
}

/// `bytes` without leading and trailing spaces and tabs.
fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != b' ' && b != b'\t');
    let end = bytes.iter().rposition(|&b| b != b' ' && b != b'\t');
    match (start, end) {
        (Some(start), Some(end)) => &bytes[start..=end],
        _ => &[],
    }
}
