//! `cookie_jar`: the cookie store of draft-ietf-httpbis-rfc6265bis-22
//! (`whitetext_core::cookie::Jar`): the storage model (§5.7), eviction
//! and the retrieval algorithm (§5.8.3).
//!
//! The input is a program for a jar with small limits: each step stores a
//! `Set-Cookie` line, retrieves the cookies of a request, lets time pass
//! or ends the session, for a host and path chosen from small sets and a
//! request context chosen by flag bits. After every step the jar must keep
//! the invariants of the storage model.

use std::collections::HashSet;

use whitetext_core::Method;
use whitetext_core::cookie::{Api, Context, Jar, JarConfig, SameSite, SetCookie, Site};
use whitetext_core::date::HttpDate;

use crate::input::Input;

const HOSTS: [&str; 8] = [
    "example.com",
    "www.example.com",
    "a.b.example.com",
    "example.org",
    "localhost",
    "192.0.2.1",
    "[2001:db8::1]",
    "xn--bcher-kva.example",
];

const PATHS: [&str; 6] = ["/", "/a", "/a/b", "/a/b/", "/ab", ""];

const MAX_COOKIES: usize = 12;
const MAX_PER_DOMAIN: usize = 4;
const MAX_LIFETIME: i64 = 1000;

/// The `cookie_jar` fuzz target.
pub fn cookie_jar(data: &[u8]) {
    let mut input = Input::new(data);
    let mut config = JarConfig::default();
    config.max_lifetime_secs = MAX_LIFETIME;
    config.max_cookies = MAX_COOKIES;
    config.max_cookies_per_domain = MAX_PER_DOMAIN;
    config.lax_allowing_unsafe_secs = input.bool().then_some(5);
    let mut jar = Jar::with_config(config);
    let mut now = 1_700_000_000_i64;
    for _ in 0..64 {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        let host = HOSTS[usize::from(input.byte()) % HOSTS.len()];
        let path = PATHS[usize::from(input.byte()) % PATHS.len()];
        let context = context(host, path, input.byte());
        let time = HttpDate::from_unix_secs(now).unwrap();
        match op % 4 {
            0 | 1 => store(&mut jar, input.short_field(), &context, time),
            2 => retrieve(&mut jar, &context, time),
            _ if op & 0x80 != 0 => jar.end_session(),
            _ => now += i64::from(input.byte()) * 8,
        }
        check(&jar, HttpDate::from_unix_secs(now).unwrap());
    }
}

fn context<'a>(host: &'a str, path: &'a str, flags: u8) -> Context<'a> {
    let mut context = Context::new(host, path)
        .with_secure(flags & 1 != 0)
        .with_top_level_navigation(flags & 4 != 0)
        .with_method(if flags & 8 != 0 {
            &Method::POST
        } else {
            &Method::GET
        });
    if flags & 2 != 0 {
        context = context.with_site(Site::CrossSite);
    }
    if flags & 16 != 0 {
        context = context.with_api(Api::NonHttp);
    }
    context
}

fn store(jar: &mut Jar, line: &[u8], context: &Context<'_>, now: HttpDate) {
    let Some(cookie) = SetCookie::parse(line) else {
        return;
    };
    let result = jar.store(&cookie, context, now);
    if result.is_ok() {
        // A stored cookie respects the rules of its context.
        assert!(!cookie.secure() || context.is_secure());
        assert!(!cookie.http_only() || context.api() == Api::Http);
    }
}

fn retrieve(jar: &mut Jar, context: &Context<'_>, now: HttpDate) {
    let before: Vec<_> = jar.iter().cloned().collect();
    let Some(string) = jar.cookie_string(context, now) else {
        return;
    };
    assert!(!string.is_empty());
    // Every pair comes from a fresh stored cookie that may go with the
    // request.
    for piece in string.split(|&b| b == b';') {
        let piece = piece.strip_prefix(b" ").unwrap_or(piece);
        let found = before.iter().any(|c| {
            let expected = if c.name().is_empty() {
                c.value().to_vec()
            } else {
                [c.name(), b"=", c.value()].concat()
            };
            expected == piece
                && c.expiry().is_none_or(|e| e > now)
                && (!c.is_secure() || context.is_secure())
                && (!c.is_http_only() || context.api() == Api::Http)
                && (c.same_site() == SameSite::None
                    || context.site() == Site::SameSite
                    || context.is_top_level_navigation())
        });
        // Parsed names and values hold no `;`, so the split is exact.
        assert!(found, "unexpected pair {piece:?}");
    }
}

/// The invariants of the store.
fn check(jar: &Jar, now: HttpDate) {
    let cookies: Vec<_> = jar.iter().collect();
    assert_eq!(cookies.len(), jar.len());
    assert!(jar.len() <= MAX_COOKIES);
    let mut keys = HashSet::new();
    let mut per_domain = std::collections::HashMap::<&str, usize>::new();
    for c in &cookies {
        assert!(keys.insert((c.name(), c.domain(), c.is_host_only(), c.path())));
        *per_domain.entry(c.domain()).or_default() += 1;
        assert!(!c.name().is_empty() || !c.value().is_empty());
        assert!(c.name().len() + c.value().len() <= 4096);
        assert!(c.path().starts_with(b"/"));
        assert!(!c.domain().is_empty());
        assert_eq!(c.domain(), c.domain().to_ascii_lowercase());
        if let Some(expiry) = c.expiry() {
            assert!(expiry.unix_secs() <= now.unix_secs() + MAX_LIFETIME);
        }
        if c.same_site() == SameSite::None {
            assert!(c.is_secure());
        }
        let lower = c.name().to_ascii_lowercase();
        if lower.starts_with(b"__secure-") {
            assert!(c.is_secure());
        }
        if lower.starts_with(b"__host-") {
            assert!(c.is_secure() && c.is_host_only() && c.path() == b"/");
        }
        if !c.is_host_only() {
            let domain = c.domain();
            assert!(
                domain.contains('.') || domain.starts_with('['),
                "domain cookie for {domain}"
            );
        }
    }
    assert!(per_domain.values().all(|&n| n <= MAX_PER_DOMAIN));
}
