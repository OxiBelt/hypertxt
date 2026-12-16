//! RFC 9213: targeted cache control.

use super::*;
use crate::{HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri};

const T0: i64 = 1_000_000_000;
const CDN: HeaderName = HeaderName::CDN_CACHE_CONTROL;
const CC: HeaderName = HeaderName::CACHE_CONTROL;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(T0 + secs).unwrap()
}

fn get() -> RequestHead {
    RequestHead::from_uri(
        Method::GET,
        Uri::from_bytes(b"http://example.com/a").unwrap(),
    )
}

fn response(fields: &[(HeaderName, &'static str)]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::OK);
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

fn stored(options: &CacheOptions, fields: &[(HeaderName, &'static str)]) -> CachePolicy {
    CachePolicy::new(options, &get(), &response(fields), at(0), at(0))
}

fn control(value: &'static str) -> Option<CacheControl> {
    targeted_control(&response(&[(CDN, value)]).headers, &CDN)
}

fn cdn() -> CacheOptions {
    CacheOptions::shared().targets([CDN])
}

#[test]
fn the_examples_of_rfc_9213_apply() {
    // §3.1: a CDN keeps the response 600 seconds, other shared caches 120
    // and other caches 60.
    let fields = [(CC, "max-age=60, s-maxage=120"), (CDN, "max-age=600")];
    assert_eq!(stored(&cdn(), &fields).freshness_lifetime(), 600);
    assert_eq!(
        stored(&CacheOptions::shared(), &fields).freshness_lifetime(),
        120
    );
    assert_eq!(
        stored(&CacheOptions::private(), &fields).freshness_lifetime(),
        60
    );

    // A CDN must not store it; others may for 600 seconds.
    let fields = [(CC, "max-age=600"), (CDN, "no-store")];
    assert!(!stored(&cdn(), &fields).is_storable());
    assert!(stored(&CacheOptions::shared(), &fields).is_storable());

    // `Cache-Control: no-store` with a targeted field that allows storing.
    let fields = [(CC, "no-store"), (CDN, "max-age=600")];
    let policy = stored(&cdn(), &fields);
    assert!(policy.is_storable());
    assert_eq!(policy.before_request(&get(), at(10)), BeforeRequest::Fresh);
}

#[test]
fn the_targeted_field_replaces_expires() {
    let fields = [
        (HeaderName::EXPIRES, "Sun, 09 Sep 2001 01:56:40 GMT"),
        (CDN, "must-revalidate"),
    ];
    // T0 + 600 seconds, but `Expires` is not read: no freshness.
    assert_eq!(stored(&cdn(), &fields).freshness_lifetime(), 0);
    assert_eq!(
        stored(&CacheOptions::shared(), &fields).freshness_lifetime(),
        600
    );
}

#[test]
fn invalid_or_empty_fields_are_ignored() {
    for value in ["max-age=60,", "max-age=(1 2", "", "  "] {
        assert_eq!(control(value), None, "{value:?}");
        let fields = [(CC, "max-age=60"), (CDN, value)];
        assert_eq!(
            stored(&cdn(), &fields).freshness_lifetime(),
            60,
            "{value:?}"
        );
    }
    assert_eq!(targeted_control(&HeaderMap::new(), &CDN), None);
}

#[test]
fn the_first_field_of_the_target_list_wins() {
    let example = HeaderName::from_static("examplecdn-cache-control");
    let options = CacheOptions::shared().targets([example.clone(), CDN]);
    assert_eq!(options.target_list(), [example.clone(), CDN]);
    let both = [(CDN, "max-age=600"), (example.clone(), "max-age=30")];
    assert_eq!(stored(&options, &both).freshness_lifetime(), 30);
    // An invalid first field falls back to the next.
    let fallback = [(CDN, "max-age=600"), (example, "max-age=?")];
    assert_eq!(stored(&options, &fallback).freshness_lifetime(), 600);
    // Fields not on the list change nothing.
    let other = [
        (CC, "max-age=60"),
        (HeaderName::from_static("other-cache-control"), "no-store"),
    ];
    assert!(stored(&options, &other).is_storable());
}

#[test]
fn values_map_to_directives() {
    let control = control(
        "max-age=60, no-cache=\"set-cookie\", private, x-ext=token, x-str=\"a b\", x-int=5",
    )
    .unwrap();
    assert_eq!(control.max_age(), Some(Ok(60)));
    assert_eq!(
        control.no_cache(),
        Some(FieldNames::Listed(alloc::vec![HeaderName::SET_COOKIE]))
    );
    assert_eq!(control.private(), Some(FieldNames::All));
    assert_eq!(
        control.get("x-ext").unwrap().argument(),
        Some(&b"token"[..])
    );
    assert_eq!(control.get("x-str").unwrap().argument(), Some(&b"a b"[..]));
    assert_eq!(control.get("x-int").unwrap().argument(), Some(&b"5"[..]));
    assert_eq!(control.directives().len(), 6);
}

#[test]
fn values_that_break_their_types_are_ignored() {
    for value in [
        "max-age=1.5",
        "max-age=-1",
        "max-age=\"60\"",
        "max-age=abc",
        "max-age",
        "s-maxage=?1",
        "no-store=?0",
        "no-store=1",
        "must-revalidate=\"x\"",
        "no-cache=?0",
        "no-cache=1",
        "private=token",
        "x-ext=?0",
        "x-ext=:AAA=:",
        "x-ext=@1",
        "x-ext=%\"a\"",
        "x-ext=(a b)",
    ] {
        let control = control(value).unwrap();
        assert!(control.is_empty(), "{value}: {control}");
    }
    // Parameters are ignored, and the directive kept.
    let control = control("max-age=60;a=1, no-store;b").unwrap();
    assert_eq!(control.max_age(), Some(Ok(60)));
    assert!(control.contains("no-store"));
}

#[test]
fn a_valid_field_without_known_directives_still_replaces_cache_control() {
    let fields = [(CC, "no-store"), (CDN, "x-unknown")];
    let policy = stored(&cdn(), &fields);
    // `no-store` of `Cache-Control` does not apply; the status code is
    // heuristically cacheable.
    assert!(policy.is_storable());
    assert_eq!(policy.freshness_lifetime(), 0);
}

#[test]
fn a_304_reads_the_targeted_field_again() {
    let policy = stored(&cdn(), &[(CDN, "max-age=60")]);
    let mut not_modified = ResponseHead::new(StatusCode::NOT_MODIFIED);
    not_modified
        .headers
        .append(CDN, HeaderValue::from_static("max-age=600"));
    let Revalidation::NotModified(updated) =
        policy.after_revalidation(&get(), &not_modified, at(100), at(100))
    else {
        panic!("not a 304 update");
    };
    assert_eq!(updated.freshness_lifetime(), 600);
    assert_eq!(
        updated.before_request(&get(), at(200)),
        BeforeRequest::Fresh
    );
}
