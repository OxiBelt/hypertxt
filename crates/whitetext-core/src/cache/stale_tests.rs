//! RFC 5861: `stale-while-revalidate` and `stale-if-error`.

use super::*;
use crate::{HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri};

const T0: i64 = 1_000_000_000;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(T0 + secs).unwrap()
}

fn get(cache_control: Option<&'static str>) -> RequestHead {
    let uri = Uri::from_bytes(b"http://example.com/a").unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    if let Some(value) = cache_control {
        head.headers
            .append(HeaderName::CACHE_CONTROL, HeaderValue::from_static(value));
    }
    head
}

fn stored(options: &CacheOptions, cache_control: &'static str) -> CachePolicy {
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.append(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    CachePolicy::new(options, &get(None), &head, at(0), at(0))
}

#[test]
fn directives_are_read() {
    let control = CacheControl::parse(b"stale-while-revalidate=30, stale-if-error=\"60\"").unwrap();
    assert_eq!(control.stale_while_revalidate(), Some(Ok(30)));
    assert_eq!(control.stale_if_error(), Some(Ok(60)));
    let control = CacheControl::parse(b"stale-while-revalidate").unwrap();
    assert!(control.stale_while_revalidate().unwrap().is_err());
    assert_eq!(control.stale_if_error(), None);
}

#[test]
fn stale_while_revalidate_serves_within_its_window() {
    let options = CacheOptions::private();
    // RFC 5861 §3.1.
    let policy = stored(&options, "max-age=600, stale-while-revalidate=30");
    let request = get(None);
    assert_eq!(
        policy.before_request(&request, at(599)),
        BeforeRequest::Fresh
    );
    assert_eq!(
        policy.before_request(&request, at(600)),
        BeforeRequest::StaleWhileRevalidate
    );
    assert_eq!(
        policy.before_request(&request, at(630)),
        BeforeRequest::StaleWhileRevalidate
    );
    assert_eq!(
        policy.before_request(&request, at(631)),
        BeforeRequest::Revalidate
    );
    // A request `max-stale` that allows more still serves it as stale.
    let tolerant = get(Some("max-stale=100"));
    assert_eq!(
        policy.before_request(&tolerant, at(610)),
        BeforeRequest::Stale
    );
    assert_eq!(
        policy.before_request(&tolerant, at(720)),
        BeforeRequest::Revalidate
    );
}

#[test]
fn stale_while_revalidate_yields_to_rfc_9111() {
    let options = CacheOptions::private();
    for value in [
        "max-age=60, stale-while-revalidate=30, must-revalidate",
        "max-age=60, stale-while-revalidate=30, no-cache",
        "max-age=60, stale-while-revalidate=x",
    ] {
        let policy = stored(&options, value);
        assert_eq!(
            policy.before_request(&get(None), at(70)),
            BeforeRequest::Revalidate,
            "{value}"
        );
    }
    let policy = stored(&options, "max-age=60, stale-while-revalidate=30");
    for asked in ["no-cache", "max-age=65", "min-fresh=1"] {
        assert_eq!(
            policy.before_request(&get(Some(asked)), at(70)),
            BeforeRequest::Revalidate,
            "{asked}"
        );
    }
    // `s-maxage` and `proxy-revalidate` bind shared caches only.
    let shared = CacheOptions::shared();
    for value in [
        "s-maxage=60, stale-while-revalidate=30",
        "max-age=60, proxy-revalidate, stale-while-revalidate=30",
    ] {
        let policy = stored(&shared, value);
        assert_eq!(
            policy.before_request(&get(None), at(70)),
            BeforeRequest::Revalidate,
            "{value}"
        );
    }
    let private = stored(
        &options,
        "max-age=60, proxy-revalidate, stale-while-revalidate=30",
    );
    assert_eq!(
        private.before_request(&get(None), at(70)),
        BeforeRequest::StaleWhileRevalidate
    );
}

#[test]
fn stale_if_error_bounds_stale_responses_on_errors() {
    let options = CacheOptions::private();
    // RFC 5861 §4.1.
    let policy = stored(&options, "max-age=600, stale-if-error=1200");
    let request = get(None);
    assert!(policy.serves_stale_on_error(&request, at(900)));
    assert!(policy.serves_stale_on_error(&request, at(1800)));
    assert!(!policy.serves_stale_on_error(&request, at(1801)));
    // The request's directive applies to its request, before the
    // response's.
    let strict = get(Some("stale-if-error=10"));
    assert!(policy.serves_stale_on_error(&strict, at(610)));
    assert!(!policy.serves_stale_on_error(&strict, at(611)));
    let tolerant = get(Some("stale-if-error=5000"));
    assert!(policy.serves_stale_on_error(&tolerant, at(5600)));
    let invalid = get(Some("stale-if-error=soon"));
    assert!(!policy.serves_stale_on_error(&invalid, at(1801)));
}

#[test]
fn a_request_stale_if_error_alone_bounds_too() {
    let options = CacheOptions::private();
    let policy = stored(&options, "max-age=60");
    // Without the directive, a disconnected cache may serve any stale
    // response.
    assert!(policy.serves_stale_on_error(&get(None), at(100_000)));
    let request = get(Some("stale-if-error=30"));
    assert!(policy.serves_stale_on_error(&request, at(90)));
    assert!(!policy.serves_stale_on_error(&request, at(91)));
}

#[test]
fn stale_if_error_yields_to_must_revalidate() {
    let options = CacheOptions::private();
    let policy = stored(&options, "max-age=60, stale-if-error=600, must-revalidate");
    assert!(!policy.serves_stale_on_error(&get(None), at(70)));
    let request = get(Some("stale-if-error=600"));
    assert!(!policy.serves_stale_on_error(&request, at(70)));
}

#[test]
fn requests_that_want_fresh_responses_are_not_served_stale() {
    let options = CacheOptions::private();
    let policy = stored(&options, "max-age=60, stale-while-revalidate=30");
    // Age 70 is within both the request's `max-age` and the window.
    for control in ["max-age=100", "min-fresh=0", "max-age=100, min-fresh=0"] {
        assert_eq!(
            policy.before_request(&get(Some(control)), at(70)),
            BeforeRequest::Revalidate,
            "{control}"
        );
    }
    // An invalid `max-stale` is ignored.
    assert_eq!(
        policy.before_request(&get(Some("max-age=100, max-stale=soon")), at(70)),
        BeforeRequest::Revalidate
    );
    // `max-stale` allows stale responses again.
    assert_eq!(
        policy.before_request(&get(Some("max-age=100, max-stale=5")), at(70)),
        BeforeRequest::StaleWhileRevalidate
    );
    assert_eq!(
        policy.before_request(&get(None), at(70)),
        BeforeRequest::StaleWhileRevalidate
    );
}
