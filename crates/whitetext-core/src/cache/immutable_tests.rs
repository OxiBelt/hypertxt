//! RFC 8246: immutable responses.

use super::*;
use crate::{HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri, Version};

const T0: i64 = 1_000_000_000;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(T0 + secs).unwrap()
}

fn get(uri: &str, cache_control: Option<&'static str>) -> RequestHead {
    let mut head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
    if let Some(value) = cache_control {
        head.headers
            .append(HeaderName::CACHE_CONTROL, HeaderValue::from_static(value));
    }
    head
}

fn response(cache_control: &'static str, length: bool) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.append(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    if length {
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("4"));
    }
    head
}

const HTTPS: &str = "https://example.com/app.js";
const HTTP: &str = "http://example.com/app.js";

fn policy(options: &CacheOptions, uri: &str, res: &ResponseHead) -> CachePolicy {
    CachePolicy::new(options, &get(uri, None), res, at(0), at(0))
}

#[test]
fn a_reload_does_not_revalidate_a_fresh_immutable_response() {
    let options = CacheOptions::private();
    let res = response("max-age=600, immutable", true);
    let policy = policy(&options, HTTPS, &res);
    assert!(policy.is_immutable(at(10)));
    let reload = get(HTTPS, Some("max-age=0"));
    assert_eq!(policy.before_request(&reload, at(10)), BeforeRequest::Fresh);
    // A force reload still revalidates.
    let force = get(HTTPS, Some("no-cache"));
    assert_eq!(
        policy.before_request(&force, at(10)),
        BeforeRequest::Revalidate
    );
    // `min-fresh` beyond the lifetime still revalidates.
    let min_fresh = get(HTTPS, Some("max-age=0, min-fresh=600"));
    assert_eq!(
        policy.before_request(&min_fresh, at(10)),
        BeforeRequest::Revalidate
    );
    // Once stale, it is revalidated as any other response.
    assert!(!policy.is_immutable(at(600)));
    assert_eq!(
        policy.before_request(&get(HTTPS, None), at(600)),
        BeforeRequest::Revalidate
    );
    assert_eq!(
        policy.before_request(&reload, at(600)),
        BeforeRequest::Revalidate
    );
}

#[test]
fn without_the_directive_a_reload_revalidates() {
    let options = CacheOptions::private();
    let policy = policy(&options, HTTPS, &response("max-age=600", true));
    assert!(!policy.is_immutable(at(10)));
    let reload = get(HTTPS, Some("max-age=0"));
    assert_eq!(
        policy.before_request(&reload, at(10)),
        BeforeRequest::Revalidate
    );
}

#[test]
fn arguments_and_repetitions_are_ignored() {
    let options = CacheOptions::private();
    let res = response("immutable=\"no\", max-age=60, IMMUTABLE", true);
    assert!(policy(&options, HTTPS, &res).is_immutable(at(1)));
}

#[test]
fn http_targets_need_the_option() {
    let res = response("max-age=600, immutable", true);
    let reload = get(HTTP, Some("max-age=0"));
    let plain = policy(&CacheOptions::private(), HTTP, &res);
    assert!(!plain.is_immutable(at(10)));
    assert_eq!(
        plain.before_request(&reload, at(10)),
        BeforeRequest::Revalidate
    );
    let options = CacheOptions::private().immutable_over_http(true);
    let allowed = policy(&options, HTTP, &res);
    assert!(allowed.is_immutable(at(10)));
    assert_eq!(
        allowed.before_request(&reload, at(10)),
        BeforeRequest::Fresh
    );
}

#[test]
fn content_without_a_known_end_is_not_immutable() {
    let options = CacheOptions::private();
    // HTTP/1.1, no `Content-Length` and no `chunked`: read until the close.
    let close = response("max-age=600, immutable", false);
    assert!(!policy(&options, HTTPS, &close).is_immutable(at(1)));

    let mut chunked = close.clone();
    chunked.headers.append(
        HeaderName::TRANSFER_ENCODING,
        HeaderValue::from_static("gzip, chunked"),
    );
    assert!(policy(&options, HTTPS, &chunked).is_immutable(at(1)));
    let mut not_last = close.clone();
    not_last.headers.append(
        HeaderName::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked, gzip"),
    );
    assert!(!policy(&options, HTTPS, &not_last).is_immutable(at(1)));

    let mut h2 = close;
    h2.version = Version::Http2;
    assert!(policy(&options, HTTPS, &h2).is_immutable(at(1)));
}

#[test]
fn a_304_keeps_how_the_content_was_received() {
    let options = CacheOptions::private();
    let res = response("max-age=0, immutable", true);
    let policy = policy(&options, HTTPS, &res);
    assert!(!policy.is_immutable(at(0)));
    let mut not_modified = ResponseHead::new(StatusCode::NOT_MODIFIED);
    not_modified.headers.append(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static("max-age=600, immutable"),
    );
    let request = get(HTTPS, None);
    let Revalidation::NotModified(updated) =
        policy.after_revalidation(&request, &not_modified, at(5), at(5))
    else {
        panic!("not a 304 update");
    };
    assert!(updated.is_immutable(at(10)));
}

#[test]
fn a_request_directive_has_no_effect() {
    let options = CacheOptions::private();
    let policy = policy(&options, HTTPS, &response("max-age=600", true));
    let asked = get(HTTPS, Some("immutable, max-age=0"));
    assert_eq!(
        policy.before_request(&asked, at(10)),
        BeforeRequest::Revalidate
    );
}
