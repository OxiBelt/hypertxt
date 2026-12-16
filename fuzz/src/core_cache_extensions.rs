//! `core_cache_extensions`: the extensions of the cache policy and the
//! fields around it: `Cache-Status` (RFC 9211), targeted cache control
//! (RFC 9213), cache groups (RFC 9875), `stale-while-revalidate` and
//! `stale-if-error` (RFC 5861), `retain` and 226 (RFC 3229) and freshening
//! with `HEAD` (RFC 9111 §4.3.5).
//!
//! The input is a program: up to three `Cache-Status` field lines, then
//! the values of `CDN-Cache-Control`, `Cache-Groups`,
//! `Cache-Group-Invalidation`, `Cache-Control`, `ETag` and
//! `Last-Modified` of a response, and a content length. `Cache-Status`
//! and targeted values that parse write text that parses equal; groups
//! are listed once each and responses to safe methods invalidate none;
//! directive values stay within delta-seconds; a 226 is never storable; a
//! `200` to `HEAD` with the stored validators and length never makes the
//! stored response stale, and one with another length never freshens it.

use whitetext_core::cache::{
    self, CacheControl, CacheOptions, CachePolicy, MAX_DELTA_SECONDS, Revalidation,
};
use whitetext_core::cache_status::CacheStatus;
use whitetext_core::date::HttpDate;
use whitetext_core::delta::{self, Retain};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri,
};

use crate::input::Input;

const T0: i64 = 1_700_000_000;

/// The response fields of the program, in order.
const FIELDS: [HeaderName; 6] = [
    HeaderName::CDN_CACHE_CONTROL,
    HeaderName::CACHE_GROUPS,
    HeaderName::CACHE_GROUP_INVALIDATION,
    HeaderName::CACHE_CONTROL,
    HeaderName::ETAG,
    HeaderName::LAST_MODIFIED,
];

/// The `core_cache_extensions` fuzz target.
pub fn core_cache_extensions(data: &[u8]) {
    let mut input = Input::new(data);
    let lines = (0..input.choose(4))
        .map(|_| input.short_field())
        .collect::<Vec<_>>();
    cache_status(&lines);

    let mut headers = HeaderMap::new();
    for name in FIELDS {
        let value = input.short_field();
        if !value.is_empty()
            && let Ok(value) = HeaderValue::from_bytes(value)
        {
            headers.append(name, value);
        }
    }
    let length = u64::from(input.u16());
    headers.append(
        HeaderName::CONTENT_LENGTH,
        HeaderValue::from_bytes(length.to_string().as_bytes()).unwrap(),
    );
    directives(&headers);
    policy(&headers, length);
}

fn cache_status(lines: &[&[u8]]) {
    let Ok(status) = CacheStatus::parse_lines(lines.iter().copied()) else {
        return;
    };
    if let Ok(value) = status.to_header_value() {
        assert_eq!(CacheStatus::parse(value.as_bytes()), Ok(status));
    }
}

fn directives(headers: &HeaderMap) {
    if let Some(control) = cache::targeted_control(headers, &HeaderName::CDN_CACHE_CONTROL) {
        let value = control.to_header_value();
        assert_eq!(CacheControl::parse(value.as_bytes()), Ok(control));
    }
    let groups = cache::groups(headers);
    for (i, group) in groups.iter().enumerate() {
        assert!(!groups[..i].contains(group));
    }
    if let Ok(control) = CacheControl::from_headers(headers) {
        for value in [control.stale_while_revalidate(), control.stale_if_error()] {
            if let Some(Ok(secs)) = value {
                assert!(secs <= MAX_DELTA_SECONDS);
            }
        }
        if let Some(Ok(Retain::For(secs))) = delta::retain(&control) {
            assert!(secs <= MAX_DELTA_SECONDS);
            assert!(!Retain::For(secs).is_base_at(secs));
        }
    }
}

fn policy(fields: &HeaderMap, length: u64) {
    let options = CacheOptions::private().targets([HeaderName::CDN_CACHE_CONTROL]);
    let uri = Uri::from_bytes(b"http://example.com/a").unwrap();
    let get = RequestHead::from_uri(Method::GET, uri.clone());
    let mut response = ResponseHead::new(StatusCode::OK);
    response.headers = fields.clone();
    let sent = HttpDate::from_unix_secs(T0).unwrap();
    let received = sent.checked_add_secs(1).unwrap();
    for safe in [Method::GET, Method::HEAD] {
        let request = RequestHead::from_uri(safe, uri.clone());
        assert!(cache::group_invalidations(&options, &request, &response).is_empty());
    }

    let mut im_used = response.clone();
    im_used.status = StatusCode::IM_USED;
    assert!(!CachePolicy::new(&options, &get, &im_used, sent, received).is_storable());

    let stored = CachePolicy::new(&options, &get, &response, sent, received);
    let head_request = RequestHead::from_uri(Method::HEAD, uri);
    let later = received.checked_add_secs(60).unwrap();
    let mut same = ResponseHead::new(StatusCode::OK);
    for name in [HeaderName::ETAG, HeaderName::LAST_MODIFIED] {
        for value in stored.head().headers.get_all(&name) {
            same.headers.append(name.clone(), value.clone());
        }
    }
    let mut other = same.clone();
    same.headers.append(
        HeaderName::CONTENT_LENGTH,
        HeaderValue::from_bytes(length.to_string().as_bytes()).unwrap(),
    );
    other.headers.append(
        HeaderName::CONTENT_LENGTH,
        HeaderValue::from_bytes((length + 1).to_string().as_bytes()).unwrap(),
    );
    match stored.after_head(&head_request, &same, later, later, length) {
        Revalidation::NotModified(updated) => {
            assert_eq!(updated.method(), &Method::GET);
            assert_eq!(updated.age(later), 0);
        }
        Revalidation::Unmatched => panic!("the same representation made the stored response stale"),
        _ => {}
    }
    assert!(!matches!(
        stored.after_head(&head_request, &other, later, later, length),
        Revalidation::NotModified(_)
    ));
}
