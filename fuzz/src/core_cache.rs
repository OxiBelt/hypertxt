//! `core_cache`: HTTP caching with `whitetext_core::cache` (RFC 9111).
//!
//! The first byte picks a shared or private cache, the method of a later
//! request and the response status; the next two the response delay and
//! the time of the later request. The rest is response field lines, a
//! blank line, then request field lines (`name: value`). `Cache-Control`
//! values that parse write text that parses equal, also split into two
//! lines; dates parse the same in any case; ages never decrease with time
//! and stay below 2^31 seconds; a storable response serves its own
//! request and a response that is not storable serves none (nor stale on
//! errors); a shared cache never stores `private` or, without permission,
//! authorized responses; another value of a field that `Vary` names never
//! matches; `Fresh` and `Stale` agree with `is_fresh`; the head served
//! has one `Age`, the current one; a `304` with the stored strong entity
//! tag updates it; invalidation stays within the target's origin.

use whitetext_core::cache::{
    self, BeforeRequest, CacheControl, CacheOptions, CachePolicy, MAX_DELTA_SECONDS, Revalidation,
};
use whitetext_core::date::HttpDate;
use whitetext_core::etag::EntityTag;
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri,
};

const STATUSES: [u16; 8] = [200, 203, 206, 301, 302, 304, 404, 500];
const T0: i64 = 1_700_000_000;

fn fields(bytes: &[u8]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in bytes.split(|&b| b == b'\n') {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(&line[..colon]),
            HeaderValue::from_bytes(&line[colon + 1..]),
        ) {
            headers.append(name, value);
        }
    }
    headers
}

/// The `core_cache` fuzz target.
pub fn core_cache(data: &[u8]) {
    let [selector, delay, later, rest @ ..] = data else {
        return;
    };
    check_text(rest);

    let options = if selector & 1 == 0 {
        CacheOptions::private()
    } else {
        CacheOptions::shared()
    };
    // Any heuristic, including ones the options clamp.
    let options = match selector >> 5 {
        0 => options,
        n => options.heuristic(n * 36, u64::MAX >> n),
    };
    let split = rest.windows(2).position(|w| w == b"\n\n");
    let (response_fields, request_fields) = match split {
        Some(i) => (&rest[..i], &rest[i + 2..]),
        None => (rest, &[][..]),
    };
    let uri = Uri::from_bytes(b"http://example.com/a/b").unwrap();
    let mut request = RequestHead::from_uri(Method::GET, uri);
    request.headers = fields(request_fields);
    let status = STATUSES[usize::from(selector >> 2 & 7)];
    let mut response = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    response.headers = fields(response_fields);

    let sent = HttpDate::from_unix_secs(T0).unwrap();
    let received = sent.checked_add_secs(i64::from(*delay)).unwrap();
    let policy = CachePolicy::new(&options, &request, &response, sent, received);
    let storable = policy.is_storable();
    let lifetime = policy.freshness_lifetime();
    assert!(lifetime <= MAX_DELTA_SECONDS);

    let now = received.checked_add_secs(i64::from(*later) * 7).unwrap();
    let mut previous = 0;
    for t in [received, now, now.checked_add_secs(3_000_000_000).unwrap()] {
        let age = policy.age(t);
        assert!(age >= previous && age <= MAX_DELTA_SECONDS);
        previous = age;
    }

    let mut later_request = request.clone();
    if selector & 2 != 0 {
        later_request.method = Method::HEAD;
    }
    let decision = policy.before_request(&later_request, now);
    if storable {
        assert_ne!(decision, BeforeRequest::Mismatch);
    } else {
        assert_eq!(decision, BeforeRequest::Mismatch);
        assert!(!policy.serves_stale_on_error(&later_request, now));
    }
    if storable && options.is_shared() {
        let control = CacheControl::from_headers(&response.headers).unwrap();
        assert!(control.private().is_none());
        if request.headers.contains(HeaderName::AUTHORIZATION) {
            assert!(
                ["public", "must-revalidate", "s-maxage"]
                    .iter()
                    .any(|d| control.contains(d))
            );
        }
    }
    // Another value of a field that `Vary` names never matches.
    let varied: Vec<HeaderName> = response
        .headers
        .get_all(HeaderName::VARY)
        .flat_map(|v| whitetext_core::field::list(v.as_bytes()).collect::<Vec<_>>())
        .filter_map(|n| HeaderName::from_bytes(n).ok())
        .collect();
    if let Some(name) = varied.first() {
        let mut other = later_request.clone();
        other
            .headers
            .append(name.clone(), HeaderValue::from_static("other"));
        assert_eq!(policy.before_request(&other, now), BeforeRequest::Mismatch);
    }
    match decision {
        BeforeRequest::Fresh => assert!(policy.is_fresh(now)),
        BeforeRequest::Stale => assert!(!policy.is_fresh(now)),
        _ => {}
    }
    let head = policy.response_head(now);
    let ages: Vec<_> = head.headers.get_all(HeaderName::AGE).collect();
    assert_eq!(ages.len(), 1);
    assert_eq!(cache::age(&head.headers), Some(policy.age(now)));

    let conditional = policy.revalidation_request(&request);
    let stored_tag = policy.head().headers.get(HeaderName::ETAG);
    assert_eq!(
        conditional.headers.get(HeaderName::IF_NONE_MATCH),
        stored_tag.or(request.headers.get(HeaderName::IF_NONE_MATCH))
    );
    if let Some(tag) = stored_tag
        && EntityTag::parse(tag.as_bytes()).is_ok_and(|t| !t.is_weak())
    {
        let mut not_modified = ResponseHead::new(StatusCode::NOT_MODIFIED);
        not_modified.headers.append(HeaderName::ETAG, tag.clone());
        let later = now.checked_add_secs(1).unwrap();
        match policy.after_revalidation(&conditional, &not_modified, later, later) {
            Revalidation::NotModified(updated) => {
                assert_eq!(updated.head().status, policy.head().status);
                assert_eq!(updated.age(later), 0);
            }
            other => panic!("{other:?}"),
        }
    }

    let mut unsafe_request = request.clone();
    unsafe_request.method = Method::DELETE;
    let target = cache::CacheKey::new(&unsafe_request).unwrap();
    for key in cache::invalidated(&options, &unsafe_request, &response) {
        assert_eq!(key.uri().scheme(), target.uri().scheme());
        assert_eq!(key.uri().host(), target.uri().host());
        assert!(key.uri().port_u16().is_none_or(|p| p == 80));
    }
}

/// `Cache-Control` round trips and line splitting, `delta-seconds` and
/// dates on the raw bytes.
fn check_text(bytes: &[u8]) {
    if let Ok(control) = CacheControl::parse(bytes) {
        let value = control.to_header_value();
        assert_eq!(CacheControl::parse(value.as_bytes()).as_ref(), Ok(&control));
        if value.to_str().is_ok() {
            assert_eq!(control.to_string().as_bytes(), value.as_bytes());
        }
    }
    if let Some(i) = bytes.iter().position(|&b| b == b'\n') {
        let (a, b) = (&bytes[..i], &bytes[i + 1..]);
        if let Ok(lines) = CacheControl::parse_lines([a, b]) {
            let mut joined = a.to_vec();
            joined.push(b',');
            joined.extend_from_slice(b);
            assert_eq!(CacheControl::parse(&joined), Ok(lines));
        }
    }
    if let Ok(secs) = cache::parse_delta_seconds(bytes) {
        assert!(secs <= MAX_DELTA_SECONDS);
    }
    let now = HttpDate::from_unix_secs(T0).unwrap();
    let date = cache::parse_date(bytes, now);
    assert_eq!(cache::parse_date(&bytes.to_ascii_uppercase(), now), date);
    assert_eq!(cache::parse_date(&bytes.to_ascii_lowercase(), now), date);
    if let Some(date) = date {
        assert_eq!(
            cache::parse_date(date.to_string().as_bytes(), now),
            Some(date)
        );
    }
}
