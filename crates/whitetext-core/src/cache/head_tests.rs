//! RFC 9111 §4.3.5: freshening with `HEAD`.

use alloc::vec;

use super::*;
use crate::{HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri};

const T0: i64 = 1_000_000_000;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(T0 + secs).unwrap()
}

fn request(method: Method) -> RequestHead {
    let uri = Uri::from_bytes(b"http://example.com/a").unwrap();
    RequestHead::from_uri(method, uri)
}

fn response(status: StatusCode, fields: &[(HeaderName, &'static str)]) -> ResponseHead {
    let mut head = ResponseHead::new(status);
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

const ETAG: HeaderName = HeaderName::ETAG;
const LENGTH: HeaderName = HeaderName::CONTENT_LENGTH;
const MODIFIED: HeaderName = HeaderName::LAST_MODIFIED;
const CC: HeaderName = HeaderName::CACHE_CONTROL;

/// A stored `GET` response of 5 bytes, stale after 10 seconds.
fn stored(fields: &[(HeaderName, &'static str)]) -> CachePolicy {
    let mut all = vec![(CC, "max-age=10"), (LENGTH, "5")];
    all.extend_from_slice(fields);
    let options = CacheOptions::private();
    CachePolicy::new(
        &options,
        &request(Method::GET),
        &response(StatusCode::OK, &all),
        at(0),
        at(0),
    )
}

fn after(policy: &CachePolicy, fields: &[(HeaderName, &'static str)]) -> Revalidation {
    let head = request(Method::HEAD);
    policy.after_head(&head, &response(StatusCode::OK, fields), at(20), at(20), 5)
}

#[test]
fn matching_head_freshens_the_stored_get() {
    let policy = stored(&[(ETAG, "\"v1\""), (HeaderName::CONTENT_TYPE, "text/plain")]);
    assert_eq!(
        policy.before_request(&request(Method::HEAD), at(20)),
        BeforeRequest::Revalidate
    );
    let fields = [
        (ETAG, "\"v1\""),
        (LENGTH, "5"),
        (CC, "max-age=60"),
        (HeaderName::CONTENT_TYPE, "text/html"),
    ];
    let Revalidation::NotModified(updated) = after(&policy, &fields) else {
        panic!("the HEAD response matches");
    };
    // §3.2: the HEAD response's fields replace the stored ones.
    assert_eq!(
        updated
            .head()
            .headers
            .get(HeaderName::CONTENT_TYPE)
            .unwrap()
            .as_bytes(),
        b"text/html"
    );
    assert_eq!(updated.method(), &Method::GET);
    assert_eq!(updated.times(), (at(20), at(20)));
    assert_eq!(
        updated.before_request(&request(Method::GET), at(70)),
        BeforeRequest::Fresh
    );
    assert!(updated.is_storable());

    // Without validators in either, a matching length is enough (the
    // case conditional requests cannot handle).
    let bare = stored(&[]);
    assert!(matches!(
        after(&bare, &[(LENGTH, "5"), (CC, "max-age=60")]),
        Revalidation::NotModified(_)
    ));
    assert!(matches!(
        after(&bare, &[(CC, "max-age=60")]),
        Revalidation::NotModified(_)
    ));

    let dated = stored(&[(MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT")]);
    assert!(matches!(
        after(&dated, &[(MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT")]),
        Revalidation::NotModified(_)
    ));
}

#[test]
fn different_head_makes_the_stored_get_stale() {
    let policy = stored(&[
        (ETAG, "\"v1\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT"),
    ]);
    let unmatched = |fields: &[(HeaderName, &'static str)]| {
        matches!(after(&policy, fields), Revalidation::Unmatched)
    };
    assert!(unmatched(&[
        (ETAG, "\"v2\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT")
    ]));
    assert!(unmatched(&[
        (ETAG, "W/\"v1\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT")
    ]));
    assert!(unmatched(&[
        (ETAG, "\"v1\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:41 GMT")
    ]));
    // A validator gone is a change too.
    assert!(unmatched(&[(ETAG, "\"v1\"")]));
    // Same validators, another length.
    assert!(unmatched(&[
        (ETAG, "\"v1\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT"),
        (LENGTH, "6")
    ]));
    assert!(unmatched(&[
        (ETAG, "\"v1\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT"),
        (LENGTH, "five")
    ]));
    assert!(unmatched(&[
        (ETAG, "\"v1\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT"),
        (LENGTH, "+5")
    ]));
    assert!(!unmatched(&[
        (ETAG, "\"v1\""),
        (MODIFIED, "Sun, 09 Sep 2001 01:46:40 GMT"),
        (LENGTH, "5")
    ]));
}

#[test]
fn other_answers_are_new_responses() {
    let policy = stored(&[(ETAG, "\"v1\"")]);
    // Not a 200.
    let head = request(Method::HEAD);
    let missing = response(StatusCode::NOT_FOUND, &[]);
    assert!(matches!(
        policy.after_head(&head, &missing, at(20), at(20), 5),
        Revalidation::Modified(_)
    ));
    // Not a HEAD request.
    let get = request(Method::GET);
    let ok = response(StatusCode::OK, &[(ETAG, "\"v1\"")]);
    assert!(matches!(
        policy.after_head(&get, &ok, at(20), at(20), 5),
        Revalidation::Modified(_)
    ));
    // A 304 to HEAD keeps the rules of §4.3.4.
    let not_modified = response(StatusCode::NOT_MODIFIED, &[(ETAG, "\"v1\"")]);
    assert!(matches!(
        policy.after_head(&head, &not_modified, at(20), at(20), 5),
        Revalidation::NotModified(_)
    ));
    // A stored HEAD response is not freshened by another.
    let options = CacheOptions::private();
    let stored_head = CachePolicy::new(
        &options,
        &head,
        &response(StatusCode::OK, &[(CC, "max-age=10")]),
        at(0),
        at(0),
    );
    assert!(matches!(
        stored_head.after_head(&head, &ok, at(20), at(20), 0),
        Revalidation::Modified(_)
    ));
}
