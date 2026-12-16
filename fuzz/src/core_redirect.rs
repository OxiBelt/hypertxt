//! `core_redirect`: following redirects with `whitetext_core::redirect`
//! (RFC 9110 §15.4).
//!
//! The first byte picks the status, the second the method; the rest is a
//! base URI and a `Location`, split at the first line feed. A redirect
//! that is read keeps the base's scheme or the `Location`'s, sends content
//! again only with the method it had (never after `303`), turns only into
//! `GET` when it changes the method, and flags a cross-origin target
//! exactly when the origins differ. Applying it to a request for the base
//! succeeds exactly when the target can be a request target, and removes
//! the credentials when the origin changes.

use whitetext_core::redirect::{Redirect, same_origin};
use whitetext_core::uri::Reference;
use whitetext_core::{HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode};

const STATUSES: [u16; 8] = [300, 301, 302, 303, 304, 307, 308, 200];
const METHODS: [Method; 6] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::OPTIONS,
];

/// The `core_redirect` fuzz target.
pub fn core_redirect(data: &[u8]) {
    let [status, method, rest @ ..] = data else {
        return;
    };
    let status = StatusCode::from_u16(STATUSES[usize::from(*status) % STATUSES.len()]).unwrap();
    let method = METHODS[usize::from(*method) % METHODS.len()].clone();
    let (base, location) = match rest.iter().position(|&b| b == b'\n') {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => (&b"http://example.com/a/b"[..], rest),
    };
    let Ok(base) = Reference::parse(base) else {
        return;
    };
    let mut response = ResponseHead::new(status);
    if let Ok(value) = HeaderValue::from_bytes(location) {
        response.headers.append(HeaderName::LOCATION, value);
    }
    let Some(Ok(redirect)) = Redirect::from_response(&base, &method, &response) else {
        return;
    };
    assert!(base.scheme().is_some() && redirect.target.scheme().is_some());
    assert_eq!(redirect.cross_origin, !same_origin(&base, &redirect.target));
    if redirect.method != method {
        assert_eq!(redirect.method, Method::GET);
        assert!(!redirect.keep_content);
    }
    if status.as_u16() == 303 {
        assert!(!redirect.keep_content);
    }
    let Ok(uri) = base.to_uri() else {
        return;
    };
    let mut head = RequestHead::from_uri(method, uri);
    head.headers
        .append(HeaderName::AUTHORIZATION, HeaderValue::from_static("x"));
    head.headers
        .append(HeaderName::CONTENT_TYPE, HeaderValue::from_static("x"));
    let before = head.clone();
    match redirect.apply(&mut head) {
        Ok(()) => {
            assert!(redirect.target.to_uri().is_ok());
            assert_eq!(head.method, redirect.method);
            assert_eq!(
                head.headers.contains(HeaderName::AUTHORIZATION),
                !redirect.cross_origin
            );
            assert_eq!(
                head.headers.contains(HeaderName::CONTENT_TYPE),
                redirect.keep_content
            );
        }
        Err(_) => {
            assert!(redirect.target.to_uri().is_err());
            assert_eq!(head, before);
        }
    }
}
