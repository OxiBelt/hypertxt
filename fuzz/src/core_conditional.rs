//! `core_conditional`: conditional requests with
//! `whitetext_core::conditional` (RFC 9110 §13).
//!
//! The first byte picks the method (`OPTIONS` among them, which
//! preconditions never stop) and the resource state; the rest is
//! field lines `name: value` split at line feeds, of which the
//! precondition fields count. Evaluation never answers `304` for a method
//! other than `GET` or `HEAD`, goes ahead without preconditions, refuses
//! `If-Match` for a missing resource, and does not depend on fields other
//! than the preconditions; `not_modified` keeps only the allowed fields.

use whitetext_core::conditional::{Condition, Outcome, Preconditions, Validators, not_modified};
use whitetext_core::date::HttpDate;
use whitetext_core::etag::EntityTag;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode};

const METHODS: [Method; 4] = [Method::GET, Method::HEAD, Method::PUT, Method::OPTIONS];

/// The `core_conditional` fuzz target.
pub fn core_conditional(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let method = &METHODS[usize::from(selector & 3)];
    let mut headers = HeaderMap::new();
    for line in rest.split(|&b| b == b'\n') {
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
    let preconditions = Preconditions::from_headers(&headers);
    let etag = match selector >> 2 & 3 {
        0 => None,
        1 => Some(EntityTag::strong("v").unwrap()),
        2 => Some(EntityTag::weak("v").unwrap()),
        _ => Some(EntityTag::strong("").unwrap()),
    };
    let mut current = if selector & 0x10 == 0 {
        Validators::new()
    } else {
        Validators::missing()
    };
    if let Some(etag) = &etag {
        current = current.etag(etag);
    }
    if selector & 0x20 != 0 {
        current = current.last_modified(HttpDate::from_unix_secs(784_111_777).unwrap());
    }
    if selector & 0x40 != 0 {
        current = current.date(HttpDate::from_unix_secs(784_111_778).unwrap());
    }
    let outcome = preconditions.evaluate(method, &current);
    if outcome == Outcome::NotModified {
        assert!(*method == Method::GET || *method == Method::HEAD);
    }
    if *method == Method::OPTIONS {
        assert_eq!(outcome, Outcome::Proceed);
    }
    if preconditions.if_match == Some(Condition::Invalid) && *method != Method::OPTIONS {
        assert_eq!(outcome, Outcome::PreconditionFailed);
    }
    if preconditions.is_empty() {
        assert_eq!(outcome, Outcome::Proceed);
        assert!(preconditions.range_applies(&current));
    }
    if preconditions.if_match.is_some() && !current.exists && *method != Method::OPTIONS {
        assert_eq!(outcome, Outcome::PreconditionFailed);
    }
    let mut only = HeaderMap::new();
    for name in [
        HeaderName::IF_MATCH,
        HeaderName::IF_NONE_MATCH,
        HeaderName::IF_MODIFIED_SINCE,
        HeaderName::IF_UNMODIFIED_SINCE,
        HeaderName::IF_RANGE,
    ] {
        for value in headers.get_all(&name) {
            only.append(name.clone(), value.clone());
        }
    }
    assert_eq!(Preconditions::from_headers(&only), preconditions);
    let mut ok = ResponseHead::new(StatusCode::OK);
    ok.headers = headers;
    let head = not_modified(&ok);
    assert_eq!(head.status, StatusCode::NOT_MODIFIED);
    for (name, _) in head.headers.iter() {
        assert!(matches!(
            name.as_str(),
            "cache-control"
                | "content-location"
                | "date"
                | "etag"
                | "expires"
                | "vary"
                | "last-modified"
        ));
    }
}
