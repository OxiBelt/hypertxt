//! Serving Memento resources (RFC 7089): the TimeGate and the TimeMap of
//! an Original Resource whose Mementos are known in a
//! [`TimeMap`](whitetext_core::memento::TimeMap).

use whitetext_core::memento::{LINK_FORMAT, TimeMap, timegate_redirect};
use whitetext_core::{
    HeaderName, HeaderValue, Method, RequestHead, Response, ResponseHead, StatusCode,
};

use crate::body::Body;

/// `405` for a method other than `GET` and `HEAD`, which are the methods
/// of a TimeGate and a TimeMap (RFC 7089 §4).
fn method_not_allowed() -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED);
    head.headers
        .insert(HeaderName::ALLOW, HeaderValue::from_static("GET, HEAD"));
    Response::new(head, Body::empty())
}

fn is_read(request: &RequestHead) -> bool {
    matches!(request.method, Method::GET | Method::HEAD)
}

/// The answer of the TimeGate of `map`'s Original Resource to `request`,
/// in the 302 style of negotiation (RFC 7089 §4.2.1): a `302` to the
/// Memento closest to the request's `Accept-Datetime` (the most recent one
/// without it), `400` for an `Accept-Datetime` that is not a valid
/// datetime and `404` without Mementos, as
/// [`timegate_redirect`](whitetext_core::memento::timegate_redirect)
/// builds them, with an empty body. `timemap` is the URI of the TimeMap
/// to link to. Methods other than `GET` and `HEAD` get `405`.
pub fn timegate_response(
    request: &RequestHead,
    map: &TimeMap,
    timemap: Option<&str>,
) -> Response<Body> {
    if !is_read(request) {
        return method_not_allowed();
    }
    Response::new(
        timegate_redirect(&request.headers, map, timemap),
        Body::empty(),
    )
}

/// The TimeMap `map` as a `200` with `Content-Type:
/// application/link-format` (RFC 7089 §5), linking to itself at
/// `self_uri` when given, without a body for a `HEAD`. The request's
/// `Accept-Datetime` does not matter to a TimeMap. Methods other than
/// `GET` and `HEAD` get `405`.
pub fn timemap_response(
    request: &RequestHead,
    map: &TimeMap,
    self_uri: Option<&str>,
) -> Response<Body> {
    if !is_read(request) {
        return method_not_allowed();
    }
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static(LINK_FORMAT),
    );
    if request.method == Method::HEAD {
        return Response::new(head, Body::empty());
    }
    let mut body = map.serialize(self_uri);
    body.push('\n');
    Response::new(head, Body::from(body.into_bytes()))
}
