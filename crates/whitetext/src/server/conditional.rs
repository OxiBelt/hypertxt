//! Answering conditional requests (RFC 9110 §13).

use whitetext_core::conditional::{Outcome, Preconditions, Validators, not_modified};
use whitetext_core::{RequestHead, Response, ResponseHead, StatusCode};

use crate::body::Body;

/// The response that `preconditions` (read from `request` with
/// [`Preconditions::from_headers`]) call for, if they do not let the
/// method go ahead: a `304 Not Modified` carrying the fields
/// of `ok` that §15.4.5 lists (`ok` is the head the `200` would have), or
/// a `412 Precondition Failed`. `None` means the service performs the
/// method as usual (and, for a `GET` with `Range`, honours the range only
/// if [`Preconditions::range_applies`]).
///
/// `current` is the state of the target resource. The service calls this
/// only when preconditions apply (§13.2.1): not for a request it answers
/// with an error anyway (`CONNECT`, `OPTIONS` and `TRACE` always go
/// ahead). A service that can tell a state-changing request has already
/// succeeded may answer a `2xx` instead of the `412` (§13.1.1).
///
/// ```
/// use whitetext::conditional::{Preconditions, Validators};
/// use whitetext::etag::EntityTag;
/// use whitetext::server::check_preconditions;
/// use whitetext::{HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, ResponseHead, StatusCode};
///
/// let etag = EntityTag::strong("v1").unwrap();
/// let mut ok = ResponseHead::new(StatusCode::OK);
/// ok.headers.append(HeaderName::ETAG, etag.to_header_value());
///
/// let mut request = RequestHead::new(Method::GET, PathAndQuery::ROOT);
/// request.headers.append(HeaderName::IF_NONE_MATCH, HeaderValue::from_static("\"v1\""));
/// let preconditions = Preconditions::from_headers(&request.headers);
/// let current = Validators::new().etag(&etag);
/// let response = check_preconditions(&request, &preconditions, &current, &ok).unwrap();
/// assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
/// ```
pub fn check_preconditions(
    request: &RequestHead,
    preconditions: &Preconditions,
    current: &Validators<'_>,
    ok: &ResponseHead,
) -> Option<Response<Body>> {
    let head = match preconditions.evaluate(&request.method, current) {
        Outcome::Proceed => return None,
        Outcome::NotModified => not_modified(ok),
        // `PreconditionFailed`, and anything a later version adds that is
        // not a reason to perform the method.
        _ => ResponseHead::new(StatusCode::PRECONDITION_FAILED),
    };
    Some(Response::new(head, Body::empty()))
}
