//! Choosing a representation by the request's `Accept` (RFC 9110 §12).

use whitetext_core::media_type::MediaType;
use whitetext_core::negotiation::{Accept, add_vary};
use whitetext_core::{HeaderName, RequestHead, Response, ResponseHead, StatusCode};

use crate::body::Body;

/// The index of the media type in `available` (in the service's order of
/// preference) that the `Accept` of `request` prefers (RFC 9110 §12.5.1),
/// or a `406 Not Acceptable` (with `Vary: Accept`) if `Accept` accepts
/// none of them.
///
/// A request without `Accept`, or with an empty one, accepts anything,
/// and this function disregards an `Accept` that does not parse rather
/// than refuse the request: all three choose the first media type, and
/// only an empty `available` gives a `406` then. A service that would
/// rather send a representation the client did not ask for than a `406`
/// (§12.4.1) uses the first media type on `Err`.
///
/// The service names `Accept` in the `Vary` of the response it sends
/// ([`add_vary`]) whenever it has more than one representation to choose
/// from (§12.5.5), so that caches tell the requests apart.
///
/// ```
/// use whitetext::media_type::MediaType;
/// use whitetext::server::choose_media_type;
/// use whitetext::{HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, StatusCode};
///
/// let available = [
///     MediaType::parse(b"application/json").unwrap(),
///     MediaType::parse(b"text/html").unwrap(),
/// ];
/// let mut request = RequestHead::new(Method::GET, PathAndQuery::ROOT);
/// request.headers.append(HeaderName::ACCEPT, HeaderValue::from_static("text/html, */*;q=0.1"));
/// assert_eq!(choose_media_type(&request, &available).ok(), Some(1));
///
/// let mut request = RequestHead::new(Method::GET, PathAndQuery::ROOT);
/// request.headers.append(HeaderName::ACCEPT, HeaderValue::from_static("image/png"));
/// let response = choose_media_type(&request, &available).unwrap_err();
/// assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
/// ```
pub fn choose_media_type(
    request: &RequestHead,
    available: &[MediaType],
) -> Result<usize, Response<Body>> {
    let chosen = match Accept::from_headers(&request.headers) {
        Some(Ok(accept)) => accept.best(available),
        // No `Accept`, or one to disregard.
        _ => (!available.is_empty()).then_some(0),
    };
    chosen.ok_or_else(|| {
        let mut head = ResponseHead::new(StatusCode::NOT_ACCEPTABLE);
        add_vary(&mut head.headers, &HeaderName::ACCEPT);
        Response::new(head, Body::empty())
    })
}
