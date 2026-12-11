//! Answering authentication challenges (RFC 9110 §11).

use std::fmt;
use std::sync::Arc;

use hypertxt_core::auth::{Challenge, Credentials};
use hypertxt_core::{HeaderMap, HeaderName, RequestHead, Response, StatusCode};

use crate::body::Body;

/// Answers the challenges of a `401 Unauthorized` response with credentials
/// for sending the request again.
///
/// The client calls it when a response is `401` with at least one
/// challenge in `WWW-Authenticate`, the request did not already carry the
/// credentials it returned for that request, and the request body can be
/// sent again (it is held in memory). The authentication schemes
/// themselves (`Basic`, `Digest`, `Bearer` and others) are implemented on
/// top of this trait. A closure
/// `Fn(&RequestHead, &[Challenge]) -> Option<Credentials>` is an
/// authenticator.
pub trait Authenticator: Send + Sync {
    /// The credentials to send `request` again with, in answer to
    /// `challenges`, or `None` to return the `401` response to the caller.
    fn respond(&self, request: &RequestHead, challenges: &[Challenge]) -> Option<Credentials>;
}

impl<F> Authenticator for F
where
    F: Fn(&RequestHead, &[Challenge]) -> Option<Credentials> + Send + Sync,
{
    fn respond(&self, request: &RequestHead, challenges: &[Challenge]) -> Option<Credentials> {
        self(request, challenges)
    }
}

/// An authenticator held by the client settings.
#[derive(Clone)]
pub(super) struct Shared(pub(super) Arc<dyn Authenticator>);

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authenticator")
    }
}

/// The challenges of `response` if it asks for authentication: a `401`
/// with challenges that parse. Field lines that do not parse are skipped,
/// so that one malformed line does not hide the others.
pub(super) fn challenges(response: &Response<Body>) -> Option<Vec<Challenge>> {
    if response.status() != StatusCode::UNAUTHORIZED {
        return None;
    }
    let challenges = parse_all(&response.head.headers);
    (!challenges.is_empty()).then_some(challenges)
}

fn parse_all(headers: &HeaderMap) -> Vec<Challenge> {
    headers
        .get_all(HeaderName::WWW_AUTHENTICATE)
        .filter_map(|value| Challenge::parse_list(value.as_bytes()).ok())
        .flatten()
        .collect()
}

/// Sets the `Authorization` field of `head` to `credentials`, marked
/// sensitive so that HTTP/2 never indexes it.
pub(super) fn authorize(head: &mut RequestHead, credentials: &Credentials) {
    head.headers.insert(
        HeaderName::AUTHORIZATION,
        credentials.to_sensitive_header_value(),
    );
}
