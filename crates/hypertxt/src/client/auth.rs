//! Answering authentication challenges (RFC 9110 §11).

use std::fmt;
use std::sync::Arc;

use hypertxt_core::auth::{Challenge, Credentials};
use hypertxt_core::{HeaderMap, HeaderName, RequestHead, Response, ResponseHead, StatusCode};

use crate::body::Body;

/// Answers the challenges of a `401 Unauthorized` response with credentials
/// for sending the request again.
///
/// The client calls it when a response is `401` with at least one
/// challenge in `WWW-Authenticate`, the request did not already carry the
/// credentials it returned for that request, and the request body can be
/// sent again (it is held in memory). The authentication schemes
/// themselves (`Basic`, `Digest`, `Bearer` and others) are implemented on
/// top of this trait. A closure `Fn(&Unauthorized<'_>) -> Option<Credentials>`
/// is an authenticator.
///
/// Credentials belong to a protection space: the origin and the realm of
/// the challenge (RFC 9110 §11.5). The client asks the authenticator for
/// every server that answers `401`, so an authenticator must check the
/// scheme and authority of [`Unauthorized::request`] and the realm before
/// it hands out credentials, and should refuse to send a password in clear
/// over `http` to a server it does not trust.
///
/// The answer is synchronous: a scheme that needs I/O to get credentials
/// (such as refreshing a token) gets them beforehand.
pub trait Authenticator: Send + Sync {
    /// The credentials to send the request again with, or `None` to return
    /// the `401` response to the caller.
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials>;
}

impl<F> Authenticator for F
where
    F: Fn(&Unauthorized<'_>) -> Option<Credentials> + Send + Sync,
{
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        self(unauthorized)
    }
}

/// What an [`Authenticator`] answers: a `401` response to a request.
///
/// More context may be added later, so the struct cannot be built outside
/// the client.
#[derive(Debug)]
#[non_exhaustive]
pub struct Unauthorized<'a> {
    /// The request that was refused, as sent (with any `Authorization`
    /// field it carried).
    pub request: &'a RequestHead,
    /// The head of the `401` response.
    pub response: &'a ResponseHead,
    /// The challenges of the response, from every `WWW-Authenticate` field
    /// line that parses, in order.
    pub challenges: &'a [Challenge],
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
    head.headers
        .insert(HeaderName::AUTHORIZATION, credentials.to_header_value());
}
