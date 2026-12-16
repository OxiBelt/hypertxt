//! Answering authentication challenges (RFC 9110 §11).

use std::fmt;
use std::sync::Arc;

use whitetext_core::auth::{Challenge, Credentials};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Request, RequestHead, Response, ResponseHead, StatusCode,
};

use super::{Client, OnInformational, Source};
use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// Answers the challenges of `401 Unauthorized` responses with credentials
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
/// # One round trip or a session
///
/// A scheme that answers a challenge once, from the challenge alone,
/// implements [`respond`](Self::respond): the client answers one `401`
/// per request with it. A scheme that takes more round trips (SCRAM and
/// Mutual answer a challenge with a key exchange, then the server's next
/// challenge with a proof), sends credentials before any challenge, or
/// checks the server's proof in the final response (`Authentication-Info`)
/// implements [`session`](Self::session) as well: the client then drives
/// the request's [`AuthSession`] instead of calling `respond`.
///
/// Credentials belong to a protection space: the origin and the realm of
/// the challenge (RFC 9110 §11.5). The client asks the authenticator for
/// every server that answers `401`, so an authenticator must check the
/// scheme and authority of [`Unauthorized::request`] and the realm before
/// it hands out credentials, and should refuse to send a password in clear
/// over `http` to a server it does not trust.
///
/// The answers are synchronous: a scheme that needs I/O to get credentials
/// (such as refreshing a token) gets them beforehand.
pub trait Authenticator: Send + Sync {
    /// The credentials to send the request again with, or `None` to return
    /// the `401` response to the caller.
    ///
    /// The client calls it only when [`session`](Self::session) returned
    /// `None` for the request.
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials>;

    /// A session that authenticates `request`, called once before the
    /// request is first sent; `None` (the default) answers one challenge
    /// with [`respond`](Self::respond).
    ///
    /// `request` is the request as the caller made it: the client has not
    /// added `Host` and the other fields it fills in yet, so a session
    /// that needs the target takes it from the request's scheme,
    /// authority and path.
    fn session(&self, request: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
        let _ = request;
        None
    }
}

impl<F> Authenticator for F
where
    F: Fn(&Unauthorized<'_>) -> Option<Credentials> + Send + Sync,
{
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        self(unauthorized)
    }
}

/// The authentication of one request, over as many round trips as its
/// scheme needs, from [`Authenticator::session`].
///
/// The client asks it for credentials to send first
/// ([`initial`](Self::initial)), answers each `401` with challenges with
/// what [`respond`](Self::respond) returns, and shows it the response it
/// returns to the caller ([`finish`](Self::finish)), which may fail the
/// request: a session that authenticated the server checks its proof
/// there. The request goes out at most [`MAX_ROUNDS`] + 1 times, and only
/// as long as its body can be sent again (it is held in memory).
///
/// The session lives as long as the request's exchange: state that
/// outlives it (a key or a nonce count that later requests reuse) is the
/// authenticator's, which the session may borrow.
pub trait AuthSession: Send {
    /// Credentials to send with the first attempt, before any challenge
    /// (a session the server established earlier, say), or `None` (the
    /// default) to send the request as the caller made it.
    ///
    /// The client does not call it when the request already carries an
    /// `Authorization` field.
    fn initial(&mut self, request: &RequestHead) -> Option<Credentials> {
        let _ = request;
        None
    }

    /// The credentials to send the request again with, or `None` to return
    /// the `401` response to the caller.
    ///
    /// The client does not send credentials that the request it answers
    /// already carried: the server refused them, and the response goes to
    /// the caller.
    fn respond(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials>;

    /// Checks the response that the client is about to return to the
    /// caller, a `401` included. The client's cache stores a response
    /// only if this accepts it, and when the cache answered with a stored
    /// response that the server confirmed with a `304`
    /// ([`Completed::revalidated`]), it takes the `304`'s fields only if
    /// this accepts it. An error fails the request with
    /// [`ErrorKind::Authentication`](crate::ErrorKind::Authentication) and
    /// drops the response.
    ///
    /// The default accepts every response.
    fn finish(&mut self, completed: &Completed<'_>) -> Result<(), AuthError> {
        let _ = completed;
        Ok(())
    }
}

/// The most times a request is sent again to answer challenges.
pub const MAX_ROUNDS: usize = 4;

/// Why an [`AuthSession`] refused a response.
pub type AuthError = Box<dyn std::error::Error + Send + Sync>;

/// What [`AuthSession::finish`] checks: the response that ends a request's
/// exchange.
///
/// More context may be added later, so the struct cannot be built outside
/// the client.
#[derive(Debug)]
#[non_exhaustive]
pub struct Completed<'a> {
    /// The request of the response, as last sent (with the
    /// `Authorization` field it carried, if any).
    pub request: &'a RequestHead,
    /// The head of the response.
    pub response: &'a ResponseHead,
    /// Whether the client's cache answered (feature `cache`), with a
    /// stored response or a stored one that the server confirmed with a
    /// `304`: then the response's fields, `Authentication-Info` among
    /// them, may be those of an earlier exchange, and prove nothing about
    /// this one.
    pub from_cache: bool,
    /// The `304` with which the server confirmed the stored response that
    /// the cache answered with, if it did: the server's own answer to
    /// this request, whose fields (`Authentication-Info` among them) are
    /// this exchange's. The cache takes the `304`'s fields into the
    /// stored response only if [`AuthSession::finish`] accepts it.
    pub revalidated: Option<&'a ResponseHead>,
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

/// Sends `request` with `authenticator`, answering challenges until the
/// session (or the one round of [`Authenticator::respond`]) has no more
/// answers.
pub(super) async fn exchange(
    client: &Client,
    authenticator: &dyn Authenticator,
    request: Request<Body>,
    on_informational: Option<&OnInformational>,
) -> Result<Response<Body>, Error> {
    let (mut head, mut body) = request.into_parts();
    let mut session = match authenticator.session(&head) {
        Some(session) => session,
        None => Box::new(OneRound {
            authenticator,
            answered: false,
        }),
    };
    if !head.headers.contains(HeaderName::AUTHORIZATION)
        && let Some(credentials) = session.initial(&head)
    {
        authorize(&mut head, &credentials);
    }
    let mut rounds = 0;
    loop {
        let replay = if rounds < MAX_ROUNDS {
            body.try_clone()
        } else {
            None
        };
        let sent = head.clone();
        let (response, source) = client
            .send(Request::new(head, body), on_informational)
            .await?;
        if let Some(replay) = replay
            && let Some(challenges) = challenges(&response)
        {
            let unauthorized = Unauthorized {
                request: &sent,
                response: &response.head,
                challenges: &challenges,
            };
            if let Some(credentials) = session.respond(&unauthorized)
                && sent.headers.get(HeaderName::AUTHORIZATION)
                    != Some(&credentials.to_header_value())
            {
                drop(response);
                head = sent;
                authorize(&mut head, &credentials);
                body = replay;
                rounds += 1;
                continue;
            }
        }
        let completed = Completed {
            request: &sent,
            response: &response.head,
            from_cache: !matches!(source, Source::Network(_)),
            revalidated: match &source {
                Source::Revalidated(confirmation) => Some(&confirmation.head),
                _ => None,
            },
        };
        // A refused response is not stored, and a refused `304` does not
        // update the stored response.
        session
            .finish(&completed)
            .map_err(|error| Error::new(ErrorKind::Authentication(error)))?;
        source.commit();
        return Ok(response);
    }
}

/// The session of an [`Authenticator`] without one: it answers one
/// challenge with [`Authenticator::respond`].
struct OneRound<'a> {
    authenticator: &'a dyn Authenticator,
    answered: bool,
}

impl AuthSession for OneRound<'_> {
    fn respond(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        if std::mem::replace(&mut self.answered, true) {
            return None;
        }
        self.authenticator.respond(unauthorized)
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

/// The field lines of a list-based field as one value (RFC 9110 §5.3), or
/// `None` without any.
#[cfg_attr(
    not(any(feature = "digest-auth", feature = "mutual", feature = "scram")),
    allow(
        dead_code,
        reason = "only the Digest, Mutual and SCRAM sessions read it"
    )
)]
pub(super) fn join<'v>(lines: impl Iterator<Item = &'v HeaderValue>) -> Option<Vec<u8>> {
    let mut joined: Option<Vec<u8>> = None;
    for line in lines {
        match &mut joined {
            Some(joined) => {
                joined.extend_from_slice(b", ");
                joined.extend_from_slice(line.as_bytes());
            }
            None => joined = Some(line.as_bytes().to_vec()),
        }
    }
    joined
}
