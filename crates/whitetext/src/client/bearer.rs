//! An authenticator for `Bearer` tokens (RFC 6750).

use std::fmt;

use whitetext_core::auth::Credentials;
use whitetext_security::bearer::{BearerChallenge, BearerToken};

use super::auth::{Authenticator, Unauthorized};
use super::space::ProtectionSpace;

/// Answers `Bearer` challenges (RFC 6750 §3) of one [`ProtectionSpace`]
/// with a token, in `Authorization` (§2.1).
///
/// It answers a `401` whose request went to the space's origin and that
/// has a `Bearer` challenge of the space's realm (any challenge of the
/// origin if the space has none; a challenge without a realm matches
/// only then). The client sends the request again once with the token;
/// if the server refuses it too (`error="invalid_token"`), that `401` is
/// returned, and getting a new token is the application's job. A `403`
/// with `insufficient_scope` is not a challenge to answer: it is
/// returned as is.
///
/// A bearer token grants access to whoever holds it, so it must only
/// travel over TLS (RFC 6750 §5.3, RFC 9700 §4.3.2): the authenticator
/// answers only for an `https` origin unless
/// [`allow_insecure_http`](Self::allow_insecure_http) says otherwise.
/// The client speaks `http` only until the TLS integration, so it needs
/// that opt-in for now: use it only on networks where eavesdroppers are
/// not a concern, such as loopback.
///
/// The client has no hook that adds fields to every request, so to send
/// the token without waiting for a challenge (as most APIs expect), set
/// `Authorization` on the request with
/// [`BearerToken::to_credentials`], to the right origin only:
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::{BearerAuthenticator, Client, ProtectionSpace};
/// use whitetext::security::bearer::BearerToken;
/// use whitetext::{Body, HeaderName, Method, Request, RequestHead, Uri};
///
/// let token = BearerToken::new("mF_9.B5f-4.1JqM")?;
/// let space = ProtectionSpace::new("http://127.0.0.1:8080")?;
/// let authenticator = BearerAuthenticator::new(space, token.clone()).allow_insecure_http(true);
/// let client = Client::builder().authenticator(authenticator).build();
/// // After a challenge:
/// let response = client.get("http://127.0.0.1:8080/resource").await?;
///
/// // Without waiting for one:
/// let uri = Uri::from_bytes(b"http://127.0.0.1:8080/resource")?;
/// let mut head = RequestHead::from_uri(Method::GET, uri);
/// head.headers.insert(HeaderName::AUTHORIZATION, token.to_credentials().to_header_value());
/// let response = client.request(Request::new(head, Body::empty())).await?;
/// # Ok(())
/// # }
/// ```
///
/// The token is cleared when the authenticator is dropped and is not
/// shown by `Debug`; the `Authorization` values sent are not cleared.
pub struct BearerAuthenticator {
    space: ProtectionSpace,
    token: BearerToken,
    allow_insecure_http: bool,
}

impl BearerAuthenticator {
    /// An authenticator that sends `token` to `space`.
    pub fn new(space: ProtectionSpace, token: BearerToken) -> Self {
        Self {
            space,
            token,
            allow_insecure_http: false,
        }
    }

    /// Whether the token may be sent to an `http` origin, in clear text
    /// (default `false`). RFC 6750 §5.3 requires TLS; until the TLS
    /// integration, the client speaks only `http`, so the authenticator
    /// answers nothing without it.
    pub fn allow_insecure_http(mut self, allowed: bool) -> Self {
        self.allow_insecure_http = allowed;
        self
    }

    /// The protection space the token is for.
    pub fn space(&self) -> &ProtectionSpace {
        &self.space
    }
}

impl Authenticator for BearerAuthenticator {
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        unauthorized
            .challenges
            .iter()
            .filter_map(|c| BearerChallenge::parse(c).ok())
            .any(|c| {
                self.space
                    .admits(unauthorized.request, c.realm(), self.allow_insecure_http)
            })
            .then(|| self.token.to_credentials())
    }
}

impl fmt::Debug for BearerAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerAuthenticator")
            .field("space", &self.space)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish_non_exhaustive()
    }
}
