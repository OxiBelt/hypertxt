//! A service that requires `Basic` credentials (RFC 7617).

use std::fmt;
use std::future::Future;

use whitetext_core::auth::Credentials;
use whitetext_core::{Request, Response, StatusCode};
use whitetext_security::basic::{self, BasicChallenge, Charset, UserPass};
use zeroize::Zeroizing;

use super::Service;
use super::auth::{self, AuthenticatedService};
use crate::body::Body;

/// Wraps an [`AuthenticatedService`] so that only requests with `Basic`
/// credentials (RFC 7617) that the caller's check accepts reach it, with
/// the identity the check returned. Other requests get `401
/// (Unauthorized)` with the challenge `Basic realm="...",
/// charset="UTF-8"` and no content, whatever was wrong: a missing or
/// malformed `Authorization`, another scheme, an unknown user-id or a
/// wrong password.
///
/// The check is an async function from a [`BasicLogin`] to `Some`
/// identity, or `None` to refuse the request. It looks the user-id up
/// and compares the password with [`BasicLogin::password_matches`], in
/// time that does not depend on its contents, or hashes
/// [`BasicLogin::password`] the way the stored hash was made (a slow,
/// salted hash is better than a stored password; run it with
/// `tokio::task::spawn_blocking`). It should take as long for an unknown
/// user-id as for a known one.
///
/// By default the challenge carries `charset="UTF-8"` (RFC 7617 §2.1):
/// clients then enforce the PRECIS profiles of RFC 8265 on the user-id
/// and the password and send them in UTF-8, and the check gets the
/// user-id and password as they enforced them.
/// [`charset`](Self::charset) leaves the parameter out.
///
/// The password crosses the network in clear text unless TLS protects it
/// (RFC 7617 §4). The server speaks only `http` until the TLS
/// integration, so use the scheme only where eavesdroppers are not a
/// concern.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::server::{BasicLogin, RequireBasic, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let service = RequireBasic::new(
///     "admin area",
///     |login: BasicLogin| async move {
///         // Look the user up and compare the password in constant time,
///         // both every time: stopping at an unknown user-id would tell
///         // by the timing which user-ids exist.
///         let user_ok = login.user_id() == "aladdin";
///         let pass_ok = login.password_matches("open sesame");
///         (user_ok & pass_ok).then(|| login.user_id().to_owned())
///     },
///     |_request: Request<Body>, user: String| async move {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from(format!("hello {user}")))
///     },
/// )?;
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
pub struct RequireBasic<S, F> {
    inner: S,
    check: F,
    challenge: BasicChallenge,
    max_user_pass_len: usize,
}

impl<S, F> RequireBasic<S, F> {
    /// Requires `Basic` credentials for `realm` that `check` accepts
    /// before `inner` answers.
    ///
    /// Fails with [`basic::Error::InvalidRealm`] if `realm` holds a
    /// control character other than tab, or DEL, which a quoted string
    /// cannot carry.
    pub fn new(realm: impl Into<Vec<u8>>, check: F, inner: S) -> Result<Self, basic::Error> {
        let challenge = BasicChallenge::new(realm)?.with_charset(Charset::Utf8);
        Ok(Self {
            inner,
            check,
            challenge,
            max_user_pass_len: basic::DEFAULT_MAX_USER_PASS_LEN,
        })
    }

    /// The `charset` the challenge announces (default
    /// [`Charset::Utf8`]); with [`Charset::Unspecified`], the user-id and
    /// password are given to the check as the client sent them.
    pub fn charset(mut self, charset: Charset) -> Self {
        self.challenge = self.challenge.with_charset(charset);
        self
    }

    /// The longest decoded user-pass accepted, in octets (default
    /// [`basic::DEFAULT_MAX_USER_PASS_LEN`]); longer credentials are
    /// refused before decoding.
    pub fn max_user_pass_len(mut self, max: usize) -> Self {
        self.max_user_pass_len = max;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The `401` response with the challenge.
    fn unauthorized(&self) -> Response<Body> {
        auth::challenge(StatusCode::UNAUTHORIZED, &[self.challenge.to_challenge()])
    }

    /// The login of `credentials`, if they are `Basic` and well formed.
    fn login(&self, credentials: &Credentials) -> Option<BasicLogin> {
        let charset = self.challenge.charset();
        let user_pass = UserPass::decode_with_limit(credentials, self.max_user_pass_len).ok()?;
        let user_id = user_pass.enforced_user_id(charset).ok()?;
        Some(BasicLogin {
            user_id,
            user_pass,
            charset,
        })
    }
}

impl<S, F, Fut, I> Service for RequireBasic<S, F>
where
    S: AuthenticatedService<I>,
    F: Fn(BasicLogin) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Option<I>> + Send,
    I: Send,
{
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let login = match auth::authorization(request.headers()) {
            Ok(Some(credentials)) => self.login(&credentials),
            _ => None,
        };
        async move {
            let identity = match login {
                Some(login) => (self.check)(login).await,
                None => None,
            };
            match identity {
                Some(identity) => self.inner.call(request, identity).await,
                None => self.unauthorized(),
            }
        }
    }
}

impl<S: fmt::Debug, F> fmt::Debug for RequireBasic<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireBasic")
            .field("inner", &self.inner)
            .field("challenge", &self.challenge)
            .field("max_user_pass_len", &self.max_user_pass_len)
            .finish_non_exhaustive()
    }
}

/// The `Basic` credentials of a request (RFC 7617), for the check of a
/// [`RequireBasic`].
///
/// `Debug` shows the user-id, not the password.
pub struct BasicLogin {
    user_id: String,
    user_pass: UserPass,
    charset: Charset,
}

impl BasicLogin {
    /// The user-id to look up: under `charset="UTF-8"`, enforced with the
    /// PRECIS UsernameCasePreserved profile, as the client prepared it.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Whether the password is `expected`, compared in time that depends
    /// on the lengths only (after the OpaqueString profile under
    /// `charset="UTF-8"`).
    pub fn password_matches(&self, expected: &str) -> bool {
        self.user_pass.password_matches(expected, self.charset)
    }

    /// The password, to hash and compare with a stored hash: under
    /// `charset="UTF-8"`, enforced with OpaqueString. `None` if it is not
    /// UTF-8 or does not conform. It is cleared when dropped.
    pub fn password(&self) -> Option<Zeroizing<String>> {
        self.user_pass.enforced_password(self.charset).ok()
    }

    /// The user-id and password as received, as octets.
    pub fn user_pass(&self) -> &UserPass {
        &self.user_pass
    }

    /// The `charset` the challenge announced.
    pub fn charset(&self) -> Charset {
        self.charset
    }
}

impl fmt::Debug for BasicLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicLogin")
            .field("user_id", &self.user_id)
            .field("charset", &self.charset)
            .finish_non_exhaustive()
    }
}
