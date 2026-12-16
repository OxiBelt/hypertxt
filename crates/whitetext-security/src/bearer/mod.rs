//! `Bearer` tokens (RFC 6750, as updated by RFC 9700).
//!
//! A bearer token, typically an OAuth 2.0 access token, grants access to
//! whoever presents it. RFC 6750 defines three ways to send one (§2):
//!
//! - the `Authorization` field with the `Bearer` scheme (§2.1), which
//!   clients should use and resource servers must support:
//!   [`BearerToken::to_credentials`] and [`BearerToken::from_credentials`];
//! - the `access_token` parameter of an
//!   `application/x-www-form-urlencoded` request body (§2.2), which
//!   resource servers may support, only with a method whose content has
//!   defined semantics (not `GET`, `HEAD`, `DELETE`, `TRACE` or
//!   `CONNECT`) and with an ASCII body only:
//!   [`BearerToken::from_form_body`];
//! - the `access_token` parameter of the URI query (§2.3). RFC 9700
//!   §4.3.2 now says that clients MUST NOT send tokens this way, since
//!   URIs end up in logs and browser histories: no client API here builds
//!   such a URI, and servers read it only through the explicit opt-in
//!   [`TokenSources::accept_uri_query`].
//!
//! [`TokenSources::extract`] reads the token of a request from the
//! sources a server accepts, and refuses a request that uses more than
//! one (§2, §3.1 `invalid_request`).
//!
//! A server that refuses a request answers with a `Bearer` challenge in
//! `WWW-Authenticate` (§3): [`BearerChallenge`] builds and reads it, with
//! `realm`, `scope`, `error`, `error_description` and `error_uri` and the
//! character restrictions of §3, and [`ErrorCode::status`] gives the
//! status code of each error (§3.1).
//!
//! # Security
//!
//! Bearer tokens must only travel over TLS (RFC 6750 §5.3, RFC 9700
//! §4.3.2 and the rest of its §4 for the threats). This module does not
//! check the transport; the TLS integration of the high-level API will.
//! It checks the syntax of tokens only: validating a token (its
//! signature or introspection, expiry, audience and scope) is the
//! application's job.
//!
//! [`BearerToken`] keeps the token in a buffer cleared when dropped, and
//! its `Debug` output does not show it. The [`Credentials`] built from it
//! hold a `String` of `whitetext-core`, which is not cleared.
//!
//! ```
//! use whitetext_core::auth::Credentials;
//! use whitetext_security::bearer::{BearerChallenge, BearerToken, ErrorCode, TokenSources};
//!
//! // Client: RFC 6750 §2.1.
//! let token = BearerToken::new("mF_9.B5f-4.1JqM")?;
//! assert_eq!(token.to_credentials().to_header_value(), "Bearer mF_9.B5f-4.1JqM");
//!
//! // Server: read the token, from the header field only by default.
//! let received = Credentials::parse(b"Bearer mF_9.B5f-4.1JqM")?;
//! let token = TokenSources::new()
//!     .authorization(Some(&received))
//!     .extract()?
//!     .unwrap();
//! assert_eq!(token.as_str(), "mF_9.B5f-4.1JqM");
//!
//! // Server: refuse an expired token (RFC 6750 §3).
//! let challenge = BearerChallenge::new()
//!     .with_realm("example")?
//!     .with_error(ErrorCode::InvalidToken)
//!     .with_error_description("The access token expired")?;
//! assert_eq!(challenge.status().as_u16(), 401);
//! assert_eq!(
//!     challenge.to_challenge()?.to_header_value(),
//!     r#"Bearer realm="example", error="invalid_token", error_description="The access token expired""#,
//! );
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::string::String;
use core::fmt;

use whitetext_core::Method;
use whitetext_core::auth::{self, AuthData, Credentials};
use zeroize::Zeroizing;

mod challenge;
mod sources;
#[cfg(test)]
mod tests;

pub use challenge::{BearerChallenge, ErrorCode};
pub use sources::TokenSources;

/// The name of the scheme.
pub const SCHEME: &str = "Bearer";

/// The longest token accepted, in octets: 8192. Tokens from the
/// `Authorization` field are bounded by the field size limits too; this
/// bound also holds for the form body and query, which are not.
pub const MAX_TOKEN_LEN: usize = 8192;

/// Whether `bytes` has the `b64token` syntax of RFC 6750 §2.1: at least
/// one of `ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"`, then any
/// number of `=`. It is the `token68` of RFC 9110 §11.2.
pub fn is_b64token(bytes: &[u8]) -> bool {
    auth::is_token68(bytes)
}

/// An error of the `Bearer` scheme.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The credentials are of another scheme.
    NotBearer,
    /// A token that is not a `b64token` (§2.1), or `Bearer` credentials
    /// that are not one.
    InvalidToken,
    /// A token longer than [`MAX_TOKEN_LEN`].
    TokenTooLong,
    /// The form body or the query holds `access_token` more than once.
    DuplicateToken,
    /// The request carries a token in more than one way (§2).
    MultipleMethods,
    /// A request carries `access_token` in its form body with a method
    /// whose content has no defined semantics (RFC 9110 §9.3): `GET`,
    /// `HEAD`, `DELETE`, `TRACE` or `CONNECT`. §2.2 allows the form body
    /// only with a method "for which the request-body has defined
    /// semantics".
    FormBodyMethod,
    /// A form body that carries `access_token` holds octets other than
    /// ASCII, which §2.2 forbids.
    NonAsciiFormBody,
    /// A challenge parameter whose value is outside the characters of §3,
    /// or a challenge that is not of the `Bearer` scheme.
    InvalidChallenge,
    /// A challenge with no parameter, which §3 does not allow.
    EmptyChallenge,
}

impl Error {
    /// The error code to answer with (RFC 6750 §3.1): `invalid_token` for
    /// a malformed token and `invalid_request` for a malformed request;
    /// `None` for the errors of the challenge and for credentials of
    /// another scheme (the request then carries no bearer token, which
    /// calls for a challenge without an error code).
    ///
    /// `Bearer` credentials that are not a `b64token`, such as `Bearer
    /// a=b` or a bare `Bearer`, are an [`Error::InvalidToken`] and so
    /// `invalid_token`. §3.1 would also allow `invalid_request` (a request
    /// that "is otherwise malformed"), but the field itself is well
    /// formed (RFC 9110 §11.4 allows parameters or nothing after the
    /// scheme): what is malformed is the token it should carry, and
    /// `invalid_token` covers a token that is "malformed". It also keeps
    /// the answer `401` with a challenge, which tells the client to get a
    /// new token, rather than `400`.
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::InvalidToken | Self::TokenTooLong => Some(ErrorCode::InvalidToken),
            Self::DuplicateToken
            | Self::MultipleMethods
            | Self::FormBodyMethod
            | Self::NonAsciiFormBody => Some(ErrorCode::InvalidRequest),
            Self::NotBearer | Self::InvalidChallenge | Self::EmptyChallenge => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotBearer => "Bearer: not the Bearer scheme",
            Self::InvalidToken => "Bearer: the token is not a b64token",
            Self::TokenTooLong => "Bearer: the token is too long",
            Self::DuplicateToken => "Bearer: access_token appears more than once",
            Self::MultipleMethods => "Bearer: the token is sent in more than one way",
            Self::FormBodyMethod => {
                "Bearer: the request method gives its body no defined semantics"
            }
            Self::NonAsciiFormBody => "Bearer: the form body with the token is not ASCII",
            Self::InvalidChallenge => "Bearer: invalid challenge",
            Self::EmptyChallenge => "Bearer: a challenge needs a parameter",
        })
    }
}

impl core::error::Error for Error {}

/// A bearer token with the `b64token` syntax (RFC 6750 §2.1).
///
/// The token is cleared when dropped, compares in time that depends on
/// the lengths only, and is not shown by `Debug`.
#[derive(Clone)]
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    /// A token, if `token` is a `b64token` of at most [`MAX_TOKEN_LEN`]
    /// octets.
    pub fn new(token: impl Into<String>) -> Result<Self, Error> {
        let token = Zeroizing::new(token.into());
        if token.len() > MAX_TOKEN_LEN {
            return Err(Error::TokenTooLong);
        }
        if !is_b64token(token.as_bytes()) {
            return Err(Error::InvalidToken);
        }
        Ok(Self(token))
    }

    /// The token.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The credentials to send in `Authorization`: `Bearer` and the token
    /// (§2.1). Send them with
    /// [`Credentials::to_header_value`], over TLS only.
    // A `b64token` is a `token68` and `Bearer` a token: building cannot
    // fail.
    #[allow(clippy::expect_used)]
    pub fn to_credentials(&self) -> Credentials {
        Credentials::new(SCHEME, AuthData::Token68(String::from(self.as_str())))
            .expect("a b64token is a token68")
    }

    /// The token of `Bearer` credentials (§2.1).
    ///
    /// Fails with [`Error::NotBearer`] for another scheme, and with
    /// [`Error::InvalidToken`] if the credentials are not a `b64token`
    /// (parameters, or nothing): see [`Error::error_code`] for why that
    /// is `invalid_token` rather than `invalid_request`.
    pub fn from_credentials(credentials: &Credentials) -> Result<Self, Error> {
        if !credentials.scheme_is(SCHEME) {
            return Err(Error::NotBearer);
        }
        let token = credentials.token68().ok_or(Error::InvalidToken)?;
        Self::new(token)
    }

    /// The token of an `application/x-www-form-urlencoded` request body
    /// (§2.2), given the request's method, `Content-Type` value and body.
    ///
    /// Returns `Ok(None)` if the content type is another one or the body
    /// has no `access_token` parameter. The body is split at `&`, and
    /// names and values are decoded as the form encoding says (`+` is a
    /// space, `%XX` an octet); a token must decode to a `b64token`, so
    /// that its `+` and `/` arrive percent-encoded.
    ///
    /// A body that carries `access_token` must follow §2.2: the method
    /// MUST be one for which the request content has defined semantics,
    /// so not `GET`, `HEAD`, `DELETE`, `TRACE` or `CONNECT`, whose
    /// content RFC 9110 §9.3 leaves without defined semantics
    /// ([`Error::FormBodyMethod`]), and the body MUST be ASCII only
    /// ([`Error::NonAsciiFormBody`]); both are an `invalid_request`.
    /// These rules do not apply to a body without `access_token`, which
    /// does not use this method.
    ///
    /// The caller passes the body single-part, after any content and
    /// transfer coding is removed, and with its size bounded (§2.2).
    pub fn from_form_body(
        method: &Method,
        content_type: &[u8],
        body: &[u8],
    ) -> Result<Option<Self>, Error> {
        sources::form_body(method, content_type, body)
    }

    /// Whether this token equals `other`, in time that depends on the
    /// lengths only.
    pub fn ct_eq(&self, other: &str) -> bool {
        crate::crypto::constant_time_eq(self.0.as_bytes(), other.as_bytes())
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}
