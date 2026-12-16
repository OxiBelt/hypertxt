//! The `Bearer` challenge of `WWW-Authenticate` (RFC 6750 §3).

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::StatusCode;
use whitetext_core::auth::{AuthData, AuthParam, Challenge};
use whitetext_core::field;

use super::{Error, SCHEME};

/// The error code of a `Bearer` challenge (RFC 6750 §3.1).
///
/// The registered codes have their own variants. An [`ErrorCode::Other`]
/// that names one is the same code: it compares and hashes equal to the
/// variant, has its status, and [`ErrorCode::new`], [`ErrorCode::parse`]
/// and [`BearerChallenge::with_error`] replace it with the variant.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum ErrorCode {
    /// `invalid_request`: a missing, unsupported or repeated parameter,
    /// more than one way of sending the token, or another malformed
    /// request. Answered with `400 (Bad Request)`.
    InvalidRequest,
    /// `invalid_token`: the token is expired, revoked, malformed or
    /// otherwise invalid. Answered with `401 (Unauthorized)`.
    InvalidToken,
    /// `insufficient_scope`: the request needs more privileges than the
    /// token grants. Answered with `403 (Forbidden)`, with the `scope`
    /// that is needed.
    InsufficientScope,
    /// Another error code, as defined by an extension. Its characters are
    /// checked when the challenge is built.
    Other(String),
}

impl ErrorCode {
    /// The code named `code`: the variant of a registered code, otherwise
    /// [`ErrorCode::Other`], if its characters are those of §3
    /// (`%x20-21 / %x23-5B / %x5D-7E`) and it is not empty.
    pub fn new(code: impl Into<String>) -> Result<Self, Error> {
        let code = code.into();
        if let Some(registered) = Self::registered(code.as_bytes()) {
            return Ok(registered);
        }
        if code.is_empty() || !code.bytes().all(is_error_char) {
            return Err(Error::InvalidChallenge);
        }
        Ok(Self::Other(code))
    }

    /// The code as it appears in the `error` parameter.
    pub fn as_str(&self) -> &str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidToken => "invalid_token",
            Self::InsufficientScope => "insufficient_scope",
            Self::Other(code) => code,
        }
    }

    /// The code of an `error` parameter value, if its characters are
    /// those of §3 (`%x20-21 / %x23-5B / %x5D-7E`) and it is not empty.
    pub fn parse(value: &[u8]) -> Result<Self, Error> {
        match Self::registered(value) {
            Some(code) => Ok(code),
            None => Ok(Self::Other(
                error_text(value).ok_or(Error::InvalidChallenge)?,
            )),
        }
    }

    /// The status code that §3.1 says the resource server SHOULD answer
    /// with: `400`, `401` or `403`; `None` for another code, whose
    /// definition says.
    pub fn status(&self) -> Option<StatusCode> {
        match Self::registered(self.as_str().as_bytes())? {
            Self::InvalidRequest => Some(StatusCode::BAD_REQUEST),
            Self::InvalidToken => Some(StatusCode::UNAUTHORIZED),
            Self::InsufficientScope => Some(StatusCode::FORBIDDEN),
            Self::Other(_) => None,
        }
    }

    /// The variant of a registered code.
    fn registered(code: &[u8]) -> Option<Self> {
        match code {
            b"invalid_request" => Some(Self::InvalidRequest),
            b"invalid_token" => Some(Self::InvalidToken),
            b"insufficient_scope" => Some(Self::InsufficientScope),
            _ => None,
        }
    }

    /// The code, with an [`ErrorCode::Other`] that names a registered
    /// code replaced by its variant.
    fn normalized(self) -> Self {
        match self {
            Self::Other(code) => Self::registered(code.as_bytes()).unwrap_or(Self::Other(code)),
            code => code,
        }
    }
}

// Codes are compared by name, so that an `Other` that names a registered
// code equals its variant.
impl PartialEq for ErrorCode {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for ErrorCode {}

impl core::hash::Hash for ErrorCode {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

/// Whether `b` may appear in `error` and `error_description`:
/// `%x20-21 / %x23-5B / %x5D-7E` (§3).
fn is_error_char(b: u8) -> bool {
    matches!(b, 0x20..=0x21 | 0x23..=0x5b | 0x5d..=0x7e)
}

/// Whether `b` is a `NQCHAR` of RFC 6749 Appendix A: `%x21 / %x23-5B /
/// %x5D-7E`, the characters of a scope value and of `error_uri` (§3).
fn is_nqchar(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e)
}

fn error_text(value: &[u8]) -> Option<String> {
    ascii(value, |v| {
        !v.is_empty() && v.iter().all(|&b| is_error_char(b))
    })
}

fn ascii(value: &[u8], valid: impl FnOnce(&[u8]) -> bool) -> Option<String> {
    if !valid(value) {
        return None;
    }
    // The checked characters are ASCII.
    core::str::from_utf8(value).ok().map(String::from)
}

/// Whether `value` is a `scope` (RFC 6749 §3.3): scope tokens of
/// `NQCHAR`s separated by single spaces.
fn is_scope(value: &[u8]) -> bool {
    value
        .split(|&b| b == b' ')
        .all(|t| !t.is_empty() && t.iter().all(|&b| is_nqchar(b)))
}

/// A `Bearer` challenge (RFC 6750 §3).
///
/// Every parameter is optional, but a challenge needs at least one. A
/// challenge that answers a request with no token should carry no error
/// (§3.1); one that answers a refused token carries the `error`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BearerChallenge {
    realm: Option<Vec<u8>>,
    scope: Option<String>,
    error: Option<ErrorCode>,
    error_description: Option<String>,
    error_uri: Option<String>,
}

impl BearerChallenge {
    /// A challenge with no parameter yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The challenge with a `realm`, which must be something a quoted
    /// string can carry.
    pub fn with_realm(mut self, realm: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let realm = realm.into();
        if !realm.iter().all(|&b| field::is_quoted_pair_char(b)) {
            return Err(Error::InvalidChallenge);
        }
        self.realm = Some(realm);
        Ok(self)
    }

    /// The challenge with a `scope`: scope tokens of the characters
    /// `%x21 / %x23-5B / %x5D-7E`, separated by single spaces (§3, RFC
    /// 6749 §3.3).
    pub fn with_scope(mut self, scope: impl Into<String>) -> Result<Self, Error> {
        let scope = scope.into();
        if !is_scope(scope.as_bytes()) {
            return Err(Error::InvalidChallenge);
        }
        self.scope = Some(scope);
        Ok(self)
    }

    /// The challenge with an `error`. An [`ErrorCode::Other`] that names
    /// a registered code is stored as its variant.
    pub fn with_error(mut self, error: ErrorCode) -> Self {
        self.error = Some(error.normalized());
        self
    }

    /// The challenge with an `error_description`, for developers rather
    /// than end users, of the characters `%x20-21 / %x23-5B / %x5D-7E`
    /// (§3).
    pub fn with_error_description(mut self, description: impl Into<String>) -> Result<Self, Error> {
        let description = description.into();
        if !description.bytes().all(is_error_char) {
            return Err(Error::InvalidChallenge);
        }
        self.error_description = Some(description);
        Ok(self)
    }

    /// The challenge with an `error_uri`: an absolute URI of a page that
    /// explains the error, of the characters `%x21 / %x23-5B / %x5D-7E`
    /// (§3). Only the characters are checked, not the URI syntax.
    pub fn with_error_uri(mut self, uri: impl Into<String>) -> Result<Self, Error> {
        let uri = uri.into();
        if uri.is_empty() || !uri.bytes().all(is_nqchar) {
            return Err(Error::InvalidChallenge);
        }
        self.error_uri = Some(uri);
        Ok(self)
    }

    /// Reads a `Bearer` challenge.
    ///
    /// The parameters of §3 must have the characters it allows; other
    /// parameters are ignored. A challenge with no parameter, which §3
    /// does not allow, is read as one with none set, since it still says
    /// that the server takes bearer tokens.
    pub fn parse(challenge: &Challenge) -> Result<Self, Error> {
        if !challenge.scheme_is(SCHEME) {
            return Err(Error::InvalidChallenge);
        }
        if challenge.token68().is_some() {
            return Err(Error::InvalidChallenge);
        }
        let mut out = Self::new();
        if let Some(realm) = challenge.realm() {
            out = out.with_realm(realm)?;
        }
        if let Some(scope) = challenge.param("scope") {
            let scope = ascii(scope, is_scope).ok_or(Error::InvalidChallenge)?;
            out.scope = Some(scope);
        }
        if let Some(error) = challenge.param("error") {
            out.error = Some(ErrorCode::parse(error)?);
        }
        if let Some(description) = challenge.param("error_description") {
            let description = ascii(description, |v| v.iter().all(|&b| is_error_char(b)))
                .ok_or(Error::InvalidChallenge)?;
            out.error_description = Some(description);
        }
        if let Some(uri) = challenge.param("error_uri") {
            let uri = ascii(uri, |v| !v.is_empty() && v.iter().all(|&b| is_nqchar(b)))
                .ok_or(Error::InvalidChallenge)?;
            out.error_uri = Some(uri);
        }
        Ok(out)
    }

    /// The first `Bearer` challenge of `challenges` that parses.
    pub fn find(challenges: &[Challenge]) -> Option<Self> {
        challenges.iter().find_map(|c| Self::parse(c).ok())
    }

    /// The `realm`.
    pub fn realm(&self) -> Option<&[u8]> {
        self.realm.as_deref()
    }

    /// The `scope`, as a string.
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// The scope tokens of the `scope`, in order (their order is not
    /// significant, §3).
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope
            .as_deref()
            .unwrap_or("")
            .split(' ')
            .filter(|s| !s.is_empty())
    }

    /// The `error`.
    pub fn error(&self) -> Option<&ErrorCode> {
        self.error.as_ref()
    }

    /// The `error_description`.
    pub fn error_description(&self) -> Option<&str> {
        self.error_description.as_deref()
    }

    /// The `error_uri`.
    pub fn error_uri(&self) -> Option<&str> {
        self.error_uri.as_deref()
    }

    /// The status code to answer with: that of the error code (§3.1), and
    /// `401 (Unauthorized)` without an error or for another code.
    pub fn status(&self) -> StatusCode {
        self.error
            .as_ref()
            .and_then(ErrorCode::status)
            .unwrap_or(StatusCode::UNAUTHORIZED)
    }

    /// The challenge to send in `WWW-Authenticate`, every value as a
    /// quoted string as in the examples of §3.
    ///
    /// Fails with [`Error::EmptyChallenge`] if no parameter is set, and
    /// with [`Error::InvalidChallenge`] if an [`ErrorCode::Other`] has
    /// characters §3 does not allow.
    pub fn to_challenge(&self) -> Result<Challenge, Error> {
        let mut params = Vec::with_capacity(5);
        let mut push = |name: &str, value: &[u8]| {
            AuthParam::quoted(name, value)
                .map(|p| params.push(p))
                .map_err(|_| Error::InvalidChallenge)
        };
        if let Some(realm) = &self.realm {
            push("realm", realm)?;
        }
        if let Some(scope) = &self.scope {
            push("scope", scope.as_bytes())?;
        }
        if let Some(error) = &self.error {
            let code = error.as_str().as_bytes();
            if code.is_empty() || !code.iter().all(|&b| is_error_char(b)) {
                return Err(Error::InvalidChallenge);
            }
            push("error", code)?;
        }
        if let Some(description) = &self.error_description {
            push("error_description", description.as_bytes())?;
        }
        if let Some(uri) = &self.error_uri {
            push("error_uri", uri.as_bytes())?;
        }
        if params.is_empty() {
            return Err(Error::EmptyChallenge);
        }
        Challenge::new(SCHEME, AuthData::Params(params)).map_err(|_| Error::InvalidChallenge)
    }
}
