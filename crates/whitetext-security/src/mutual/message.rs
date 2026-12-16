//! The messages of RFC 8120 §4 and their parameters.
//!
//! Each message reads every parameter §4 defines for it, refuses a
//! missing mandatory one, a repeated one (also across the plain and the
//! RFC 8187 syntax), a `version` other than `1`, and the parameter
//! combinations §4 excludes, and ignores parameters it does not know.
//! Values are written in the canonical forms of §3.2: tokens, integers
//! and hex numbers unquoted, strings and base64 numbers quoted.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::HeaderValue;
use whitetext_core::auth::{
    AuthData, AuthParam, Challenge, Credentials, params_to_header_value, parse_params,
};

use super::value::{Params, check_exclusions, number_param, params, string_param, token_param};
use super::{Algorithm, AuthScope, Error, Limits, Reason, SCHEME, Sid, Validation};

/// An authentication realm and its validation method (RFC 8120 §5): the
/// `algorithm`, `validation`, `auth-scope` and `realm` parameters that
/// every message of an exchange repeats.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct AuthRealm {
    /// `algorithm`.
    pub algorithm: Algorithm,
    /// `validation`.
    pub validation: Validation,
    /// `auth-scope`, when sent.
    pub auth_scope: Option<String>,
    /// `realm`, as octets.
    pub realm: Vec<u8>,
}

impl AuthRealm {
    /// A realm without `auth-scope`.
    pub fn new(algorithm: Algorithm, validation: Validation, realm: &[u8]) -> Self {
        Self {
            algorithm,
            validation,
            auth_scope: None,
            realm: realm.to_vec(),
        }
    }

    /// Sets `auth-scope`; fails with [`Error::Malformed`] unless it
    /// follows RFC 8120 §5 ([`AuthScope::parse`]).
    pub fn with_auth_scope(mut self, auth_scope: &str) -> Result<Self, Error> {
        AuthScope::parse(auth_scope)?;
        self.auth_scope = Some(String::from(auth_scope));
        Ok(self)
    }

    /// The authentication scope, if `auth-scope` was sent.
    pub fn scope(&self) -> Option<AuthScope<'_>> {
        self.auth_scope
            .as_deref()
            .and_then(|s| AuthScope::parse(s).ok())
    }

    fn parse(params: &Params<'_>) -> Result<Self, Error> {
        let algorithm = params.token("algorithm")?;
        let algorithm = Algorithm::from_token(&algorithm).ok_or(Error::UnsupportedAlgorithm)?;
        let validation = params.token("validation")?;
        let validation = Validation::from_token(&validation).ok_or(Error::UnsupportedValidation)?;
        let auth_scope = params.string("auth-scope")?;
        if let Some(scope) = &auth_scope {
            AuthScope::parse(scope)?;
        }
        Ok(Self {
            algorithm,
            validation,
            auth_scope,
            realm: params.realm()?,
        })
    }

    fn write(&self, out: &mut Vec<AuthParam>) -> Result<(), Error> {
        out.push(token_param("version", "1")?);
        out.push(token_param("algorithm", self.algorithm.token())?);
        out.push(token_param("validation", self.validation.token())?);
        if let Some(scope) = &self.auth_scope {
            out.push(string_param("auth-scope", scope)?);
        }
        out.push(AuthParam::quoted("realm", self.realm.clone()).map_err(|_| Error::Malformed)?);
        Ok(())
    }
}

impl fmt::Debug for AuthRealm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRealm")
            .field("algorithm", &self.algorithm)
            .field("validation", &self.validation)
            .field("auth_scope", &self.auth_scope)
            .field("realm", &self.realm.escape_ascii().to_string())
            .finish()
    }
}

/// A 401-INIT or 401-STALE (RFC 8120 §4.1), also sent as
/// `Optional-WWW-Authenticate` (RFC 8053 §3, RFC 8120 §8).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Init {
    /// The realm to authenticate to.
    pub space: AuthRealm,
    /// `reason`: [`Reason::StaleSession`] makes this a 401-STALE.
    pub reason: Reason,
}

impl Init {
    /// A 401-INIT or 401-STALE for `space`.
    pub fn new(space: AuthRealm, reason: Reason) -> Self {
        Self { space, reason }
    }

    /// Whether this is a 401-STALE.
    pub fn is_stale(&self) -> bool {
        self.reason == Reason::StaleSession
    }

    /// The challenge, for `WWW-Authenticate` (or
    /// `Optional-WWW-Authenticate`, when the reason is
    /// [`Reason::Initial`]).
    pub fn to_challenge(&self) -> Result<Challenge, Error> {
        let mut out = Vec::new();
        self.space.write(&mut out)?;
        out.push(token_param("reason", self.reason.token())?);
        Challenge::new(SCHEME, AuthData::Params(out)).map_err(|_| Error::Malformed)
    }
}

/// A 401-KEX-S1 (RFC 8120 §4.3): the server's key share and the session.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KexS1 {
    /// The realm, as the client sent it.
    pub space: AuthRealm,
    /// `sid`.
    pub sid: Sid,
    /// `ks1`: the server's key share `K_s1`.
    pub ks1: Vec<u8>,
    /// `nc-max`: the largest nonce number the server accepts.
    pub nc_max: u64,
    /// `nc-window`: how many nonce numbers below the largest one received
    /// the server still accepts.
    pub nc_window: u64,
    /// `time`: how long, in seconds, the client may reuse the session.
    pub time: u64,
    /// `path`: the space-separated URIs the realm likely covers.
    pub path: Option<String>,
}

impl KexS1 {
    /// The challenge, for `WWW-Authenticate`.
    pub fn to_challenge(&self) -> Result<Challenge, Error> {
        let mut out = Vec::new();
        self.space.write(&mut out)?;
        out.push(token_param("sid", self.sid.to_string())?);
        out.push(number_param("ks1", self.space.algorithm, &self.ks1)?);
        out.push(token_param("nc-max", self.nc_max.to_string())?);
        out.push(token_param("nc-window", self.nc_window.to_string())?);
        out.push(token_param("time", self.time.to_string())?);
        if let Some(path) = &self.path {
            out.push(string_param("path", path)?);
        }
        Challenge::new(SCHEME, AuthData::Params(out)).map_err(|_| Error::Malformed)
    }
}

/// A Mutual challenge: a 401-INIT, 401-STALE or 401-KEX-S1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MutualChallenge {
    /// A 401-INIT or 401-STALE (it has `reason`).
    Init(Init),
    /// A 401-KEX-S1 (it has `ks1`).
    KexS1(KexS1),
}

impl MutualChallenge {
    /// Reads a challenge of a `WWW-Authenticate` (or `Proxy-Authenticate`)
    /// field.
    ///
    /// Fails with [`Error::NotMutual`] for another scheme, with
    /// [`Error::UnsupportedVersion`], [`Error::UnsupportedAlgorithm`] or
    /// [`Error::UnsupportedValidation`] for a challenge this module cannot
    /// answer, with [`Error::TooLong`] past the [`Limits`], and with
    /// [`Error::Malformed`] otherwise.
    pub fn parse(challenge: &Challenge, limits: &Limits) -> Result<Self, Error> {
        if !challenge.scheme_is(SCHEME) {
            return Err(Error::NotMutual);
        }
        let list = params(challenge.data())?;
        check_exclusions(list, true)?;
        let p = Params::new(list, limits);
        p.version()?;
        let space = AuthRealm::parse(&p)?;
        if p.has("reason") {
            let reason = Reason::from_token(p.token("reason")?);
            return Ok(Self::Init(Init { space, reason }));
        }
        if !p.has("ks1") {
            return Err(Error::Malformed);
        }
        let len = space.algorithm.group().element_len();
        Ok(Self::KexS1(KexS1 {
            sid: Sid::parse(p.get("sid").ok_or(Error::Malformed)?, limits)?,
            ks1: p.number("ks1", space.algorithm, len)?,
            nc_max: p.integer("nc-max")?,
            nc_window: p.integer("nc-window")?,
            time: p.integer("time")?,
            path: p.string("path")?,
            space,
        }))
    }

    /// Reads a challenge of `Optional-WWW-Authenticate` (RFC 8053 §3):
    /// only a 401-INIT, whose reason is `initial` or one that RFC 8120
    /// §4.1 does not define (§8). Fails as [`parse`](Self::parse) does,
    /// and with [`Error::Malformed`] for another message.
    pub fn parse_optional(challenge: &Challenge, limits: &Limits) -> Result<Init, Error> {
        match Self::parse(challenge, limits)? {
            Self::Init(init) if matches!(init.reason, Reason::Initial | Reason::Other(_)) => {
                Ok(init)
            }
            _ => Err(Error::Malformed),
        }
    }
}

/// A req-KEX-C1 (RFC 8120 §4.2): the user and the client's key share.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KexC1 {
    /// The realm, as the server sent it.
    pub space: AuthRealm,
    /// `user`: the username, prepared by the client (§9).
    pub user: String,
    /// `kc1`: the client's key share `K_c1`.
    pub kc1: Vec<u8>,
}

impl KexC1 {
    /// The credentials, for `Authorization`.
    pub fn to_credentials(&self) -> Result<Credentials, Error> {
        let mut out = Vec::new();
        self.space.write(&mut out)?;
        out.push(string_param("user", &self.user)?);
        out.push(number_param("kc1", self.space.algorithm, &self.kc1)?);
        Credentials::new(SCHEME, AuthData::Params(out)).map_err(|_| Error::Malformed)
    }
}

/// A req-VFY-C (RFC 8120 §4.4): the client's verifier for one request.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct VfyC {
    /// The realm of the session.
    pub space: AuthRealm,
    /// `sid`.
    pub sid: Sid,
    /// `nc`: the nonce number of the request.
    pub nc: u64,
    /// `vkc`: the client's verifier `VK_c`.
    pub vkc: Vec<u8>,
}

impl VfyC {
    /// The credentials, for `Authorization`.
    pub fn to_credentials(&self) -> Result<Credentials, Error> {
        let mut out = Vec::new();
        self.space.write(&mut out)?;
        out.push(token_param("sid", self.sid.to_string())?);
        out.push(token_param("nc", self.nc.to_string())?);
        out.push(number_param("vkc", self.space.algorithm, &self.vkc)?);
        Credentials::new(SCHEME, AuthData::Params(out)).map_err(|_| Error::Malformed)
    }
}

impl fmt::Debug for VfyC {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VfyC")
            .field("space", &self.space)
            .field("sid", &self.sid)
            .field("nc", &self.nc)
            .finish_non_exhaustive()
    }
}

/// Mutual credentials: a req-KEX-C1 or a req-VFY-C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MutualCredentials {
    /// A req-KEX-C1 (it has `kc1`).
    KexC1(KexC1),
    /// A req-VFY-C (it has `vkc`).
    VfyC(VfyC),
}

impl MutualCredentials {
    /// Reads the credentials of an `Authorization` (or
    /// `Proxy-Authorization`) field. Fails as [`MutualChallenge::parse`]
    /// does.
    pub fn parse(credentials: &Credentials, limits: &Limits) -> Result<Self, Error> {
        if !credentials.scheme_is(SCHEME) {
            return Err(Error::NotMutual);
        }
        let list = params(credentials.data())?;
        check_exclusions(list, false)?;
        let p = Params::new(list, limits);
        p.version()?;
        let space = AuthRealm::parse(&p)?;
        let len = space.algorithm.group().element_len();
        if p.has("kc1") {
            let user = p.string("user")?.ok_or(Error::Malformed)?;
            return Ok(Self::KexC1(KexC1 {
                user,
                kc1: p.number("kc1", space.algorithm, len)?,
                space,
            }));
        }
        if !p.has("vkc") {
            return Err(Error::Malformed);
        }
        let hash_len = space.algorithm.hash().output_len();
        Ok(Self::VfyC(VfyC {
            sid: Sid::parse(p.get("sid").ok_or(Error::Malformed)?, limits)?,
            nc: p.integer("nc")?,
            vkc: p.number("vkc", space.algorithm, hash_len)?,
            space,
        }))
    }
}

/// A 200-VFY-S (RFC 8120 §4.5): the `Authentication-Info` parameters with
/// the server's verifier.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfyS {
    /// `sid`, as the client sent it.
    pub sid: Sid,
    /// `vks`: the server's verifier `VK_s`.
    pub vks: Vec<u8>,
    algorithm: Algorithm,
}

impl VfyS {
    pub(super) fn new(algorithm: Algorithm, sid: Sid, vks: Vec<u8>) -> Self {
        Self {
            sid,
            vks,
            algorithm,
        }
    }

    /// Whether `vks` was written in the encoding and length of
    /// `algorithm`.
    pub(super) fn matches(&self, algorithm: Algorithm) -> bool {
        self.algorithm == algorithm
    }

    /// Reads an `Authentication-Info` (or `Proxy-Authentication-Info`)
    /// value. The field does not name the algorithm, so `vks` is read in
    /// either of its encodings (hex or base64) and checked against the
    /// exchange by [`PendingVfy::verify`](super::PendingVfy::verify).
    pub fn parse(value: &[u8], limits: &Limits) -> Result<Self, Error> {
        let list = parse_params(value).map_err(|_| Error::Malformed)?;
        check_exclusions(&list, true)?;
        let p = Params::new(&list, limits);
        p.version()?;
        let sid = Sid::parse(p.get("sid").ok_or(Error::Malformed)?, limits)?;
        // The encodings and lengths of the algorithms: try each.
        let (vks, algorithm) = Algorithm::ALL
            .iter()
            .find_map(|&a| {
                p.number("vks", a, a.hash().output_len())
                    .ok()
                    .map(|vks| (vks, a))
            })
            .ok_or(Error::Malformed)?;
        Ok(Self {
            sid,
            vks,
            algorithm,
        })
    }

    /// The `Authentication-Info` value.
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        let params = [
            token_param("version", "1")?,
            token_param("sid", self.sid.to_string())?,
            number_param("vks", self.algorithm, &self.vks)?,
        ];
        params_to_header_value(&params).map_err(|_| Error::Malformed)
    }
}
