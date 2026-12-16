//! The server side of Digest access authentication (RFC 7616 §3.3 to
//! §3.6).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::StatusCode;
use whitetext_core::auth::{self, AuthParam, Challenge, Credentials};
use whitetext_core::ext_value::ExtValue;
use whitetext_core::header::HeaderValue;
use zeroize::Zeroizing;

use super::challenge::check_quoted;
use super::{
    Algorithm, DigestChallenge, DigestInput, EntityDigest, EntityHasher, Error, Hex, NonceCheck,
    NonceUse, Qop, SCHEME, checked_params, digest, format_nc, h, ha1, is_true, param, parse_nc,
    session_ha1, utf8,
};
use crate::crypto::{CryptoProvider, HashAlgorithm, HashFunction};
use crate::userpass;

/// The user name and password whose work [`DigestServer::verify`] does
/// for a user it cannot check against a stored password. Both pass the
/// PRECIS profiles and any `charset`. They are short (4 and 8 octets),
/// so that the `H(A1)` input `name ":" realm ":" password` takes no more
/// hash blocks than typical credentials do: MD5 and SHA-256 hash blocks
/// of 64 octets, and one block holds at most 55 octets of input; a long
/// dummy pair would make an unknown user slower than a known one.
const DUMMY_USERNAME: &str = "user";
const DUMMY_PASSWORD: &str = "password";

/// The user name of credentials (§3.4, §3.4.4).
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Username {
    /// The user name, from `username` or `username*` (RFC 8187); with
    /// `charset=UTF-8`, as enforced by UsernameCasePreserved.
    Plain(String),
    /// `H(username ":" realm)` in lowercase hexadecimal, with
    /// `userhash=true`: the server finds the user whose hash it is (see
    /// [`DigestServer::userhash`]).
    Hashed(String),
}

impl fmt::Debug for Username {
    /// Shows the kind only: users sometimes type passwords as names
    /// (§3.4).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plain(_) => "Plain(<redacted>)",
            Self::Hashed(_) => "Hashed(<redacted>)",
        })
    }
}

/// Received `Digest` credentials (§3.4).
pub struct DigestCredentials {
    username: Username,
    userhash: bool,
    realm: Vec<u8>,
    uri: Vec<u8>,
    algorithm: Algorithm,
    nonce: Vec<u8>,
    nc: u32,
    cnonce: Vec<u8>,
    qop: Qop,
    response: Hex,
    opaque: Option<Vec<u8>>,
}

impl DigestCredentials {
    /// Reads `Digest` credentials.
    ///
    /// `username` (or `username*`, but not both, §3.4), `realm`, `uri`,
    /// `nonce`, `nc` (8 hexadecimal digits, from `00000001`: §3.4 counts
    /// from 1), `cnonce`, `qop` (`auth` or
    /// `auth-int`) and `response` (a digest of the algorithm's length) are
    /// required; a missing `algorithm` is `MD5`. With `userhash=true`,
    /// `username` is the hexadecimal hash and `username*` is refused.
    /// Unknown parameters are ignored.
    pub fn parse(credentials: &Credentials) -> Result<Self, Error> {
        if !credentials.scheme_is(SCHEME) {
            return Err(Error::NotDigest);
        }
        let params = checked_params(credentials.data())?;
        let required = |name: &'static str| {
            param(params, name)
                .filter(|v| !v.is_empty())
                .ok_or(Error::MissingParameter(name))
        };
        let algorithm = match param(params, "algorithm") {
            Some(name) => Algorithm::from_name(name).ok_or(Error::UnsupportedAlgorithm)?,
            None => Algorithm::Md5,
        };
        let hash_len = algorithm.hash_algorithm().output_len();
        let userhash = is_true(param(params, "userhash"));
        let username = match (param(params, "username"), param(params, "username*")) {
            (Some(_), Some(_)) => return Err(Error::InvalidParameter("username*")),
            (None, None) => return Err(Error::MissingParameter("username")),
            (_, Some(_)) if userhash => return Err(Error::InvalidParameter("username*")),
            (Some(name), None) if userhash => {
                let hex = Hex::parse(name, hash_len).ok_or(Error::InvalidParameter("username"))?;
                Username::Hashed(utf8(hex.as_bytes(), "username")?)
            }
            (Some(name), None) => Username::Plain(utf8(name, "username")?),
            (None, Some(ext)) => Username::Plain(
                ExtValue::parse(ext)
                    .map_err(|_| Error::InvalidParameter("username*"))?
                    .into_value(),
            ),
        };
        let response = Hex::parse(required("response")?, hash_len)
            .ok_or(Error::InvalidParameter("response"))?;
        let nc = parse_nc(required("nc")?).ok_or(Error::InvalidParameter("nc"))?;
        let qop = Qop::from_token(required("qop")?).ok_or(Error::InvalidParameter("qop"))?;
        Ok(Self {
            username,
            userhash,
            realm: param(params, "realm")
                .ok_or(Error::MissingParameter("realm"))?
                .to_vec(),
            uri: required("uri")?.to_vec(),
            algorithm,
            nonce: required("nonce")?.to_vec(),
            nc,
            cnonce: required("cnonce")?.to_vec(),
            qop,
            response,
            opaque: param(params, "opaque").map(<[u8]>::to_vec),
        })
    }

    /// The user name, as received.
    pub fn username(&self) -> &Username {
        &self.username
    }

    /// Whether the user name is hashed (`userhash=true`).
    pub fn userhash(&self) -> bool {
        self.userhash
    }

    /// The `realm`.
    pub fn realm(&self) -> &[u8] {
        &self.realm
    }

    /// The `uri`.
    pub fn uri(&self) -> &[u8] {
        &self.uri
    }

    /// The `algorithm`.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The `nonce`.
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    /// The `nc`.
    pub fn nc(&self) -> u32 {
        self.nc
    }

    /// The `cnonce`.
    pub fn cnonce(&self) -> &[u8] {
        &self.cnonce
    }

    /// The `qop`.
    pub fn qop(&self) -> Qop {
        self.qop
    }

    /// The `opaque` value.
    pub fn opaque(&self) -> Option<&[u8]> {
        self.opaque.as_deref()
    }

    /// An entity hasher for the algorithm of these credentials, to digest
    /// the request body for `auth-int`.
    pub fn entity_hasher(&self, provider: &CryptoProvider) -> Result<EntityHasher, Error> {
        EntityHasher::new(provider, self.algorithm)
    }
}

impl fmt::Debug for DigestCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestCredentials")
            .field("username", &self.username)
            .field("algorithm", &self.algorithm)
            .field("nc", &self.nc)
            .field("qop", &self.qop)
            .finish_non_exhaustive()
    }
}

/// What the server knows of the request that carried the credentials.
#[derive(Clone, Copy, Debug)]
pub struct RequestInfo<'a> {
    method: &'a str,
    target: &'a str,
    entity: Option<&'a EntityDigest>,
}

impl<'a> RequestInfo<'a> {
    /// A request with `method` and the request-target of its request
    /// line (or of the `:path` pseudo-header, or its absolute form).
    pub const fn new(method: &'a str, target: &'a str) -> Self {
        Self {
            method,
            target,
            entity: None,
        }
    }

    /// The request with the digest of its body, which `auth-int` needs
    /// (see [`DigestCredentials::entity_hasher`]).
    pub fn with_entity(mut self, entity: &'a EntityDigest) -> Self {
        self.entity = Some(entity);
        self
    }
}

/// What the server stores for a user, as its lookup returns it.
pub struct StoredSecret(Secret);

enum Secret {
    Password {
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
    Ha1 {
        algorithm: HashAlgorithm,
        ha1: Hex,
    },
}

impl StoredSecret {
    /// The user's name and password. With `charset=UTF-8`, both are
    /// enforced (UsernameCasePreserved and OpaqueString) before they are
    /// hashed.
    pub fn password(username: &str, password: &str) -> Self {
        Self(Secret::Password {
            username: Zeroizing::new(String::from(username)),
            password: Zeroizing::new(String::from(password)),
        })
    }

    /// The stored `H(username ":" realm ":" password)` of `algorithm`'s
    /// hash, in hexadecimal (§3.6), as [`DigestServer::ha1`] computes it.
    /// It is password-equivalent for the realm (§5.2). Fails if it is not
    /// hexadecimal of the hash's length.
    pub fn ha1(algorithm: Algorithm, hex: &str) -> Result<Self, Error> {
        let algorithm = algorithm.hash_algorithm();
        let ha1 = Hex::parse(hex.as_bytes(), algorithm.output_len())
            .ok_or(Error::InvalidParameter("ha1"))?;
        Ok(Self(Secret::Ha1 { algorithm, ha1 }))
    }
}

impl fmt::Debug for StoredSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredSecret(<redacted>)")
    }
}

/// Why [`DigestServer::verify`] refused credentials.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The `realm` is not the server's.
    RealmMismatch,
    /// The `algorithm` is not one the server offers.
    AlgorithmNotOffered,
    /// The `qop` is not one the server offers.
    QopNotOffered,
    /// The `opaque` value is not the server's.
    OpaqueMismatch,
    /// The `uri` is not the request target (§3.4.6).
    UriMismatch,
    /// The user name does not conform to the server's `charset` (§4).
    InvalidUsername,
    /// The lookup knows no such user.
    UnknownUser,
    /// The `response` is wrong: wrong password, or altered request.
    BadResponse,
    /// The response is right but the nonce hook says the nonce is stale.
    StaleNonce,
    /// The response is right but the nonce hook refuses the nonce.
    InvalidNonce,
    /// The caller's input is inconsistent (such as `auth-int` without the
    /// entity digest, or a stored `H(A1)` of another hash), or the
    /// provider failed.
    Internal(Error),
}

impl VerifyError {
    /// The status code to answer with: `400 (Bad Request)` for improper
    /// parameters (§3.4, §3.4.6), `401 (Unauthorized)` with new challenges
    /// for wrong or stale credentials, and `500` for
    /// [`Internal`](Self::Internal).
    ///
    /// The status is that of an origin server. A proxy answers `407 (Proxy
    /// Authentication Required)` with `Proxy-Authenticate` where this
    /// says `401`: the caller maps it, since this type does not know which
    /// it is.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::AlgorithmNotOffered
            | Self::QopNotOffered
            | Self::OpaqueMismatch
            | Self::UriMismatch
            | Self::InvalidUsername => StatusCode::BAD_REQUEST,
            Self::RealmMismatch
            | Self::UnknownUser
            | Self::BadResponse
            | Self::StaleNonce
            | Self::InvalidNonce => StatusCode::UNAUTHORIZED,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Whether the new challenges say `stale=true`.
    pub fn is_stale(&self) -> bool {
        *self == Self::StaleNonce
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RealmMismatch => f.write_str("Digest: wrong realm"),
            Self::AlgorithmNotOffered => f.write_str("Digest: algorithm not offered"),
            Self::QopNotOffered => f.write_str("Digest: qop not offered"),
            Self::OpaqueMismatch => f.write_str("Digest: wrong opaque"),
            Self::UriMismatch => f.write_str("Digest: uri is not the request target"),
            Self::InvalidUsername => f.write_str("Digest: invalid user name"),
            Self::UnknownUser => f.write_str("Digest: unknown user"),
            Self::BadResponse => f.write_str("Digest: wrong response"),
            Self::StaleNonce => f.write_str("Digest: stale nonce"),
            Self::InvalidNonce => f.write_str("Digest: invalid nonce"),
            Self::Internal(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for VerifyError {}

impl From<Error> for VerifyError {
    fn from(e: Error) -> Self {
        Self::Internal(e)
    }
}

/// A server's Digest configuration for one realm (or one proxy).
pub struct DigestServer {
    provider: &'static CryptoProvider,
    realm: Vec<u8>,
    algorithms: Vec<Algorithm>,
    qops: Vec<Qop>,
    charset_utf8: bool,
    userhash: bool,
    opaque: Option<Vec<u8>>,
    domain: Vec<String>,
}

impl DigestServer {
    /// A server for `realm` that offers `SHA-256` with `qop=auth` and
    /// `charset=UTF-8`, without `userhash`, `opaque` or `domain`.
    pub fn new(
        provider: &'static CryptoProvider,
        realm: impl Into<Vec<u8>>,
    ) -> Result<Self, Error> {
        let realm = realm.into();
        check_quoted(&realm, "realm")?;
        Algorithm::Sha256.hash(provider)?;
        Ok(Self {
            provider,
            realm,
            algorithms: alloc::vec![Algorithm::Sha256],
            qops: alloc::vec![Qop::Auth],
            charset_utf8: true,
            userhash: false,
            opaque: None,
            domain: Vec::new(),
        })
    }

    /// The realm.
    pub fn realm(&self) -> &[u8] {
        &self.realm
    }

    /// The server with these algorithms, one challenge each, in order of
    /// preference (§3.7). Fails if the list is empty, repeats an
    /// algorithm, or the provider lacks a hash.
    pub fn with_algorithms(mut self, algorithms: &[Algorithm]) -> Result<Self, Error> {
        if algorithms.is_empty()
            || algorithms
                .iter()
                .enumerate()
                .any(|(i, a)| algorithms[..i].contains(a))
        {
            return Err(Error::InvalidParameter("algorithm"));
        }
        for algorithm in algorithms {
            algorithm.hash(self.provider)?;
        }
        self.algorithms = algorithms.to_vec();
        Ok(self)
    }

    /// The server with these qualities of protection. Fails if the list
    /// is empty.
    pub fn with_qops(mut self, qops: &[Qop]) -> Result<Self, Error> {
        if qops.is_empty() {
            return Err(Error::NoSupportedQop);
        }
        self.qops = qops.to_vec();
        Ok(self)
    }

    /// The server with or without `charset=UTF-8` (§4), which it SHOULD
    /// send.
    pub fn with_charset_utf8(mut self, utf8: bool) -> Self {
        self.charset_utf8 = utf8;
        self
    }

    /// The server with or without `userhash=true` (§3.4.4), which it
    /// SHOULD send; its lookup then finds users by
    /// [`userhash`](Self::userhash). Clients that cannot hash may still
    /// send plain names, which are accepted.
    pub fn with_userhash(mut self, userhash: bool) -> Self {
        self.userhash = userhash;
        self
    }

    /// The server with an `opaque` value, which clients must return.
    pub fn with_opaque(mut self, opaque: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let opaque = opaque.into();
        check_quoted(&opaque, "opaque")?;
        self.opaque = Some(opaque);
        Ok(self)
    }

    /// The server with a `domain` (§3.3); see
    /// [`DigestChallenge::with_domain`].
    pub fn with_domain(mut self, uris: &[&str]) -> Result<Self, Error> {
        let checked =
            DigestChallenge::new(self.realm.clone(), "n", Algorithm::Sha256, &[Qop::Auth])?
                .with_domain(uris)?;
        self.domain = checked.domain().to_vec();
        Ok(self)
    }

    /// The challenges for a `401` (or `407`) response, one per algorithm
    /// in order of preference (§3.7), with `nonce` (from a
    /// [`NonceKey`](super::NonceKey), [`random_nonce`](super::random_nonce)
    /// or the caller's own source) and `stale` (§3.3). Send each in its
    /// own `WWW-Authenticate` (or `Proxy-Authenticate`) field line, or
    /// all in one.
    pub fn challenges(&self, nonce: &[u8], stale: bool) -> Result<Vec<Challenge>, Error> {
        let domain: Vec<&str> = self.domain.iter().map(String::as_str).collect();
        self.algorithms
            .iter()
            .map(|&algorithm| {
                let mut challenge =
                    DigestChallenge::new(self.realm.clone(), nonce, algorithm, &self.qops)?
                        .with_stale(stale)
                        .with_charset_utf8(self.charset_utf8)
                        .with_userhash(self.userhash)
                        .with_domain(&domain)?;
                if let Some(opaque) = &self.opaque {
                    challenge = challenge.with_opaque(opaque.clone())?;
                }
                Ok(challenge.to_challenge())
            })
            .collect()
    }

    /// `H(username ":" realm ":" password)` for `algorithm`, in
    /// hexadecimal, to store instead of the password (§3.6, §5.2), with
    /// the user name and password enforced as under `charset=UTF-8` if
    /// the server sends it.
    pub fn ha1(
        &self,
        algorithm: Algorithm,
        username: &str,
        password: &str,
    ) -> Result<Zeroizing<String>, Error> {
        let hash = algorithm.hash(self.provider)?;
        let (username, password) = self.prepare(username, password)?;
        let ha1 = ha1(hash, username.as_bytes(), &self.realm, password.as_bytes());
        Ok(Zeroizing::new(utf8(ha1.as_bytes(), "ha1")?))
    }

    /// `H(username ":" realm)` for `algorithm`, in hexadecimal: the
    /// hashed user name that clients send with `userhash=true` (§3.4.4),
    /// for the server's lookup table.
    pub fn userhash(&self, algorithm: Algorithm, username: &str) -> Result<String, Error> {
        let hash = algorithm.hash(self.provider)?;
        let username = self.prepare_username(username)?;
        let hashed = h(hash, &[username.as_bytes(), b":", &self.realm]);
        utf8(hashed.as_bytes(), "username")
    }

    fn prepare_username(&self, username: &str) -> Result<Zeroizing<String>, Error> {
        if userpass::has_control(username) {
            return Err(Error::ControlCharacter);
        }
        if self.charset_utf8 {
            Ok(Zeroizing::new(userpass::enforce_username(username)?))
        } else if username.contains(':') {
            Err(Error::ColonInUsername)
        } else {
            Ok(Zeroizing::new(String::from(username)))
        }
    }

    fn prepare(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(Zeroizing<String>, Zeroizing<String>), Error> {
        let username = self.prepare_username(username)?;
        if userpass::has_control(password) {
            return Err(Error::ControlCharacter);
        }
        let password = if self.charset_utf8 {
            userpass::enforce_password(password)?
        } else {
            Zeroizing::new(String::from(password))
        };
        Ok((username, password))
    }

    /// `H(A1)` of a stored user name and password, and whether the
    /// received `username` (plain or hashed) is that user's, compared in
    /// constant time.
    fn password_base(
        &self,
        hash: &'static dyn HashFunction,
        username: &Username,
        stored: &str,
        password: &str,
    ) -> Result<(Hex, bool), Error> {
        let (stored, password) = self.prepare(stored, password)?;
        let base = ha1(hash, stored.as_bytes(), &self.realm, password.as_bytes());
        let name_matches = match username {
            Username::Plain(name) => {
                crate::crypto::constant_time_eq(name.as_bytes(), stored.as_bytes())
            }
            Username::Hashed(hex) => {
                let expected = h(hash, &[stored.as_bytes(), b":", &self.realm]);
                crate::crypto::constant_time_eq(expected.as_bytes(), hex.as_bytes())
            }
        };
        Ok((base, name_matches))
    }

    /// Verifies credentials for a request.
    ///
    /// The checks, in order: the `realm`, `algorithm`, `qop` and `opaque`
    /// are the server's; the `uri` is the request target, octet for octet
    /// (§3.4.6); with `charset=UTF-8`, a plain user name conforms to
    /// UsernameCasePreserved. Then `lookup` gets the user name, as
    /// received (and enforced), and the algorithm, and returns the user's
    /// [`StoredSecret`] or `None`; for a hashed user name with a stored
    /// password, the hash of the stored name must match. Then the
    /// `response` is computed and compared in constant time. Only when it
    /// matches is `nonce` called, to say whether the nonce is fresh and
    /// the nonce count new (§3.3, §5.5): [`NonceCheck::Stale`] gives
    /// [`VerifyError::StaleNonce`], to answer with `stale=true`.
    ///
    /// # Timing
    ///
    /// Whatever `lookup` returns, `verify` does the work of a user stored
    /// with [`StoredSecret::password`]: the preparation of a user name
    /// and password (with a fixed dummy pair when the user is unknown or
    /// stored as `H(A1)`), their `H(A1)`, the hash of the stored name when
    /// the received one is hashed, the session key and the `response`,
    /// before it returns [`VerifyError::UnknownUser`] or
    /// [`VerifyError::BadResponse`]. A name that does not match the
    /// stored one is refused only after the `response` is computed.
    ///
    /// What remains is outside this function or small: the time `lookup`
    /// takes, which the caller should make independent of whether the
    /// user exists; the PRECIS preparation, whose time depends on the
    /// length and characters of the stored name and password rather than
    /// the dummy ones; and the hashing, whose time depends on the length
    /// of its input, one hash block per 64 octets (128 for SHA-512-256).
    /// The dummy pair is short (4 and 8 octets), so that an unknown user
    /// costs no more hash blocks than typical credentials; a user stored
    /// with a name, realm and password that together need more blocks
    /// than the dummy pair takes longer than an unknown user, by a few
    /// hash block computations per extra block.
    pub fn verify<L, N>(
        &self,
        credentials: &DigestCredentials,
        request: &RequestInfo<'_>,
        lookup: L,
        nonce: N,
    ) -> Result<Verified, VerifyError>
    where
        L: FnOnce(&Username, Algorithm) -> Option<StoredSecret>,
        N: FnOnce(&NonceUse<'_>) -> NonceCheck,
    {
        let c = credentials;
        if c.realm != self.realm {
            return Err(VerifyError::RealmMismatch);
        }
        if !self.algorithms.contains(&c.algorithm) {
            return Err(VerifyError::AlgorithmNotOffered);
        }
        if !self.qops.contains(&c.qop) {
            return Err(VerifyError::QopNotOffered);
        }
        if self.opaque.is_some() && c.opaque != self.opaque {
            return Err(VerifyError::OpaqueMismatch);
        }
        if c.uri != request.target.as_bytes() {
            return Err(VerifyError::UriMismatch);
        }
        let username = match &c.username {
            Username::Plain(name) => Username::Plain(String::from(
                self.prepare_username(name)
                    .map_err(|_| VerifyError::InvalidUsername)?
                    .as_str(),
            )),
            hashed @ Username::Hashed(_) => hashed.clone(),
        };
        let algorithm = c.algorithm;
        let hash = algorithm.hash(self.provider)?;
        let secret = lookup(&username, algorithm);
        // Every branch runs `password_base` once, so that an unknown user
        // or one stored as `H(A1)` costs what a stored password does.
        let (base, known) = match secret.map(|s| s.0) {
            Some(Secret::Password {
                username: stored,
                password,
            }) => self.password_base(hash, &username, &stored, &password)?,
            Some(Secret::Ha1 { algorithm: a, ha1 }) => {
                if a != algorithm.hash_algorithm() {
                    return Err(VerifyError::Internal(Error::InvalidParameter("ha1")));
                }
                let dummy = self.password_base(hash, &username, DUMMY_USERNAME, DUMMY_PASSWORD)?;
                core::hint::black_box(dummy);
                (ha1, true)
            }
            None => {
                let (base, _) =
                    self.password_base(hash, &username, DUMMY_USERNAME, DUMMY_PASSWORD)?;
                (base, false)
            }
        };
        let ha1 = session_ha1(hash, algorithm, base, &c.nonce, &c.cnonce);
        let input = DigestInput {
            method: Some(request.method.as_bytes()),
            uri: &c.uri,
            nonce: &c.nonce,
            nc: c.nc,
            cnonce: &c.cnonce,
            qop: c.qop,
            entity: request.entity,
        };
        let expected = digest(hash, algorithm, &ha1, &input)?;
        let matches = expected.ct_eq(&c.response);
        // An unknown user, or a known one whose name does not match, is
        // refused only now, after the same work as a wrong password.
        if !known {
            return Err(VerifyError::UnknownUser);
        }
        if !matches {
            return Err(VerifyError::BadResponse);
        }
        let use_ = NonceUse {
            nonce: &c.nonce,
            nc: c.nc,
            cnonce: &c.cnonce,
        };
        match nonce(&use_) {
            NonceCheck::Valid => {}
            NonceCheck::Stale => return Err(VerifyError::StaleNonce),
            NonceCheck::Invalid => return Err(VerifyError::InvalidNonce),
        }
        Ok(Verified {
            provider: self.provider,
            algorithm,
            ha1,
            username,
            uri: c.uri.clone(),
            nonce: c.nonce.clone(),
            nc: c.nc,
            cnonce: c.cnonce.clone(),
            qop: c.qop,
        })
    }
}

impl fmt::Debug for DigestServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestServer")
            .field("realm", &format_args!("{}", self.realm.escape_ascii()))
            .field("algorithms", &self.algorithms)
            .field("qops", &self.qops)
            .field("charset_utf8", &self.charset_utf8)
            .field("userhash", &self.userhash)
            .finish_non_exhaustive()
    }
}

/// Credentials that [`DigestServer::verify`] accepted.
///
/// It holds the session's `H(A1)`, cleared when dropped, to build
/// `Authentication-Info`.
pub struct Verified {
    provider: &'static CryptoProvider,
    algorithm: Algorithm,
    ha1: Hex,
    username: Username,
    uri: Vec<u8>,
    nonce: Vec<u8>,
    nc: u32,
    cnonce: Vec<u8>,
    qop: Qop,
}

impl Verified {
    /// The user name, as received (enforced under `charset=UTF-8`), or
    /// its hash.
    pub fn username(&self) -> &Username {
        &self.username
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The quality of protection.
    pub fn qop(&self) -> Qop {
        self.qop
    }

    /// The nonce.
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    /// The nonce count.
    pub fn nc(&self) -> u32 {
        self.nc
    }

    /// The `Authentication-Info` (or `Proxy-Authentication-Info`) value
    /// of the response (§3.5): `qop`, `rspauth`, `cnonce` and `nc`, and
    /// `nextnonce` if given. With `auth-int`, `entity` is the digest of
    /// the response body, before any transfer coding.
    pub fn authentication_info(
        &self,
        entity: Option<&EntityDigest>,
        nextnonce: Option<&[u8]>,
    ) -> Result<HeaderValue, Error> {
        let hash = self.algorithm.hash(self.provider)?;
        let input = DigestInput {
            method: None,
            uri: &self.uri,
            nonce: &self.nonce,
            nc: self.nc,
            cnonce: &self.cnonce,
            qop: self.qop,
            entity,
        };
        let rspauth = digest(hash, self.algorithm, &self.ha1, &input)?;
        let mut params = Vec::with_capacity(5);
        let invalid = |_| Error::InvalidParameter("Authentication-Info");
        if let Some(next) = nextnonce {
            check_quoted(next, "nextnonce")?;
            if next.is_empty() {
                return Err(Error::InvalidParameter("nextnonce"));
            }
            params.push(AuthParam::quoted("nextnonce", next).map_err(invalid)?);
        }
        params.push(AuthParam::new("qop", self.qop.as_str()).map_err(invalid)?);
        params.push(AuthParam::quoted("rspauth", rspauth.as_bytes()).map_err(invalid)?);
        params.push(AuthParam::quoted("cnonce", self.cnonce.as_slice()).map_err(invalid)?);
        params.push(AuthParam::new("nc", format_nc(self.nc)).map_err(invalid)?);
        auth::params_to_header_value(&params).map_err(invalid)
    }
}

impl fmt::Debug for Verified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verified")
            .field("username", &self.username)
            .field("algorithm", &self.algorithm)
            .field("qop", &self.qop)
            .field("nc", &self.nc)
            .finish_non_exhaustive()
    }
}
