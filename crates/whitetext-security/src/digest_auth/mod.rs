//! Digest access authentication (RFC 7616), with `Authentication-Info`
//! (RFC 9110 §11.6.3, which obsoletes RFC 7615).
//!
//! The server challenges with a `realm`, a `nonce` and the hash algorithm
//! and qualities of protection it takes; the client proves that it knows
//! the password with a digest of the password, the nonce, its own nonce
//! (`cnonce`), a nonce count (`nc`), the method and the request target,
//! and can check the server's proof (`rspauth`) in `Authentication-Info`.
//!
//! - Client: [`DigestChallenge::choose`] picks the strongest challenge,
//!   [`DigestClient`] keeps the session (nonce, nonce count, cnonce) and
//!   builds the `Authorization` credentials of each request, and
//!   [`DigestClient::verify_authentication_info`] checks `rspauth` and
//!   takes `nextnonce`.
//! - Server: [`DigestServer`] builds the challenges, reads and checks
//!   [`DigestCredentials`] against a stored password or `H(A1)`, and the
//!   [`Verified`] result builds `Authentication-Info`. [`NonceKey`] issues
//!   and checks stateless nonces bound to a time, and
//!   [`random_nonce`] gives random ones for servers that keep state.
//!
//! # Algorithms and qualities of protection
//!
//! The [`Algorithm`]s are `MD5`, `SHA-256`, `SHA-512-256` and their
//! `-sess` variants (§3.3, §6.1), computed with the hashes of a
//! [`CryptoProvider`]. MD5 is only for backward compatibility and NOT
//! RECOMMENDED (§3.2). As local policy (§3.7 lets one override the
//! server's order), a client takes the strongest challenge: `SHA-512-256`,
//! then `SHA-256`, then `MD5`, and the server's order among equals. A
//! session then refuses a new challenge (such as a `stale=true` one) with
//! a weaker algorithm, without the `userhash` it had, or without the
//! `auth-int` it used: [`DigestClient::update_challenge`]. A new session
//! ([`DigestClient::new`]) takes whatever challenge it is given: a caller
//! that builds one after a challenge without `stale=true` keeps its own
//! minimum (such as the previous session's algorithm) and checks the new
//! challenge against it.
//!
//! The quality of protection is `auth` or `auth-int` (§3.3). RFC 7616
//! makes `qop` mandatory, so the `qop`-less computation of RFC 2069 and
//! RFC 2617 is not supported: a challenge without a known `qop` is
//! refused. `auth-int` also digests the entity body, before any transfer
//! coding (§3.4.5): the caller computes `H(entity-body)` incrementally
//! with an [`EntityHasher`], or passes the digest it has, as an
//! [`EntityDigest`].
//!
//! # User names and passwords
//!
//! With `charset=UTF-8` (§4), the user name is enforced with the PRECIS
//! UsernameCasePreserved profile, each space-separated userpart on its own
//! (RFC 8265 §3.5), and the password with OpaqueString (RFC 8265, which
//! obsoletes the RFC 7613 that §4 cites). A user name may not hold a
//! colon, and neither may hold a control character. A client sends the
//! user name hashed when the server asks (`userhash`, §3.4.4); otherwise
//! as a quoted string when it is printable ASCII, and as `username*`
//! (RFC 8187) when it is not (§4).
//!
//! # Nonces and replay
//!
//! The nonce is the server's: it can be a random value the server keeps
//! ([`random_nonce`]) or a stateless value it can check
//! ([`NonceKey`], the timestamp-and-MAC construction that §3.3 suggests).
//! [`DigestServer::verify`] gives every verified request's nonce, nonce
//! count and cnonce to a caller hook, which says whether the nonce is
//! fresh, stale or invalid; a server that keeps the nonce counts it has
//! seen refuses a replay there (§3.3, §5.5). This module keeps no state
//! across requests on the server side.
//!
//! # Limits
//!
//! A challenge, credentials or `Authentication-Info` value may hold at
//! most [`MAX_PARAMS`] parameters, each of at most [`MAX_PARAM_LEN`]
//! octets, and a `domain` at most [`MAX_DOMAIN_URIS`] URIs; larger ones
//! are refused. The digests are compared in constant time.
//!
//! # Security
//!
//! Digest protects the password, not the messages, and its passwords
//! (or `H(A1)`, which is password-equivalent for its realm, §5.2) sit on
//! the server: RFC 7616 §5 lists its limits, and TLS is still needed for
//! confidentiality. This module does not check the transport. The
//! secrets it holds (passwords, `H(A1)`) are cleared when dropped and are
//! not shown by `Debug`.
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_core::auth::{Challenge, Credentials};
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::digest_auth::{
//!     Algorithm, DigestChallenge, DigestClient, DigestCredentials, DigestServer,
//!     MutualAuth, NonceCheck, RequestInfo, StoredSecret,
//! };
//!
//! // Server: challenge with SHA-256.
//! let server = DigestServer::new(provider(), "api@example.org")?
//!     .with_algorithms(&[Algorithm::Sha256])?;
//! let challenges = server.challenges(b"a-fresh-nonce", false)?;
//!
//! // Client: answer the strongest challenge.
//! let challenge = DigestChallenge::choose(&challenges, provider(), false).unwrap();
//! let mut client = DigestClient::new(provider(), challenge, "Mufasa", "Circle of Life")?;
//! let authorization = client.authorize("GET", "/dir/index.html", None)?;
//! let sent = authorization.credentials.to_header_value();
//!
//! // Server: check the credentials.
//! let received = DigestCredentials::parse(&Credentials::parse(sent.as_bytes())?)?;
//! let request = RequestInfo::new("GET", "/dir/index.html");
//! let verified = server.verify(
//!     &received,
//!     &request,
//!     |_user, _algorithm| Some(StoredSecret::password("Mufasa", "Circle of Life")),
//!     |nonce| if nonce.nonce == b"a-fresh-nonce" { NonceCheck::Valid } else { NonceCheck::Invalid },
//! )?;
//! let info = verified.authentication_info(None, None)?;
//!
//! // Client: check the server's proof.
//! let result = client.verify_authentication_info(&authorization.check, info.as_bytes(), None)?;
//! assert_eq!(result, MutualAuth::Verified);
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

use whitetext_core::auth::{AuthData, AuthParam};
use zeroize::Zeroize;

use crate::crypto::{
    CryptoError, CryptoProvider, HashAlgorithm, HashContext, HashFunction, MAX_HASH_LEN,
};
use crate::precis;
use crate::userpass::PrepareError;

mod challenge;
mod client;
mod nonce;
mod server;
#[cfg(test)]
mod server_tests;
#[cfg(test)]
mod tests;

pub use challenge::DigestChallenge;
pub use client::{Authorization, DigestClient, MutualAuth, ResponseCheck};
pub use nonce::{DEFAULT_NONCE_CLOCK_SKEW, NonceCheck, NonceKey, NonceUse, random_nonce};
pub use server::{
    DigestCredentials, DigestServer, RequestInfo, StoredSecret, Username, Verified, VerifyError,
};

/// The name of the scheme.
pub const SCHEME: &str = "Digest";

/// The most parameters a challenge, credentials or `Authentication-Info`
/// value may hold: 32.
pub const MAX_PARAMS: usize = 32;

/// The longest parameter value accepted, in octets: 4096. It bounds the
/// `uri` too, so longer request targets cannot use Digest.
pub const MAX_PARAM_LEN: usize = 4096;

/// The most URIs a `domain` parameter may hold: 32.
pub const MAX_DOMAIN_URIS: usize = 32;

/// A hash algorithm of Digest access authentication (RFC 7616 §3.3,
/// §6.1).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// `MD5`: NOT RECOMMENDED, for backward compatibility only (§3.2).
    Md5,
    /// `MD5-sess`.
    Md5Sess,
    /// `SHA-256`, mandatory to implement (§3.7).
    Sha256,
    /// `SHA-256-sess`.
    Sha256Sess,
    /// `SHA-512-256`: SHA-512/256 of FIPS 180-4.
    Sha512_256,
    /// `SHA-512-256-sess`.
    Sha512_256Sess,
}

impl Algorithm {
    /// Every algorithm.
    pub const ALL: &'static [Self] = &[
        Self::Md5,
        Self::Md5Sess,
        Self::Sha256,
        Self::Sha256Sess,
        Self::Sha512_256,
        Self::Sha512_256Sess,
    ];

    /// The name, as in the `algorithm` parameter.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
            Self::Sha512_256 => "SHA-512-256",
            Self::Sha512_256Sess => "SHA-512-256-sess",
        }
    }

    /// The algorithm named `name`, compared without regard to case.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|a| a.name().as_bytes().eq_ignore_ascii_case(name))
    }

    /// The hash function.
    pub const fn hash_algorithm(self) -> HashAlgorithm {
        match self {
            Self::Md5 | Self::Md5Sess => HashAlgorithm::Md5,
            Self::Sha256 | Self::Sha256Sess => HashAlgorithm::Sha256,
            Self::Sha512_256 | Self::Sha512_256Sess => HashAlgorithm::Sha512_256,
        }
    }

    /// Whether this is a `-sess` variant, whose `A1` holds the nonce and
    /// cnonce (§3.4.2).
    pub const fn is_session(self) -> bool {
        matches!(
            self,
            Self::Md5Sess | Self::Sha256Sess | Self::Sha512_256Sess
        )
    }

    /// The client's preference: SHA-512-256, then SHA-256, then MD5.
    pub(crate) const fn rank(self) -> u8 {
        match self.hash_algorithm() {
            HashAlgorithm::Sha512_256 => 3,
            HashAlgorithm::Sha256 => 2,
            _ => 1,
        }
    }

    fn hash(self, provider: &CryptoProvider) -> Result<&'static dyn HashFunction, Error> {
        provider.hash(self.hash_algorithm()).map_err(Error::Crypto)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A quality of protection (RFC 7616 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Qop {
    /// `auth`: authentication.
    Auth,
    /// `auth-int`: authentication with integrity protection of the
    /// entity body.
    AuthInt,
}

impl Qop {
    /// The token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::AuthInt => "auth-int",
        }
    }

    /// The quality of protection named `token`, compared without regard
    /// to case.
    pub fn from_token(token: &[u8]) -> Option<Self> {
        if token.eq_ignore_ascii_case(b"auth") {
            Some(Self::Auth)
        } else if token.eq_ignore_ascii_case(b"auth-int") {
            Some(Self::AuthInt)
        } else {
            None
        }
    }
}

/// An error of Digest access authentication.
///
/// No variant shows a user name, a password or a digest.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The challenge or credentials are of another scheme, or a `token68`
    /// instead of parameters.
    NotDigest,
    /// A required parameter is missing.
    MissingParameter(&'static str),
    /// A parameter has a value this module refuses.
    InvalidParameter(&'static str),
    /// More than [`MAX_PARAMS`] parameters, a value longer than
    /// [`MAX_PARAM_LEN`], or more than [`MAX_DOMAIN_URIS`] URIs.
    TooLarge,
    /// An `algorithm` this module or the provider does not support.
    UnsupportedAlgorithm,
    /// A challenge without `auth` or `auth-int` among its `qop`.
    NoSupportedQop,
    /// `auth-int` needs the digest of the entity body, of the same
    /// algorithm.
    EntityDigestRequired,
    /// The user name holds a colon.
    ColonInUsername,
    /// The user name or the password holds a control character.
    ControlCharacter,
    /// The user name does not conform to UsernameCasePreserved, or the
    /// password to OpaqueString (RFC 8265).
    Precis(precis::Error),
    /// The nonce count reached its maximum: a new nonce is needed.
    NonceCountExhausted,
    /// A new challenge for another realm than the session's.
    RealmMismatch,
    /// A new challenge whose algorithm is weaker than the session's.
    AlgorithmDowngrade,
    /// A new challenge without `userhash=true` for a session whose
    /// challenge had it, which would send the user name in the clear.
    UserhashDowngrade,
    /// A new challenge without `auth-int` for a session that used it,
    /// which would leave request bodies without integrity protection.
    QopDowngrade,
    /// `Authentication-Info` does not match the request it answers: its
    /// `qop`, `cnonce` or `nc` differ.
    AuthenticationInfoMismatch,
    /// `rspauth` is not the expected digest: the server does not know the
    /// password, or the response was altered.
    RspauthMismatch,
    /// A key for [`NonceKey`] shorter than 16 octets.
    WeakKey,
    /// The crypto provider failed.
    Crypto(CryptoError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotDigest => f.write_str("Digest: not the Digest scheme with parameters"),
            Self::MissingParameter(p) => write!(f, "Digest: missing parameter {p}"),
            Self::InvalidParameter(p) => write!(f, "Digest: invalid parameter {p}"),
            Self::TooLarge => f.write_str("Digest: too many or too long parameters"),
            Self::UnsupportedAlgorithm => f.write_str("Digest: unsupported algorithm"),
            Self::NoSupportedQop => f.write_str("Digest: no supported qop"),
            Self::EntityDigestRequired => f.write_str("Digest: auth-int needs the entity digest"),
            Self::ColonInUsername => f.write_str("Digest: user name with a colon"),
            Self::ControlCharacter => f.write_str("Digest: control character in credentials"),
            Self::Precis(e) => write!(f, "Digest: {e}"),
            Self::NonceCountExhausted => f.write_str("Digest: nonce count exhausted"),
            Self::RealmMismatch => f.write_str("Digest: challenge for another realm"),
            Self::AlgorithmDowngrade => f.write_str("Digest: challenge with a weaker algorithm"),
            Self::UserhashDowngrade => f.write_str("Digest: challenge without userhash"),
            Self::QopDowngrade => f.write_str("Digest: challenge without auth-int"),
            Self::AuthenticationInfoMismatch => {
                f.write_str("Digest: Authentication-Info does not match the request")
            }
            Self::RspauthMismatch => f.write_str("Digest: rspauth does not verify"),
            Self::WeakKey => f.write_str("Digest: nonce key shorter than 16 octets"),
            Self::Crypto(e) => write!(f, "Digest: {e}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<PrepareError> for Error {
    fn from(e: PrepareError) -> Self {
        match e {
            PrepareError::Precis(e) => Self::Precis(e),
            PrepareError::Colon => Self::ColonInUsername,
        }
    }
}

/// The parameters of `data`, if within the limits.
fn checked_params(data: &AuthData) -> Result<&[AuthParam], Error> {
    let AuthData::Params(params) = data else {
        return Err(Error::NotDigest);
    };
    if params.len() > MAX_PARAMS || params.iter().any(|p| p.value().len() > MAX_PARAM_LEN) {
        return Err(Error::TooLarge);
    }
    Ok(params)
}

/// The value of the parameter `name`.
fn param<'a>(params: &'a [AuthParam], name: &str) -> Option<&'a [u8]> {
    params
        .iter()
        .find(|p| p.name() == name)
        .map(AuthParam::value)
}

/// Whether `value` is the flag `true`, without regard to case.
fn is_true(value: Option<&[u8]>) -> bool {
    value.is_some_and(|v| v.eq_ignore_ascii_case(b"true"))
}

/// Parses an `nc`: exactly 8 hexadecimal digits (§3.5), not all zero,
/// since the count starts at `00000001` for the first request on a nonce
/// (§3.4).
fn parse_nc(value: &[u8]) -> Option<u32> {
    if value.len() != 8 {
        return None;
    }
    value
        .iter()
        .try_fold(0u32, |acc, &b| {
            let digit = char::from(b).to_digit(16)?;
            Some((acc << 4) | digit)
        })
        .filter(|&nc| nc != 0)
}

/// Writes an `nc`: 8 lowercase hexadecimal digits.
fn format_nc(nc: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (i, b) in out.iter_mut().enumerate() {
        *b = HEX_DIGITS[((nc >> (28 - 4 * i)) & 0xf) as usize];
    }
    out
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// A digest in lowercase hexadecimal (§3.2), cleared when dropped since
/// `H(A1)` is password-equivalent. It has no `PartialEq`: digests are
/// compared with [`Hex::ct_eq`], in constant time.
#[derive(Clone)]
struct Hex {
    buf: [u8; 2 * MAX_HASH_LEN],
    len: usize,
}

impl Hex {
    fn encode(bytes: &[u8]) -> Self {
        let mut buf = [0u8; 2 * MAX_HASH_LEN];
        let len = 2 * bytes.len().min(MAX_HASH_LEN);
        for (pair, &b) in buf.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
            *pair = [
                HEX_DIGITS[usize::from(b >> 4)],
                HEX_DIGITS[usize::from(b & 0xf)],
            ];
        }
        Self { buf, len }
    }

    /// A received hexadecimal digest of `len` octets, in lowercase.
    fn parse(value: &[u8], len: usize) -> Option<Self> {
        if value.len() != 2 * len || len > MAX_HASH_LEN {
            return None;
        }
        let mut buf = [0u8; 2 * MAX_HASH_LEN];
        for (dst, &b) in buf.iter_mut().zip(value) {
            if !b.is_ascii_hexdigit() {
                return None;
            }
            *dst = b.to_ascii_lowercase();
        }
        Some(Self {
            buf,
            len: value.len(),
        })
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    /// Whether `self` equals `other`, in constant time.
    fn ct_eq(&self, other: &Self) -> bool {
        crate::crypto::constant_time_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Drop for Hex {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl fmt::Debug for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hex(<redacted>)")
    }
}

/// `H(data)` (§3.3): the hexadecimal digest of the concatenation of
/// `parts`.
fn h(hash: &dyn HashFunction, parts: &[&[u8]]) -> Hex {
    let mut ctx = hash.start();
    for part in parts {
        ctx.update(part);
    }
    Hex::encode(ctx.finish().as_bytes())
}

/// The inputs of a `response` or `rspauth` digest (§3.4.1, §3.5).
struct DigestInput<'a> {
    /// The method, or `None` for `rspauth`, whose `A2` starts with `:`.
    method: Option<&'a [u8]>,
    uri: &'a [u8],
    nonce: &'a [u8],
    nc: u32,
    cnonce: &'a [u8],
    qop: Qop,
    entity: Option<&'a EntityDigest>,
}

/// `H(A1)` of the plain algorithm: `H(username ":" realm ":" password)`
/// (§3.4.2).
fn ha1(hash: &dyn HashFunction, username: &[u8], realm: &[u8], password: &[u8]) -> Hex {
    h(hash, &[username, b":", realm, b":", password])
}

/// `H(A1)` of `algorithm` from the `H(A1)` of the plain algorithm: for a
/// `-sess` variant, `H(H(...) ":" nonce ":" cnonce)` (§3.4.2).
fn session_ha1(
    hash: &dyn HashFunction,
    algorithm: Algorithm,
    base: Hex,
    nonce: &[u8],
    cnonce: &[u8],
) -> Hex {
    if algorithm.is_session() {
        h(hash, &[base.as_bytes(), b":", nonce, b":", cnonce])
    } else {
        base
    }
}

/// The `response` (§3.4.1) or `rspauth` (§3.5) digest:
/// `KD(H(A1), nonce ":" nc ":" cnonce ":" qop ":" H(A2))`.
fn digest(
    hash: &dyn HashFunction,
    algorithm: Algorithm,
    ha1: &Hex,
    input: &DigestInput<'_>,
) -> Result<Hex, Error> {
    let qop = input.qop.as_str().as_bytes();
    let mut a2 = hash.start();
    if let Some(method) = input.method {
        a2.update(method);
    }
    a2.update(b":");
    a2.update(input.uri);
    if input.qop == Qop::AuthInt {
        let entity = input
            .entity
            .filter(|e| e.algorithm == algorithm.hash_algorithm())
            .ok_or(Error::EntityDigestRequired)?;
        a2.update(b":");
        a2.update(entity.hex.as_bytes());
    }
    let ha2 = Hex::encode(a2.finish().as_bytes());
    let nc = format_nc(input.nc);
    Ok(h(
        hash,
        &[
            ha1.as_bytes(),
            b":",
            input.nonce,
            b":",
            &nc,
            b":",
            input.cnonce,
            b":",
            qop,
            b":",
            ha2.as_bytes(),
        ],
    ))
}

/// `H(entity-body)` for `auth-int` (§3.4.3, §3.5): the digest of the
/// entity body, before any transfer coding.
#[derive(Clone, Debug)]
pub struct EntityDigest {
    algorithm: HashAlgorithm,
    hex: Hex,
}

/// Compares the digests in constant time.
impl PartialEq for EntityDigest {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm && self.hex.ct_eq(&other.hex)
    }
}

impl Eq for EntityDigest {}

impl EntityDigest {
    /// The digest of `body` for `algorithm`.
    pub fn compute(
        provider: &CryptoProvider,
        algorithm: Algorithm,
        body: &[u8],
    ) -> Result<Self, Error> {
        let mut hasher = EntityHasher::new(provider, algorithm)?;
        hasher.update(body);
        Ok(hasher.finish())
    }

    /// A digest the caller computed with the hash of `algorithm`, as raw
    /// octets. Fails if its length is not that of the hash.
    pub fn from_digest(algorithm: Algorithm, digest: &[u8]) -> Result<Self, Error> {
        let algorithm = algorithm.hash_algorithm();
        if digest.len() != algorithm.output_len() {
            return Err(Error::InvalidParameter("entity digest"));
        }
        Ok(Self {
            algorithm,
            hex: Hex::encode(digest),
        })
    }
}

/// An incremental computation of an [`EntityDigest`].
pub struct EntityHasher {
    algorithm: HashAlgorithm,
    ctx: Box<dyn HashContext>,
}

impl EntityHasher {
    /// Starts the digest of an entity body for `algorithm`.
    pub fn new(provider: &CryptoProvider, algorithm: Algorithm) -> Result<Self, Error> {
        Ok(Self {
            algorithm: algorithm.hash_algorithm(),
            ctx: algorithm.hash(provider)?.start(),
        })
    }

    /// Adds body octets.
    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    /// The digest of the octets added.
    pub fn finish(self) -> EntityDigest {
        EntityDigest {
            algorithm: self.algorithm,
            hex: Hex::encode(self.ctx.finish().as_bytes()),
        }
    }
}

impl fmt::Debug for EntityHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntityHasher")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Whether `value` is printable ASCII, which a quoted string carries as
/// is.
fn is_printable_ascii(value: &str) -> bool {
    value.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// A copy of `bytes` as a string, if it is UTF-8.
fn utf8(bytes: &[u8], name: &'static str) -> Result<String, Error> {
    core::str::from_utf8(bytes)
        .map(String::from)
        .map_err(|_| Error::InvalidParameter(name))
}
