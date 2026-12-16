//! Mutual authentication for HTTP (RFC 8120), with the KAM3 algorithms of
//! RFC 8121.
//!
//! Mutual is a password-based scheme in which neither side sends anything
//! that an eavesdropper or a fake server could test passwords against:
//! the client and the server run an augmented password-authenticated key
//! exchange (PAKE), and each proves to the other that it derived the same
//! session secret, so the client also learns that the server holds the
//! user's credential. A typical exchange (RFC 8120 §2.2):
//!
//! 1. 401-INIT: the server answers `401` with `WWW-Authenticate: Mutual
//!    version=1, algorithm=…, validation=…, realm="…", reason=initial`
//!    ([`Init`]);
//! 2. req-KEX-C1: the client sends `Authorization: Mutual user="…",
//!    kc1=…` and the same `algorithm`, `validation`, `auth-scope` and
//!    `realm` ([`KexC1`]);
//! 3. 401-KEX-S1: the server answers `401` with a session identifier
//!    `sid`, its key share `ks1`, `nc-max`, `nc-window` and `time`
//!    ([`KexS1`]);
//! 4. req-VFY-C: the client sends the `sid`, a nonce number `nc` and its
//!    verifier `vkc` ([`VfyC`]);
//! 5. 200-VFY-S: the server checks `vkc` and answers with
//!    `Authentication-Info: Mutual`-style parameters `version`, `sid` and
//!    its verifier `vks` ([`VfyS`]), which the client must check before it
//!    uses anything else of the response.
//!
//! Later requests reuse the session with a new `nc` and skip to step 4; a
//! server that forgot the session answers 401-STALE (an [`Init`] with
//! [`Reason::StaleSession`]), and the client starts a new key exchange.
//!
//! This module keeps both state machines and leaves the transport, the
//! session table and the credential store to the caller:
//!
//! - fields: [`MutualChallenge`] (401-INIT, 401-STALE and 401-KEX-S1, and
//!   `Optional-WWW-Authenticate` of RFC 8053 §3 with
//!   [`MutualChallenge::parse_optional`]), [`MutualCredentials`]
//!   (req-KEX-C1 and req-VFY-C) and [`VfyS`] (`Authentication-Info`) read
//!   and write every parameter of RFC 8120 §4;
//! - client: [`Client`] holds the prepared username and password and
//!   starts a key exchange for an [`AuthRealm`]; the [`ClientKex`] it
//!   returns takes the 401-KEX-S1 and becomes a [`ClientSession`], which
//!   numbers the requests of the session, checks each 200-VFY-S and tells
//!   which request paths the `path` of the 401-KEX-S1 covers
//!   ([`ClientSession::covers`]);
//! - server: [`Server`] builds the 401-INIT and 401-STALE challenges,
//!   answers a req-KEX-C1 with the user's [`StoredCredentials`] (or none,
//!   for an unknown user) and a [`ServerSession`] to keep under its `sid`,
//!   and verifies each req-VFY-C against that session.
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::mutual::{
//!     Algorithm, AuthRealm, Client, MutualChallenge, MutualCredentials, Reason, Server,
//!     ServerConfig, StoredCredentials, Target, Validation, VfyS, Limits,
//! };
//!
//! let limits = Limits::default();
//! let target = Target::new("http", "example.com", 80)?;
//! let space = AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::Host, b"users")
//!     .with_auth_scope("example.com")?;
//! // Registered when the user sets the password: the server keeps J(pi).
//! let stored = StoredCredentials::derive(provider(), &space, &target, "alice", "pencil")?;
//! let server = Server::new(provider(), target.clone(), ServerConfig::new(space))?;
//!
//! // 401-INIT, then req-KEX-C1.
//! let init = server.init(Reason::Initial).to_challenge()?;
//! let MutualChallenge::Init(init) = MutualChallenge::parse(&init, &limits)? else { panic!() };
//! let client = Client::new(provider(), target, "alice", "pencil")?;
//! let (kex_c1, kex) = client.key_exchange(&init.space)?;
//! let MutualCredentials::KexC1(kex_c1) =
//!     MutualCredentials::parse(&kex_c1.to_credentials()?, &limits)? else { panic!() };
//!
//! // 401-KEX-S1, then req-VFY-C and 200-VFY-S.
//! let (kex_s1, mut session) = server.key_exchange(&kex_c1, Some(&stored))?;
//! let MutualChallenge::KexS1(kex_s1) =
//!     MutualChallenge::parse(&kex_s1.to_challenge()?, &limits)? else { panic!() };
//! let mut client_session = kex.finish(&kex_s1)?;
//! let (vfy_c, pending) = client_session.request()?;
//! let MutualCredentials::VfyC(vfy_c) =
//!     MutualCredentials::parse(&vfy_c.to_credentials()?, &limits)? else { panic!() };
//! let vfy_s = server.verify(&mut session, &vfy_c)?;
//! let vfy_s = VfyS::parse(vfy_s.to_header_value()?.as_bytes(), &limits)?;
//! pending.verify(&vfy_s)?;
//! # }
//! # Ok::<(), whitetext_security::mutual::Error>(())
//! ```
//!
//! # Algorithms
//!
//! The four KAM3 algorithms of RFC 8121 §3 ([`Algorithm`]) run on the
//! provider's [`KamGroup`](crate::crypto::pake::KamGroup)s: the 2048- and
//! 4096-bit MODP groups with SHA-256 and SHA-512, and P-256 and P-521
//! with SHA-256 and SHA-512. The password-derived `pi`, the hashes `t_1`
//! and `t_2` and the verifiers `VK_c` and `VK_s` are the default functions
//! of RFC 8120 §12.2 over the provider's hashes, with PBKDF2 at 16384
//! iterations. Every received key share is checked before use (RFC 8121
//! §3.2, §3.3: the range and subgroup of a MODP element, a valid curve
//! point), and an exchange whose computed `K_s1` or `z` falls outside the
//! group is refused rather than retried (RFC 8121 §5.2). The verifiers
//! are compared in constant time, and a server sends `vks` only after
//! `vkc` checked out (RFC 8121 §5.1).
//!
//! # Host validation and TLS
//!
//! The `validation` parameter (RFC 8120 §7) binds the verifiers to the
//! connection through the value `vh`. [`Validation::Host`] uses
//! `"<scheme>://<host>:<port>"` of the [`Target`], which this module
//! checks on both sides. `tls-server-end-point` and `tls-unique` are read
//! and written, but their `vh` is channel binding data (RFC 5929) that
//! only the TLS layer can give: this phase of whitetext has no TLS, so a
//! [`Target`] carries such data only when the caller sets it with
//! [`Target::with_channel_binding`], and without it a client or server
//! refuses those methods with [`Error::ValidationUnavailable`]. The TLS
//! requirements of RFC 8120 §7 and §7.1 (`tls-server-end-point` over
//! HTTPS, server certificate verification, the `tls-unique` renegotiation
//! precautions of §7.2) are the TLS integration's to enforce, not this
//! module's; nor does it refuse `host` over HTTPS.
//!
//! # Authentication scopes
//!
//! `auth-scope` (RFC 8120 §5) is checked for its syntax (lowercase
//! single-server, single-host or wildcard-domain forms, no explicit
//! default port), and a client refuses a scope that does not cover its
//! [`Target`] with [`Error::ScopeMismatch`]. A wildcard scope that names a
//! public suffix (`*.com`), which §5 recommends refusing, is not detected:
//! that needs a public suffix list, which the caller holds. RFC 8120 is
//! inconsistent about the scope of a challenge without `auth-scope`: §4.1
//! says the single-server type, §5 the single-host type, which it calls
//! the default. The value enters the password derivation `pi`, so client
//! and server must agree. This module follows §4.1: it is the sentence
//! that defines an omitted parameter, the drafts updated it (from
//! "single-port" to "single-server") while §5's sentence stayed as in the
//! first draft, and it is the narrower scope, matching sessions kept per
//! host and port (§6). A [`Server`] always sends the parameter so that
//! the ambiguity never arises with it.
//!
//! # Usernames and passwords
//!
//! RFC 8120 §9 prepares usernames with the UsernameCasePreserved profile
//! and passwords with the OpaqueString profile of RFC 7613, which RFC
//! 8265 obsoletes without changing them. [`Client::new`] and
//! [`StoredCredentials::derive`] enforce them (the username per userpart,
//! RFC 8265 §3.1); a server hands the received username to the caller as
//! sent, which §9 allows. Parameters other than `realm` may use the RFC
//! 8187 syntax (`user*=UTF-8''…`, §3.1): it is read for the string
//! parameters (`user`, `auth-scope`, `path`), written exactly when a value
//! is not ASCII, and a parameter sent in both forms is refused.
//!
//! # Sessions and nonce numbers
//!
//! A client numbers the requests of a session from 1 and fails with
//! [`Error::NonceExhausted`] past the server's `nc-max`. A server keeps,
//! per authenticated session, the largest `nc` and a bitmap of the
//! `nc-window` numbers below it (RFC 8120 §6, §11): a repeated `nc`, one
//! at or below the window or above `nc-max` is answered with 401-STALE
//! and ends the session. The window is at most [`MAX_NC_WINDOW`] numbers
//! (512 octets of bitmap). Integers beyond `u64` are read as
//! `u64::MAX`, which §6 allows in place of truncation.
//!
//! # Limits
//!
//! [`Limits`] bounds each string parameter and token (2048 octets by
//! default) and the session identifier (64 octets); key shares and
//! verifiers must have exactly the length of their algorithm, and are
//! checked before they are decoded.
//!
//! # Not implemented
//!
//! The application channel binding values `b_1` and `b_2` of RFC 8120
//! §13, the proxy variant of §14 (`Proxy-Authenticate` and the other
//! proxy fields carry the same values; the caller picks the fields), the
//! `Authentication-Control` header of RFC 8053, and the client decision
//! rules of §10.1 about which responses to accept, which depend on the
//! request sequence the caller runs; [`ClientSession`] and [`PendingVfy`]
//! give the checks those rules rest on.

use alloc::string::String;
use core::fmt;

use crate::crypto::pake::KamGroupId;
use crate::crypto::{CryptoError, HashAlgorithm};
use crate::precis::{OpaqueString, UsernameCasePreserved};

mod client;
#[cfg(test)]
mod exchange_tests;
mod kam;
#[cfg(test)]
mod kam_tests;
mod message;
#[cfg(test)]
mod message_tests;
mod scope;
mod server;
#[cfg(test)]
mod server_tests;
mod value;
mod window;

pub use client::{Client, ClientKex, ClientSession, PendingVfy};
pub use message::{AuthRealm, Init, KexC1, KexS1, MutualChallenge, MutualCredentials, VfyC, VfyS};
pub use scope::{AuthScope, Target};
pub use server::{Server, ServerConfig, ServerSession, SessionState, StoredCredentials};
pub use value::Sid;
pub use window::MAX_NC_WINDOW;

/// The authentication scheme name.
pub const SCHEME: &str = "Mutual";

/// The iteration count of PBKDF2 in `pi` (`nIterPi`, RFC 8121 §3).
pub const ITERATIONS: u32 = 16384;

/// A KAM3 authentication algorithm (RFC 8121 §3).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// `iso-kam3-dl-2048-sha256`: the 2048-bit MODP group with SHA-256.
    IsoKam3Dl2048Sha256,
    /// `iso-kam3-dl-4096-sha512`: the 4096-bit MODP group with SHA-512.
    IsoKam3Dl4096Sha512,
    /// `iso-kam3-ec-p256-sha256`: P-256 with SHA-256.
    IsoKam3EcP256Sha256,
    /// `iso-kam3-ec-p521-sha512`: P-521 with SHA-512.
    IsoKam3EcP521Sha512,
}

impl Algorithm {
    /// The algorithms, in the order of the registry.
    pub const ALL: &'static [Self] = &[
        Self::IsoKam3Dl2048Sha256,
        Self::IsoKam3Dl4096Sha512,
        Self::IsoKam3EcP256Sha256,
        Self::IsoKam3EcP521Sha512,
    ];

    /// The token, in lowercase.
    pub const fn token(self) -> &'static str {
        match self {
            Self::IsoKam3Dl2048Sha256 => "iso-kam3-dl-2048-sha256",
            Self::IsoKam3Dl4096Sha512 => "iso-kam3-dl-4096-sha512",
            Self::IsoKam3EcP256Sha256 => "iso-kam3-ec-p256-sha256",
            Self::IsoKam3EcP521Sha512 => "iso-kam3-ec-p521-sha512",
        }
    }

    /// The algorithm of a token, compared without regard to case
    /// (RFC 8120 §3.2.1).
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|a| a.token().eq_ignore_ascii_case(token))
    }

    /// The group of the key exchange.
    pub const fn group(self) -> KamGroupId {
        match self {
            Self::IsoKam3Dl2048Sha256 => KamGroupId::Modp2048,
            Self::IsoKam3Dl4096Sha512 => KamGroupId::Modp4096,
            Self::IsoKam3EcP256Sha256 => KamGroupId::P256,
            Self::IsoKam3EcP521Sha512 => KamGroupId::P521,
        }
    }

    /// The hash function `H`.
    pub const fn hash(self) -> HashAlgorithm {
        self.group().hash()
    }

    /// Whether `kc1`, `ks1`, `vkc` and `vks` are hex-fixed-numbers (the
    /// curves) rather than base64-fixed-numbers (the MODP groups,
    /// RFC 8121 §3).
    const fn hex_numbers(self) -> bool {
        matches!(self, Self::IsoKam3EcP256Sha256 | Self::IsoKam3EcP521Sha512)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

/// A host validation method (RFC 8120 §7).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Validation {
    /// `host`: the scheme, host and port of the server.
    Host,
    /// `tls-server-end-point`: the hash of the server certificate
    /// (RFC 5929 §4.1); needs channel binding data from TLS.
    TlsServerEndPoint,
    /// `tls-unique`: the TLS Finished message (RFC 5929 §3.1); needs
    /// channel binding data from TLS.
    TlsUnique,
}

impl Validation {
    /// The token, in lowercase.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::TlsServerEndPoint => "tls-server-end-point",
            Self::TlsUnique => "tls-unique",
        }
    }

    /// The method of a token, compared without regard to case.
    pub fn from_token(token: &str) -> Option<Self> {
        [Self::Host, Self::TlsServerEndPoint, Self::TlsUnique]
            .into_iter()
            .find(|v| v.token().eq_ignore_ascii_case(token))
    }
}

impl fmt::Display for Validation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

/// The `reason` of a 401-INIT or 401-STALE (RFC 8120 §4.1).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// `initial`: the request had no credentials.
    Initial,
    /// `stale-session`: the `sid` is unknown or expired (401-STALE).
    StaleSession,
    /// `auth-failed`: authentication failed.
    AuthFailed,
    /// `reauth-needed`: the application wants a new authentication.
    ReauthNeeded,
    /// `invalid-parameters`: some parameters were not acceptable.
    InvalidParameters,
    /// `internal-error`: the server had a problem.
    InternalError,
    /// `user-unknown`: not recommended, it tells which users exist.
    UserUnknown,
    /// `invalid-credential`: not recommended either.
    InvalidCredential,
    /// `authz-failed`: authenticated, but not authorized.
    AuthzFailed,
    /// Another extensive-token, in lowercase; clients treat it as
    /// `auth-failed` or `initial`.
    Other(String),
}

impl Reason {
    const KNOWN: &'static [(&'static str, Reason)] = &[
        ("initial", Self::Initial),
        ("stale-session", Self::StaleSession),
        ("auth-failed", Self::AuthFailed),
        ("reauth-needed", Self::ReauthNeeded),
        ("invalid-parameters", Self::InvalidParameters),
        ("internal-error", Self::InternalError),
        ("user-unknown", Self::UserUnknown),
        ("invalid-credential", Self::InvalidCredential),
        ("authz-failed", Self::AuthzFailed),
    ];

    /// The token, in lowercase.
    pub fn token(&self) -> &str {
        match self {
            Self::Other(token) => token,
            known => Self::KNOWN
                .iter()
                .find(|(_, r)| r == known)
                .map_or("", |(t, _)| t),
        }
    }

    /// The reason of an extensive-token already in lowercase.
    fn from_token(token: String) -> Self {
        Self::KNOWN
            .iter()
            .find(|(t, _)| *t == token)
            .map_or(Self::Other(token), |(_, r)| r.clone())
    }
}

/// The bounds a peer's messages must stay within.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Limits {
    /// The longest string parameter (`user`, `realm`, `auth-scope`,
    /// `path`) or token, in octets as sent: 2048 by default.
    pub max_string_len: usize,
    /// The longest session identifier, in octets (twice as many hex
    /// digits): 64 by default.
    pub max_sid_len: usize,
}

impl Limits {
    /// The default limits.
    pub const DEFAULT: Self = Self {
        max_string_len: 2048,
        max_sid_len: 64,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An error of a Mutual exchange.
///
/// On a server, [`Error::reason`] names what to answer with.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The scheme is not `Mutual`.
    NotMutual,
    /// A message lacks a mandatory parameter, holds one that does not
    /// follow its syntax (RFC 8120 §3.2), or holds parameters that
    /// exclude each other (§4).
    Malformed,
    /// A parameter is longer than the [`Limits`].
    TooLong,
    /// `version` is not `1` (RFC 8120 §4).
    UnsupportedVersion,
    /// The algorithm is unknown, or the provider lacks its group or hash.
    UnsupportedAlgorithm,
    /// The validation method is unknown.
    UnsupportedValidation,
    /// The validation method needs channel binding data that the
    /// [`Target`] does not have (RFC 8120 §7).
    ValidationUnavailable,
    /// The `auth-scope` does not cover the [`Target`] (RFC 8120 §5).
    ScopeMismatch,
    /// A message names another algorithm, validation method, scope or
    /// realm than the exchange.
    RealmMismatch,
    /// A 200-VFY-S names another session than the request.
    SidMismatch,
    /// A username does not conform to the UsernameCasePreserved profile.
    InvalidUsername,
    /// A password does not conform to the OpaqueString profile.
    InvalidPassword,
    /// A key share or credential is not an element of the group, or the
    /// exchange computed the identity (RFC 8121 §3).
    InvalidElement,
    /// The client used every nonce number up to `nc-max`: a new key
    /// exchange is needed.
    NonceExhausted,
    /// The session is unknown, inactive, or the nonce number is repeated
    /// or out of the window: the server answers 401-STALE.
    StaleSession,
    /// The client's verifier is wrong, the user unknown, or the session
    /// rejected: the server answers 401-INIT with `auth-failed`.
    AuthFailed,
    /// The server's verifier is wrong: the server does not hold the
    /// user's credential, or the response was tampered with. The client
    /// must not use the response (RFC 8120 §2.2, §17.5).
    InvalidServerVerifier,
    /// A cryptographic operation failed.
    Crypto(CryptoError),
}

impl Error {
    /// The `reason` of the 401-INIT or 401-STALE a server answers a
    /// request that failed with this error (RFC 8120 §11).
    pub fn reason(&self) -> Reason {
        match self {
            Self::StaleSession => Reason::StaleSession,
            Self::AuthFailed | Self::InvalidServerVerifier => Reason::AuthFailed,
            Self::Crypto(_) => Reason::InternalError,
            _ => Reason::InvalidParameters,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotMutual => "Mutual: not the Mutual scheme",
            Self::Malformed => "Mutual: malformed message",
            Self::TooLong => "Mutual: parameter too long",
            Self::UnsupportedVersion => "Mutual: unsupported version",
            Self::UnsupportedAlgorithm => "Mutual: unsupported algorithm",
            Self::UnsupportedValidation => "Mutual: unsupported validation method",
            Self::ValidationUnavailable => "Mutual: no channel binding for the validation method",
            Self::ScopeMismatch => "Mutual: auth-scope does not cover the server",
            Self::RealmMismatch => "Mutual: message for another realm",
            Self::SidMismatch => "Mutual: message for another session",
            Self::InvalidUsername => "Mutual: invalid username",
            Self::InvalidPassword => "Mutual: invalid password",
            Self::InvalidElement => "Mutual: invalid key exchange value",
            Self::NonceExhausted => "Mutual: nonce numbers exhausted",
            Self::StaleSession => "Mutual: stale session",
            Self::AuthFailed => "Mutual: authentication failed",
            Self::InvalidServerVerifier => "Mutual: invalid server verifier",
            Self::Crypto(_) => "Mutual: cryptographic operation failed",
        })
    }
}

impl core::error::Error for Error {}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::InvalidElement => Self::InvalidElement,
            CryptoError::Unsupported => Self::UnsupportedAlgorithm,
            e => Self::Crypto(e),
        }
    }
}

/// Enforces UsernameCasePreserved on each userpart of `username`
/// (RFC 8265 §3.1: userparts separated by spaces).
fn enforce_username(username: &str) -> Result<String, Error> {
    if username.is_empty() || username.starts_with(' ') || username.ends_with(' ') {
        return Err(Error::InvalidUsername);
    }
    let mut out = String::with_capacity(username.len());
    for (i, part) in username.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if !part.is_empty() {
            let part = UsernameCasePreserved
                .enforce(part)
                .map_err(|_| Error::InvalidUsername)?;
            out.push_str(&part);
        }
    }
    Ok(out)
}

/// Enforces OpaqueString on `password` (RFC 8265 §4.2), in a buffer
/// cleared when dropped.
fn enforce_password(password: &str) -> Result<zeroize::Zeroizing<String>, Error> {
    OpaqueString
        .enforce(password)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| Error::InvalidPassword)
}
