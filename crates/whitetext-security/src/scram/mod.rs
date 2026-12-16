//! SCRAM authentication for HTTP (RFC 7804), over the SCRAM messages of
//! RFC 5802 with the SHA-256 mechanism of RFC 7677.
//!
//! SCRAM is a challenge-response scheme: the server stores, per user, a
//! salt, an iteration count and two keys derived from the password, and
//! the client proves that it knows the password without sending it; the
//! server proves in turn that it holds the keys. An exchange takes two
//! round trips (RFC 7804 §5):
//!
//! 1. the client sends `Authorization: SCRAM-SHA-256 data=…` with the
//!    client-first-message (a username and a nonce), optionally with the
//!    `realm` of an earlier challenge;
//! 2. the server answers `401` with `WWW-Authenticate: SCRAM-SHA-256
//!    sid=…, data=…`: a session identifier and the server-first-message
//!    (the combined nonce, the salt and the iteration count);
//! 3. the client sends the `sid` and the client-final-message, with the
//!    proof;
//! 4. the server checks the proof and answers with `Authentication-Info:
//!    sid=…, data=…`, the server-final-message, whose signature the client
//!    checks.
//!
//! The `data` attribute holds each message in base64. This module keeps
//! both state machines and leaves the transport, the session table and
//! the credential store to the caller:
//!
//! - client: [`Client`] builds the first message, takes the
//!   server-first-message and becomes a [`ClientFinal`], which checks the
//!   server-final-message;
//! - server: [`ClientFirst`] reads the first message and names the user,
//!   whose [`StoredCredentials`] the caller looks up; [`ServerFirst`] is the
//!   state to keep under the `sid` until the client-final-message, which it
//!   verifies into a [`ServerFinal`]. Verifying spends the session, so a
//!   server first checks with [`ServerFirst::check_session`], which
//!   borrows it, that the credentials are the session's;
//! - fields: [`ScramChallenge`], [`ScramCredentials`] and [`ScramInfo`]
//!   read and write the `WWW-Authenticate`, `Authorization` and
//!   `Authentication-Info` parameters (`realm`, `sid`, `data`, `sr`,
//!   `ttl`, `stale`).
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::scram::{
//!     Client, ClientFirst, Limits, Mechanism, ServerFirst, StoredCredentials,
//! };
//!
//! let mechanism = Mechanism::ScramSha256;
//! let limits = Limits::default();
//! // Stored when the user sets the password.
//! let stored = StoredCredentials::derive(
//!     provider(), mechanism, "pencil", b"a random salt", 4096,
//! )?;
//!
//! let client = Client::new(provider(), mechanism, "user", "pencil")?;
//! let first = ClientFirst::parse(mechanism, client.client_first().as_bytes(), &limits)?;
//! assert_eq!(first.username(), "user");
//! let server = ServerFirst::new(provider(), &first, &stored)?;
//! let client = client.handle_server_first(server.server_first().as_bytes())?;
//! let done = server.verify_client_final(client.client_final().as_bytes())?;
//! client.verify_server_final(done.server_final().as_bytes())?;
//! # }
//! # Ok::<(), whitetext_security::scram::Error>(())
//! ```
//!
//! # Mechanisms
//!
//! [`Mechanism::ScramSha256`], which RFC 7804 §4 requires, and
//! [`Mechanism::ScramSha1`], which RFC 7804 registers only for
//! compatibility with the credential stores of RFC 5802 deployments
//! (IMAP, XMPP) and does not recommend for new ones (§8): a legacy
//! mechanism, to offer after SCRAM-SHA-256 if at all. The `-PLUS`
//! mechanisms of RFC 5802 §4 need channel binding and are not offered.
//!
//! # Channel binding
//!
//! HTTP SCRAM has no channel binding (RFC 7804 §5), and this phase of
//! whitetext has no TLS to bind to. The client always sends the GS2 header
//! `n,,` (no channel binding support, no authorization identity). The
//! server refuses a `p=` flag (the client requires channel binding) with
//! [`Error::ChannelBindingNotSupported`], and any other flag, `y`
//! included, as [`Error::Malformed`]: RFC 7804 §5 says that the header
//! always starts with `n` and that authentication MUST fail otherwise.
//! RFC 5802 §5 and §6 let a client that supports channel binding but
//! thinks that the server does not send `y`; where the two disagree, the
//! newer RFC 7804 is followed.
//!
//! # Usernames and passwords
//!
//! RFC 7804 §2.2 prepares the password with the OpaqueString profile of
//! RFC 7613, which RFC 8265 obsoletes without changing it. The username
//! of RFC 5802 §5.1 was prepared with SASLprep (RFC 4013), which RFC 8265
//! replaces with the username profiles (RFC 8265 §2, §3.2): this module
//! enforces [`UsernameCasePreserved`](crate::precis::UsernameCasePreserved)
//! on each userpart of a `username` (RFC 8265 §3.1: userparts separated
//! by one or more spaces, none leading or trailing), on the client before
//! sending and on the server before handing the name to the caller. The
//! rule is the one `Basic` and `Digest` apply, without their refusal of
//! `:`. Case mapping is left to the last
//! moment, as RFC 8265 §3.2 recommends: a server that treats usernames
//! without regard to case applies
//! [`UsernameCaseMapped`](crate::precis::UsernameCaseMapped) when it looks
//! the name up. The hash calculations use the username as received (RFC
//! 5802 §5.1). `,` and `=` travel as `=2C` and `=3D`.
//!
//! An authorization identity (`a=`) from a client is kept as received in
//! [`ClientFirst::authzid`]: the caller authorizes it or fails (RFC 5802
//! §5.1), and no PRECIS profile applies to it (RFC 8265 §3.2).
//!
//! # Limits
//!
//! [`Limits`] bounds what a peer can make this module do: the iteration
//! count a server may ask of a client (at least 4096 by default, the
//! minimum of RFC 5802 §5.1 and RFC 7677 §4, and at most 1,000,000 by
//! default, against the denial of service of RFC 7804 §8: each iteration
//! costs two HMAC computations), and the size of a decoded message (4096
//! octets by default), which also bounds the salt, the nonces and the
//! names. Messages are checked against the limit before they are
//! decoded or parsed.
//!
//! # Not implemented
//!
//! The one round-trip reauthentication of RFC 7804 §5.1 (the `sr`
//! server nonce part, `ttl`, `stale` and the nonce count) is optional for
//! servers: [`ScramChallenge`] reads and writes its parameters, but no
//! state machine uses them. Mandatory extensions (`m=`, RFC 5802 §5.1)
//! fail with [`Error::ExtensionsNotSupported`]; optional extension
//! attributes are ignored.
//!
//! # Security
//!
//! Without TLS, an eavesdropper on an exchange can mount an offline
//! dictionary attack on the password (RFC 7804 §8). The proofs and
//! signatures are compared in constant time; the derived keys are cleared
//! when dropped and never shown by `Debug`. To avoid telling which users
//! exist, a server should answer an unknown username as it answers a known
//! one, with made-up credentials (a salt derived from the name and a
//! server secret, random keys), and fail at the proof:
//! [`StoredCredentials::fake`] makes them.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::{
    CryptoError, CryptoProvider, HashAlgorithm, HashFunction, HmacKey, MAX_HASH_LEN, Output,
    pbkdf2_hmac,
};
use crate::userpass;

mod client;
#[cfg(test)]
mod exchange_tests;
mod http;
mod message;
mod server;
#[cfg(test)]
mod tests;

pub use client::{Client, ClientFinal};
pub use http::{ScramChallenge, ScramCredentials, ScramInfo};
pub use server::{
    ClientFirst, MIN_SECRET_LEN, SALT_LEN, ServerFinal, ServerFirst, StoredCredentials,
};

/// The number of random octets of a nonce: 24, written as 32 base64
/// characters.
const NONCE_LEN: usize = 24;

/// A SCRAM mechanism: an HTTP authentication scheme (RFC 7804 §4).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mechanism {
    /// `SCRAM-SHA-256` (RFC 7677), which every implementation must
    /// support (RFC 7804 §4).
    ScramSha256,
    /// `SCRAM-SHA-1` (RFC 5802): legacy, registered for existing
    /// credential stores and not recommended for new deployments (RFC 7804
    /// §5, §8).
    ScramSha1,
}

impl Mechanism {
    /// The mechanisms, strongest first.
    pub const ALL: &'static [Self] = &[Self::ScramSha256, Self::ScramSha1];

    /// The authentication scheme name.
    pub const fn scheme(self) -> &'static str {
        match self {
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha1 => "SCRAM-SHA-1",
        }
    }

    /// The mechanism of a scheme name, compared without regard to case
    /// (RFC 9110 §11.1); `None` for another scheme.
    pub fn from_scheme(scheme: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|m| m.scheme().eq_ignore_ascii_case(scheme))
    }

    /// The hash function of the mechanism.
    pub const fn hash(self) -> HashAlgorithm {
        match self {
            Self::ScramSha256 => HashAlgorithm::Sha256,
            Self::ScramSha1 => HashAlgorithm::Sha1,
        }
    }

    fn hash_function(self, provider: &CryptoProvider) -> Result<&'static dyn HashFunction, Error> {
        provider.hash(self.hash()).map_err(Error::Crypto)
    }
}

impl fmt::Display for Mechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.scheme())
    }
}

/// The bounds a peer's messages must stay within.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Limits {
    /// The smallest iteration count a client accepts from a server:
    /// 4096 by default (RFC 5802 §5.1, RFC 7677 §4).
    pub min_iterations: u32,
    /// The largest iteration count a client accepts from a server, which
    /// bounds the work a server can make it do (RFC 7804 §8): 1,000,000
    /// by default.
    pub max_iterations: u32,
    /// The largest decoded message, in octets, either side accepts: 4096
    /// by default. The base64 `data` attribute is checked against its
    /// encoded length before decoding.
    pub max_message_len: usize,
}

impl Limits {
    /// The default limits.
    pub const DEFAULT: Self = Self {
        min_iterations: 4096,
        max_iterations: 1_000_000,
        max_message_len: 4096,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An error of a SCRAM exchange.
///
/// On the server, [`Error::server_error_value`] names the
/// `server-error-value` of RFC 5802 §7 for the failure.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum Error {
    /// A message or a parameter does not follow its syntax, or a base64
    /// value is not canonical.
    Malformed,
    /// A message is longer than [`Limits::max_message_len`].
    TooLong,
    /// A message holds a mandatory extension (`m=`), which this version of
    /// SCRAM does not know (RFC 5802 §5.1).
    ExtensionsNotSupported,
    /// The client requires channel binding (`p=`), which HTTP SCRAM does
    /// not have (RFC 7804 §5).
    ChannelBindingNotSupported,
    /// The `c=` attribute is not the GS2 header of the first message.
    ChannelBindingMismatch,
    /// A username is not a valid `saslname` or does not conform to the
    /// username profile.
    InvalidUsername,
    /// A password does not conform to the OpaqueString profile.
    InvalidPassword,
    /// A nonce does not continue the client's nonce, or is not the
    /// server's.
    NonceMismatch,
    /// The iteration count is outside [`Limits`].
    IterationCount,
    /// The client's proof does not verify.
    InvalidProof,
    /// The server's signature does not verify: the server does not hold
    /// the user's keys.
    InvalidServerSignature,
    /// The server-final-message reports an error (`e=`, RFC 5802 §7).
    /// Unknown values mean `other-error`.
    ServerError(String),
    /// The scheme is not a SCRAM mechanism of this module.
    UnsupportedMechanism,
    /// Credentials of another mechanism or `sid` than the session they
    /// are checked against, or without `sid`.
    SessionMismatch,
    /// A cryptographic operation failed, or the provider lacks the hash.
    Crypto(CryptoError),
}

impl Error {
    /// The `server-error-value` of RFC 5802 §7 that a server can send for
    /// this failure in a server-final-message (`e=`). Errors that only a
    /// client meets give `other-error`.
    pub fn server_error_value(&self) -> &'static str {
        match self {
            Self::Malformed | Self::TooLong => "invalid-encoding",
            Self::ExtensionsNotSupported => "extensions-not-supported",
            Self::ChannelBindingNotSupported => "channel-binding-not-supported",
            Self::ChannelBindingMismatch => "channel-bindings-dont-match",
            Self::InvalidUsername => "invalid-username-encoding",
            Self::InvalidProof => "invalid-proof",
            Self::Crypto(_) => "no-resources",
            _ => "other-error",
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("Malformed"),
            Self::TooLong => f.write_str("TooLong"),
            Self::ExtensionsNotSupported => f.write_str("ExtensionsNotSupported"),
            Self::ChannelBindingNotSupported => f.write_str("ChannelBindingNotSupported"),
            Self::ChannelBindingMismatch => f.write_str("ChannelBindingMismatch"),
            Self::InvalidUsername => f.write_str("InvalidUsername"),
            Self::InvalidPassword => f.write_str("InvalidPassword"),
            Self::NonceMismatch => f.write_str("NonceMismatch"),
            Self::IterationCount => f.write_str("IterationCount"),
            Self::InvalidProof => f.write_str("InvalidProof"),
            Self::InvalidServerSignature => f.write_str("InvalidServerSignature"),
            Self::ServerError(value) => f.debug_tuple("ServerError").field(value).finish(),
            Self::UnsupportedMechanism => f.write_str("UnsupportedMechanism"),
            Self::SessionMismatch => f.write_str("SessionMismatch"),
            Self::Crypto(e) => f.debug_tuple("Crypto").field(e).finish(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("SCRAM: malformed message"),
            Self::TooLong => f.write_str("SCRAM: message too long"),
            Self::ExtensionsNotSupported => f.write_str("SCRAM: mandatory extension not supported"),
            Self::ChannelBindingNotSupported => f.write_str("SCRAM: channel binding not supported"),
            Self::ChannelBindingMismatch => f.write_str("SCRAM: channel binding data mismatch"),
            Self::InvalidUsername => f.write_str("SCRAM: invalid username"),
            Self::InvalidPassword => f.write_str("SCRAM: invalid password"),
            Self::NonceMismatch => f.write_str("SCRAM: nonce mismatch"),
            Self::IterationCount => f.write_str("SCRAM: iteration count out of bounds"),
            Self::InvalidProof => f.write_str("SCRAM: invalid client proof"),
            Self::InvalidServerSignature => f.write_str("SCRAM: invalid server signature"),
            Self::ServerError(value) => {
                write!(f, "SCRAM: server error {}", value.escape_debug())
            }
            Self::UnsupportedMechanism => f.write_str("SCRAM: unsupported mechanism"),
            Self::SessionMismatch => f.write_str("SCRAM: credentials of another session"),
            Self::Crypto(e) => write!(f, "SCRAM: {e}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// Writes `name` as a `saslname` (RFC 5802 §5.1, §7): `,` as `=2C` and
/// `=` as `=3D`.
fn escape_saslname(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            ',' => out.push_str("=2C"),
            '=' => out.push_str("=3D"),
            c => out.push(c),
        }
    }
    out
}

/// Reads a `saslname` (RFC 5802 §7): at least one character, no NUL, and
/// `=` only in `=2C` and `=3D`, which stand for `,` and `=`.
fn unescape_saslname(name: &str) -> Result<String, Error> {
    if name.is_empty() || name.contains('\0') {
        return Err(Error::InvalidUsername);
    }
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(i) = rest.find('=') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("=2C") {
            out.push(',');
        } else if tail.starts_with("=3D") {
            out.push('=');
        } else {
            return Err(Error::InvalidUsername);
        }
        rest = &tail[3..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Enforces UsernameCasePreserved on each userpart of `username`
/// (RFC 8265 §3.1: userparts separated by one or more spaces, none
/// leading or trailing), as `Basic` and `Digest` do but with `:` allowed.
fn enforce_username(username: &str) -> Result<String, Error> {
    userpass::enforce_userparts(username).map_err(|_| Error::InvalidUsername)
}

/// Enforces OpaqueString on `password` (RFC 7804 §2.2, RFC 8265 §4.2), in
/// a buffer cleared when dropped.
fn enforce_password(password: &str) -> Result<zeroize::Zeroizing<String>, Error> {
    userpass::enforce_password(password).map_err(|_| Error::InvalidPassword)
}

/// Whether `s` is a nonce: one or more printable ASCII characters other
/// than `,` (RFC 5802 §7).
fn is_printable(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, 0x21..=0x2b | 0x2d..=0x7e))
}

/// A random nonce from the provider, in base64.
fn random_nonce(provider: &CryptoProvider) -> Result<String, Error> {
    let mut bytes = [0u8; NONCE_LEN];
    provider.random.fill(&mut bytes)?;
    Ok(whitetext_core::encoding::BASE64.encode(&bytes))
}

/// The keys derived from a password (RFC 5802 §3).
struct Keys {
    client_key: Output,
    stored_key: Output,
    server_key: Output,
}

impl Keys {
    /// SaltedPassword := Hi(Normalize(password), salt, i), then the client,
    /// stored and server keys. `password` is already normalized.
    fn derive(
        hash: &dyn HashFunction,
        password: &str,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Self, Error> {
        let len = hash.algorithm().output_len();
        let mut buf = zeroize::Zeroizing::new([0u8; MAX_HASH_LEN]);
        let salted = buf.get_mut(..len).ok_or(CryptoError::InvalidLength)?;
        pbkdf2_hmac(hash, password.as_bytes(), salt, iterations, salted)?;
        let key = HmacKey::new(hash, salted);
        let client_key = key.sign(&[b"Client Key"]);
        let stored_key = hash.hash(client_key.as_bytes());
        let server_key = key.sign(&[b"Server Key"]);
        Ok(Self {
            client_key,
            stored_key,
            server_key,
        })
    }
}

/// AuthMessage := client-first-message-bare + "," + server-first-message +
/// "," + client-final-message-without-proof (RFC 5802 §3).
fn auth_message<'a>(
    client_first_bare: &'a str,
    server_first: &'a str,
    client_final_without_proof: &'a str,
) -> [&'a [u8]; 5] {
    [
        client_first_bare.as_bytes(),
        b",",
        server_first.as_bytes(),
        b",",
        client_final_without_proof.as_bytes(),
    ]
}

/// `a XOR b`, over the shorter of the two.
fn xor(a: &[u8], b: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    zeroize::Zeroizing::new(a.iter().zip(b).map(|(x, y)| x ^ y).collect())
}
