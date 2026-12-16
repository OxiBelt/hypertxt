//! The server side of a SCRAM exchange.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::HeaderValue;
use whitetext_core::auth::Challenge;
use whitetext_core::encoding::{BASE64, BASE64URL_NOPAD};
use whitetext_core::field::is_token;

use super::message;
use super::{
    Error, Keys, Limits, Mechanism, ScramChallenge, ScramCredentials, ScramInfo, auth_message,
    enforce_password, enforce_username, is_printable, random_nonce, xor,
};
use crate::crypto::{
    CryptoError, CryptoProvider, HashFunction, HmacKey, MAX_HASH_LEN, Output, constant_time_eq,
};

/// The length of a salt that [`StoredCredentials::generate`] draws, in
/// octets.
pub const SALT_LEN: usize = 16;

/// The shortest server secret that [`StoredCredentials::fake`] accepts,
/// in octets.
pub const MIN_SECRET_LEN: usize = 32;

/// The number of random octets of a session identifier.
const SID_LEN: usize = 12;

/// The authentication information of a user for one mechanism (RFC 7804
/// §2.1): salt, iteration count, StoredKey and ServerKey. It is what a
/// server stores instead of the password.
///
/// `Debug` shows the mechanism, the salt length and the iteration count
/// only; the keys are cleared when dropped.
#[derive(Clone)]
pub struct StoredCredentials {
    mechanism: Mechanism,
    salt: Vec<u8>,
    iterations: u32,
    stored_key: Output,
    server_key: Output,
}

impl StoredCredentials {
    /// Derives the credentials from a password (RFC 5802 §3), which is
    /// enforced with OpaqueString first (RFC 7804 §2.2).
    ///
    /// The salt should be random and unique to the user (RFC 7804 §8), as
    /// [`StoredCredentials::generate`] draws it. Fails with
    /// [`Error::Malformed`] for an empty salt, with
    /// [`Error::IterationCount`] for a count of 0, and with
    /// [`Error::InvalidPassword`] for a password that does not conform.
    /// The work grows with `iterations`; clients refuse counts below their
    /// [`Limits::min_iterations`] (4096 by default).
    pub fn derive(
        provider: &CryptoProvider,
        mechanism: Mechanism,
        password: &str,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Self, Error> {
        if salt.is_empty() {
            return Err(Error::Malformed);
        }
        if iterations == 0 {
            return Err(Error::IterationCount);
        }
        let hash = mechanism.hash_function(provider)?;
        let password = enforce_password(password)?;
        let keys = Keys::derive(hash, &password, salt, iterations)?;
        Ok(Self {
            mechanism,
            salt: salt.to_vec(),
            iterations,
            stored_key: keys.stored_key,
            server_key: keys.server_key,
        })
    }

    /// Derives the credentials from a password with a random salt of
    /// [`SALT_LEN`] octets from the provider.
    pub fn generate(
        provider: &CryptoProvider,
        mechanism: Mechanism,
        password: &str,
        iterations: u32,
    ) -> Result<Self, Error> {
        let mut salt = [0u8; SALT_LEN];
        provider.random.fill(&mut salt)?;
        Self::derive(provider, mechanism, password, &salt, iterations)
    }

    /// Made-up credentials for `username`, a user the server does not
    /// know, so that it answers the client-first-message as for a known
    /// user and fails only at the proof, without telling which users
    /// exist (see the module's Security section).
    ///
    /// The salt is the first [`SALT_LEN`] octets of an HMAC, under the
    /// mechanism's hash and keyed with `secret`, of the mechanism's name
    /// and the username: the same for every exchange of the name, as a
    /// real user's salt is, and unpredictable without the secret. The
    /// keys are random from the provider, so no proof verifies against
    /// them. Fakes pass for real credentials only if those have salts of
    /// [`SALT_LEN`] octets (as [`generate`](Self::generate) draws them)
    /// and `iterations` as their iteration count.
    ///
    /// `secret` is the server's: at least [`MIN_SECRET_LEN`] octets of
    /// secret randomness, kept across restarts (a new secret changes the
    /// salt of every unknown name). Fails with [`Error::Crypto`]
    /// ([`CryptoError::InvalidKey`]) for a shorter secret, with
    /// [`Error::IterationCount`] for a count of 0, and with
    /// [`Error::Crypto`] if the provider lacks the hash or its random
    /// source fails.
    ///
    /// ```
    /// # #[cfg(feature = "rustcrypto")] {
    /// use whitetext_security::crypto::rustcrypto::provider;
    /// use whitetext_security::scram::{Mechanism, SALT_LEN, StoredCredentials};
    ///
    /// let secret = [0x42; 32];
    /// let mechanism = Mechanism::ScramSha256;
    /// let fake = StoredCredentials::fake(provider(), mechanism, &secret, "eve", 4096)?;
    /// let again = StoredCredentials::fake(provider(), mechanism, &secret, "eve", 4096)?;
    /// assert_eq!(fake.salt().len(), SALT_LEN);
    /// assert_eq!(fake.salt(), again.salt());
    /// assert_ne!(fake.stored_key(), again.stored_key());
    /// # }
    /// # Ok::<(), whitetext_security::scram::Error>(())
    /// ```
    pub fn fake(
        provider: &CryptoProvider,
        mechanism: Mechanism,
        secret: &[u8],
        username: &str,
        iterations: u32,
    ) -> Result<Self, Error> {
        if secret.len() < MIN_SECRET_LEN {
            return Err(Error::Crypto(CryptoError::InvalidKey));
        }
        if iterations == 0 {
            return Err(Error::IterationCount);
        }
        let hash = mechanism.hash_function(provider)?;
        let mac = HmacKey::new(hash, secret).sign(&[
            mechanism.scheme().as_bytes(),
            b"\0",
            username.as_bytes(),
        ]);
        let salt = mac
            .as_bytes()
            .get(..SALT_LEN)
            .ok_or(CryptoError::InvalidLength)?;
        let len = hash.algorithm().output_len();
        let mut buf = zeroize::Zeroizing::new([0u8; 2 * MAX_HASH_LEN]);
        let keys = buf.get_mut(..2 * len).ok_or(CryptoError::InvalidLength)?;
        provider.random.fill(keys)?;
        let (stored_key, server_key) = keys.split_at(len);
        Self::from_parts(mechanism, salt, iterations, stored_key, server_key)
    }

    /// Credentials from their stored parts. Fails with
    /// [`Error::Malformed`] for an empty salt, with
    /// [`Error::IterationCount`] for a count of 0, and with
    /// [`Error::Crypto`] ([`CryptoError::InvalidKey`]) unless both keys
    /// have the length of the mechanism's hash.
    pub fn from_parts(
        mechanism: Mechanism,
        salt: &[u8],
        iterations: u32,
        stored_key: &[u8],
        server_key: &[u8],
    ) -> Result<Self, Error> {
        if salt.is_empty() {
            return Err(Error::Malformed);
        }
        if iterations == 0 {
            return Err(Error::IterationCount);
        }
        let len = mechanism.hash().output_len();
        if stored_key.len() != len || server_key.len() != len {
            return Err(Error::Crypto(CryptoError::InvalidKey));
        }
        Ok(Self {
            mechanism,
            salt: salt.to_vec(),
            iterations,
            stored_key: Output::new(stored_key),
            server_key: Output::new(server_key),
        })
    }

    /// The mechanism.
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// The salt.
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// The iteration count.
    pub fn iterations(&self) -> u32 {
        self.iterations
    }

    /// StoredKey := H(ClientKey).
    pub fn stored_key(&self) -> &[u8] {
        self.stored_key.as_bytes()
    }

    /// ServerKey := HMAC(SaltedPassword, "Server Key").
    pub fn server_key(&self) -> &[u8] {
        self.server_key.as_bytes()
    }
}

impl fmt::Debug for StoredCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredentials")
            .field("mechanism", &self.mechanism)
            .field("salt_len", &self.salt.len())
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

/// A client-first-message, as the server reads it: the username to look
/// up.
#[derive(Clone, Debug)]
pub struct ClientFirst {
    mechanism: Mechanism,
    limits: Limits,
    gs2_header: String,
    bare: String,
    username: String,
    authzid: Option<String>,
    nonce: String,
}

impl ClientFirst {
    /// Parses a client-first-message (the decoded `data` of the client's
    /// first `Authorization`) for `mechanism`.
    ///
    /// Fails with [`Error::ChannelBindingNotSupported`] when the client
    /// requires channel binding (`p=`), with [`Error::InvalidUsername`]
    /// for a username that is not a `saslname` or does not conform to
    /// UsernameCasePreserved, and with [`Error::Malformed`],
    /// [`Error::TooLong`] or [`Error::ExtensionsNotSupported`] for a
    /// message this module does not accept.
    pub fn parse(mechanism: Mechanism, data: &[u8], limits: &Limits) -> Result<Self, Error> {
        let text = message::text(data, limits)?;
        let parsed = message::parse_client_first(text)?;
        let username = enforce_username(&parsed.username)?;
        Ok(Self {
            mechanism,
            limits: *limits,
            gs2_header: String::from(parsed.gs2_header),
            bare: String::from(parsed.bare),
            username,
            authzid: parsed.authzid,
            nonce: String::from(parsed.nonce),
        })
    }

    /// The mechanism.
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// The username, unescaped and enforced with UsernameCasePreserved:
    /// the name to look the credentials up by (after case mapping, if the
    /// server's usernames are case-insensitive).
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The authorization identity (`a=`), unescaped, if the client sent
    /// one. The server must check that the user may act as it, or fail
    /// (RFC 5802 §5.1).
    pub fn authzid(&self) -> Option<&str> {
        self.authzid.as_deref()
    }
}

/// A SCRAM server after the server-first-message: the state to keep under
/// [`ServerFirst::sid`] until the client-final-message.
///
/// `Debug` does not show the keys, which are cleared when dropped.
pub struct ServerFirst {
    mechanism: Mechanism,
    hash: &'static dyn HashFunction,
    limits: Limits,
    sid: String,
    gs2_header: String,
    client_first_bare: String,
    server_first: String,
    nonce: String,
    stored_key: Output,
    server_key: Output,
}

impl ServerFirst {
    /// Answers `client_first` with the user's `credentials`: a random
    /// server nonce and session identifier from the provider.
    ///
    /// Fails with [`Error::UnsupportedMechanism`] when the credentials are
    /// for another mechanism than the message.
    pub fn new(
        provider: &CryptoProvider,
        client_first: &ClientFirst,
        credentials: &StoredCredentials,
    ) -> Result<Self, Error> {
        let nonce = random_nonce(provider)?;
        let mut sid = [0u8; SID_LEN];
        provider.random.fill(&mut sid)?;
        let sid = BASE64URL_NOPAD.encode(&sid);
        Self::with_nonce(provider, client_first, credentials, &nonce, &sid)
    }

    /// Answers with a given server nonce and session identifier, for tests
    /// and for callers with their own random source. The nonce must be
    /// unique and unpredictable, printable ASCII without `,`, and the
    /// identifier a token, or this fails with [`Error::Malformed`].
    pub fn with_nonce(
        provider: &CryptoProvider,
        client_first: &ClientFirst,
        credentials: &StoredCredentials,
        server_nonce: &str,
        sid: &str,
    ) -> Result<Self, Error> {
        if !is_printable(server_nonce) || !is_token(sid.as_bytes()) {
            return Err(Error::Malformed);
        }
        if credentials.mechanism != client_first.mechanism {
            return Err(Error::UnsupportedMechanism);
        }
        let hash = client_first.mechanism.hash_function(provider)?;
        let nonce = format!("{}{server_nonce}", client_first.nonce);
        let server_first = format!(
            "r={nonce},s={},i={}",
            BASE64.encode(&credentials.salt),
            credentials.iterations
        );
        Ok(Self {
            mechanism: client_first.mechanism,
            hash,
            limits: client_first.limits,
            sid: String::from(sid),
            gs2_header: client_first.gs2_header.clone(),
            client_first_bare: client_first.bare.clone(),
            server_first,
            nonce,
            stored_key: credentials.stored_key.clone(),
            server_key: credentials.server_key.clone(),
        })
    }

    /// The mechanism.
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// The session identifier (`sid`).
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// The server-first-message, to send base64-encoded in `data`.
    pub fn server_first(&self) -> &str {
        &self.server_first
    }

    /// The `WWW-Authenticate` challenge of the `401` response, with `sid`
    /// and `data` (RFC 7804 §5).
    pub fn challenge(&self) -> Result<Challenge, Error> {
        ScramChallenge {
            sid: Some(self.sid.clone()),
            data: Some(self.server_first.clone().into_bytes()),
            ..ScramChallenge::new(self.mechanism)
        }
        .to_challenge()
    }

    /// Checks that the client's second `Authorization`, read with
    /// [`ScramCredentials::parse`], belongs to this session: its mechanism
    /// and `sid` must be this session's, or this fails with
    /// [`Error::SessionMismatch`]. It borrows the state, so a mismatch
    /// does not spend the session: a server checks this before
    /// [`verify_credentials`](Self::verify_credentials), which consumes
    /// the state whatever the outcome, and keeps the session for its
    /// client when it fails.
    pub fn check_session(&self, credentials: &ScramCredentials) -> Result<(), Error> {
        if credentials.mechanism != self.mechanism
            || credentials.sid.as_deref() != Some(self.sid.as_str())
        {
            return Err(Error::SessionMismatch);
        }
        Ok(())
    }

    /// Verifies the client's second `Authorization`, read with
    /// [`ScramCredentials::parse`]: its mechanism and `sid` must be this
    /// session's ([`check_session`](Self::check_session)), or this fails
    /// with [`Error::SessionMismatch`]; then its `data` is the
    /// client-final-message, as for
    /// [`verify_client_final`](Self::verify_client_final). Consumes the
    /// state, a session mismatch included: a session gets one attempt.
    /// Call [`check_session`](Self::check_session) first to keep the
    /// session when the credentials are not its own.
    pub fn verify_credentials(self, credentials: &ScramCredentials) -> Result<ServerFinal, Error> {
        self.check_session(credentials)?;
        self.verify_client_final(&credentials.data)
    }

    /// Verifies the client-final-message (the decoded `data` of the
    /// client's second `Authorization`), consuming the state: a session
    /// gets one attempt. The caller has matched the credentials'
    /// mechanism and `sid` to this session, or uses
    /// [`verify_credentials`](Self::verify_credentials), which does.
    ///
    /// Fails with [`Error::ChannelBindingMismatch`] when `c=` is not the
    /// GS2 header of the first message, with [`Error::NonceMismatch`] when
    /// the nonce is not this exchange's, with [`Error::InvalidProof`] when
    /// the proof does not verify (compared in constant time), and with
    /// [`Error::Malformed`], [`Error::TooLong`] or
    /// [`Error::ExtensionsNotSupported`] for a message this module does
    /// not accept.
    pub fn verify_client_final(self, client_final: &[u8]) -> Result<ServerFinal, Error> {
        let text = message::text(client_final, &self.limits)?;
        let parsed = message::parse_client_final(text)?;
        if parsed.channel_binding != self.gs2_header.as_bytes() {
            return Err(Error::ChannelBindingMismatch);
        }
        if parsed.nonce != self.nonce {
            return Err(Error::NonceMismatch);
        }
        if parsed.proof.len() != self.hash.algorithm().output_len() {
            return Err(Error::InvalidProof);
        }
        let auth_message = auth_message(
            &self.client_first_bare,
            &self.server_first,
            parsed.without_proof,
        );
        let client_signature =
            HmacKey::new(self.hash, self.stored_key.as_bytes()).sign(&auth_message);
        let client_key = xor(&parsed.proof, client_signature.as_bytes());
        let stored_key = self.hash.hash(&client_key);
        if !constant_time_eq(stored_key.as_bytes(), self.stored_key.as_bytes()) {
            return Err(Error::InvalidProof);
        }
        let server_signature =
            HmacKey::new(self.hash, self.server_key.as_bytes()).sign(&auth_message);
        Ok(ServerFinal {
            mechanism: self.mechanism,
            sid: self.sid,
            message: format!("v={}", BASE64.encode(server_signature.as_bytes())),
        })
    }
}

impl fmt::Debug for ServerFirst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerFirst")
            .field("mechanism", &self.mechanism)
            .field("sid", &self.sid)
            .field("server_first", &self.server_first)
            .finish_non_exhaustive()
    }
}

/// A completed SCRAM exchange on the server: the client is authenticated,
/// and the server-final-message lets it authenticate the server.
#[derive(Clone, Debug)]
pub struct ServerFinal {
    mechanism: Mechanism,
    sid: String,
    message: String,
}

impl ServerFinal {
    /// The mechanism.
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// The session identifier.
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// The server-final-message, to send base64-encoded in `data`.
    pub fn server_final(&self) -> &str {
        &self.message
    }

    /// The `Authentication-Info` value of the response, with `sid` and
    /// `data` (RFC 7804 §5); it can also be sent in a trailer section (RFC
    /// 7804 §6).
    pub fn authentication_info(&self) -> Result<HeaderValue, Error> {
        ScramInfo {
            sid: Some(self.sid.clone()),
            data: self.message.clone().into_bytes(),
        }
        .to_header_value()
    }
}
