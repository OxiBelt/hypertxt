//! The client side of a SCRAM exchange.

use alloc::format;
use alloc::string::String;
use core::fmt;

use whitetext_core::auth::Credentials;
use whitetext_core::encoding::BASE64;
use zeroize::Zeroizing;

use super::message::{self, ServerFinalMessage};
use super::{
    Error, Keys, Limits, Mechanism, ScramCredentials, auth_message, enforce_password,
    enforce_username, escape_saslname, is_printable, random_nonce, xor,
};
use crate::crypto::{CryptoProvider, HashFunction, HmacKey, Output, constant_time_eq};

/// The GS2 header of every client-first-message: no channel binding, no
/// authorization identity.
const GS2_HEADER: &str = "n,,";

/// `c=` of every client-final-message: the base64 of [`GS2_HEADER`].
const CHANNEL_BINDING: &str = "biws";

/// A SCRAM client before the server-first-message: it holds the username,
/// the normalized password and the client nonce.
///
/// `Debug` does not show the password.
pub struct Client {
    mechanism: Mechanism,
    hash: &'static dyn HashFunction,
    limits: Limits,
    password: Zeroizing<String>,
    nonce: String,
    /// `n=…,r=…`: the client-first-message-bare.
    bare: String,
}

impl Client {
    /// A client for `username` and `password`, with a random nonce from
    /// the provider.
    ///
    /// The username is enforced with UsernameCasePreserved, userpart by
    /// userpart, and the password with OpaqueString (RFC 8265); fails with
    /// [`Error::InvalidUsername`] or [`Error::InvalidPassword`] if they do
    /// not conform, and with [`Error::Crypto`] if the provider lacks the
    /// hash or its random source fails.
    pub fn new(
        provider: &CryptoProvider,
        mechanism: Mechanism,
        username: &str,
        password: &str,
    ) -> Result<Self, Error> {
        let nonce = random_nonce(provider)?;
        Self::with_nonce(provider, mechanism, username, password, &nonce)
    }

    /// A client with a given nonce, for tests and for callers with their
    /// own random source. The nonce must be unique to the exchange and
    /// unpredictable (RFC 5802 §5.1); it must be printable ASCII without
    /// `,`, or this fails with [`Error::Malformed`].
    pub fn with_nonce(
        provider: &CryptoProvider,
        mechanism: Mechanism,
        username: &str,
        password: &str,
        nonce: &str,
    ) -> Result<Self, Error> {
        if !is_printable(nonce) {
            return Err(Error::Malformed);
        }
        let hash = mechanism.hash_function(provider)?;
        let username = escape_saslname(&enforce_username(username)?);
        let password = enforce_password(password)?;
        Ok(Self {
            mechanism,
            hash,
            limits: Limits::DEFAULT,
            password,
            nonce: String::from(nonce),
            bare: format!("n={username},r={nonce}"),
        })
    }

    /// Replaces the [`Limits`] that the server's messages must stay
    /// within.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The mechanism.
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// The client-first-message, to send base64-encoded in `data`.
    pub fn client_first(&self) -> String {
        format!("{GS2_HEADER}{}", self.bare)
    }

    /// The `Authorization` credentials that start the exchange, with the
    /// `realm` of the server's challenge if there was one (RFC 7804 §5).
    pub fn credentials(&self, realm: Option<&[u8]>) -> Result<Credentials, Error> {
        ScramCredentials {
            mechanism: self.mechanism,
            realm: realm.map(<[u8]>::to_vec),
            sid: None,
            data: self.client_first().into_bytes(),
        }
        .to_credentials()
    }

    /// Takes the server-first-message (the decoded `data` of the
    /// server's challenge) and computes the client-final-message.
    ///
    /// Fails with [`Error::NonceMismatch`] unless the server's nonce
    /// starts with the client's and adds to it, with
    /// [`Error::IterationCount`] for an iteration count outside the
    /// limits, and with [`Error::Malformed`], [`Error::TooLong`] or
    /// [`Error::ExtensionsNotSupported`] for a message this module does
    /// not accept. The password is dropped either way.
    pub fn handle_server_first(self, server_first: &[u8]) -> Result<ClientFinal, Error> {
        let server_first = message::text(server_first, &self.limits)?;
        let parsed = message::parse_server_first(server_first, &self.limits)?;
        match parsed.nonce.strip_prefix(self.nonce.as_str()) {
            Some(server_part) if !server_part.is_empty() => {}
            _ => return Err(Error::NonceMismatch),
        }
        let keys = Keys::derive(self.hash, &self.password, &parsed.salt, parsed.iterations)?;
        let without_proof = format!("c={CHANNEL_BINDING},r={}", parsed.nonce);
        let auth_message = auth_message(&self.bare, server_first, &without_proof);
        let client_signature =
            HmacKey::new(self.hash, keys.stored_key.as_bytes()).sign(&auth_message);
        let proof = xor(keys.client_key.as_bytes(), client_signature.as_bytes());
        let server_signature =
            HmacKey::new(self.hash, keys.server_key.as_bytes()).sign(&auth_message);
        Ok(ClientFinal {
            mechanism: self.mechanism,
            limits: self.limits,
            message: format!("{without_proof},p={}", BASE64.encode(&proof)),
            server_signature,
        })
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("mechanism", &self.mechanism)
            .field("client_first_bare", &self.bare)
            .finish_non_exhaustive()
    }
}

/// A SCRAM client after the client-final-message: it waits for the
/// server-final-message, which proves that the server holds the user's
/// keys.
///
/// `Debug` does not show the expected server signature.
pub struct ClientFinal {
    mechanism: Mechanism,
    limits: Limits,
    message: String,
    server_signature: Output,
}

impl ClientFinal {
    /// The mechanism.
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// The client-final-message, to send base64-encoded in `data`.
    pub fn client_final(&self) -> &str {
        &self.message
    }

    /// The `Authorization` credentials with the client-final-message and
    /// the `sid` of the server's challenge (RFC 7804 §5).
    pub fn credentials(&self, sid: Option<&str>) -> Result<Credentials, Error> {
        ScramCredentials {
            mechanism: self.mechanism,
            realm: None,
            sid: sid.map(String::from),
            data: self.message.clone().into_bytes(),
        }
        .to_credentials()
    }

    /// Checks the server-final-message (the decoded `data` of
    /// `Authentication-Info`): its ServerSignature, compared in constant
    /// time. On failure the client must consider the exchange
    /// unsuccessful (RFC 7804 §5), whatever the status of the response.
    ///
    /// Fails with [`Error::InvalidServerSignature`] for a wrong signature
    /// and with [`Error::ServerError`] when the server reports an error.
    pub fn verify_server_final(&self, server_final: &[u8]) -> Result<(), Error> {
        let server_final = message::text(server_final, &self.limits)?;
        match message::parse_server_final(server_final)? {
            ServerFinalMessage::Verifier(signature) => {
                if constant_time_eq(&signature, self.server_signature.as_bytes()) {
                    Ok(())
                } else {
                    Err(Error::InvalidServerSignature)
                }
            }
            ServerFinalMessage::Error(value) => Err(Error::ServerError(value)),
        }
    }
}

impl fmt::Debug for ClientFinal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientFinal")
            .field("mechanism", &self.mechanism)
            .finish_non_exhaustive()
    }
}
