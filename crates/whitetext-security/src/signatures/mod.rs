//! HTTP Message Signatures (RFC 9421): `Signature-Input`, `Signature` and
//! `Accept-Signature`.
//!
//! A signature covers chosen components of a message: derived components
//! (`@method`, `@authority`, `@path`, `@status`...) and fields, each named
//! by a [`ComponentId`]. Their canonical values, one per line, and the
//! signature parameters ([`SignatureParams`]: the covered components and
//! `created`, `expires`, `nonce`, `alg`, `keyid`, `tag`) form the
//! signature base ([`signature_base`], RFC 9421 §2.5), which is signed with
//! a key of the [`CryptoProvider`](crate::crypto::CryptoProvider) or an
//! HMAC-SHA256 key. The signature parameters travel in the
//! `Signature-Input` field and the signature in the `Signature` field,
//! under a label ([`SignatureInputField`], [`SignatureField`]); a
//! recipient asks for signatures with `Accept-Signature`
//! ([`AcceptSignatureField`]).
//!
//! - [`sign`] creates a signature (RFC 9421 §3.1) and returns it as a
//!   [`MessageSignature`], which builds both field values;
//! - [`verify`] checks one (RFC 9421 §3.2) against a [`VerifyPolicy`]:
//!   the components that must be covered, the allowed algorithms, the
//!   signature's age and expiry against a time the caller gives (the
//!   crate has no clock), the tag; the key comes from the caller's
//!   [`KeyLookup`] by `keyid` and `alg`, and its algorithm must match
//!   `alg` when the signature names one.
//!
//! # The message
//!
//! The signer and the verifier must see the same component values, so
//! they build the base from the same view of the message: a
//! [`RequestContext`] over a [`RequestHead`](whitetext_core::RequestHead),
//! with the scheme and authority as the signer or verifier knows them
//! (a TLS-terminating proxy knows the scheme, not the request), the
//! trailers if any, and the request target for an absolute-form request;
//! or a [`ResponseContext`] over a
//! [`ResponseHead`](whitetext_core::ResponseHead), with the request that
//! the `req` parameter refers to (RFC 9421 §2.4). The values follow RFC
//! 9421 §2.1 and §2.2:
//!
//! - field values are the field lines joined with `", "`, each without
//!   leading and trailing whitespace; a value with bytes outside printable
//!   ASCII and tabs fails unless `bs` wraps it;
//! - `sf` re-serializes a Structured Field whose type the [`Config`]
//!   knows (a built-in list of structured fields, and those the caller
//!   adds), `key` serializes one Dictionary member, `bs` wraps each line
//!   in a Byte Sequence, `tr` reads the trailers and `req` the related
//!   request;
//! - `@authority` is the authority with the host in lowercase and without
//!   the scheme's default port, from the context, the request head or the
//!   `Host` field; `@target-uri` is the scheme, that authority and the
//!   path and query; `@path` and `@query` are those of the request (`/`
//!   and `?` when it has none), `@request-target` the request target as
//!   HTTP/1.1 sends it;
//! - `@query-param` decodes the query as
//!   `application/x-www-form-urlencoded` and re-encodes names and values
//!   with every byte but ASCII letters, digits and `*-._` percent-encoded
//!   (spaces as `%20`, as the examples of RFC 9421 §2.2.8 show); a
//!   parameter that occurs twice is an error.
//!
//! # Bounds
//!
//! The work on untrusted input is bounded by the [`Config`]: at most
//! [`Config::max_labels`] labels in a field (16 by default), at most
//! [`Config::max_components`] covered components in a signature (64 by
//! default) and at most [`Config::max_base_len`] bytes in a signature base
//! (64 KiB by default). Parsing the fields themselves is bounded by the
//! field size limits of the protocol layers (RFC 9651 §6). [`verify`]
//! without a label tries at most every label of the message.
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_core::{Method, RequestHead, Uri};
//! use whitetext_core::sf::Key;
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
//! use whitetext_security::signatures::{
//!     self, ComponentId, Config, Derived, KeyLookup, RequestContext, SignKey,
//!     SignatureParams, VerifyKey, VerifyPolicy,
//! };
//!
//! let scheme = provider().signature(SignatureAlgorithm::Ed25519)?;
//! let key = scheme.signing_key(PrivateKeyFormat::Raw, &[7; 32])?;
//! let mut head = RequestHead::from_uri(Method::GET, Uri::try_from("https://example.com/a")?);
//!
//! // Signing: cover the method and the authority.
//! let params = SignatureParams::new([
//!     ComponentId::derived(Derived::Method),
//!     ComponentId::derived(Derived::Authority),
//! ])
//! .with_created(1_700_000_000)
//! .with_keyid("my-key");
//! let request = RequestContext::new(&head);
//! let signature = signatures::sign(
//!     &request.into(), Key::new("sig1")?, params, SignKey::Asymmetric(&*key), &Config::new(),
//! )?;
//! head.headers.append(signatures::SIGNATURE_INPUT, signature.signature_input()?);
//! head.headers.append(signatures::SIGNATURE, signature.signature()?);
//!
//! // Verifying: find the key by its `keyid`.
//! struct Keys(Box<dyn whitetext_security::crypto::VerifyingKey>);
//! impl KeyLookup for Keys {
//!     fn lookup(&self, keyid: Option<&str>, _: Option<signatures::Algorithm>)
//!         -> Option<VerifyKey<'_>> {
//!         (keyid == Some("my-key")).then(|| VerifyKey::Asymmetric(&*self.0))
//!     }
//! }
//! let keys = Keys(key.verifying_key());
//! let policy = VerifyPolicy::new(1_700_000_010).with_max_age(300);
//! let verified = signatures::verify(&RequestContext::new(&head).into(), None, &keys, &policy)?;
//! assert_eq!(verified.label().as_str(), "sig1");
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::string::String;
use core::fmt;

use whitetext_core::header::HeaderName;
use whitetext_core::sf::{ParseError, SerializeError};

use crate::crypto::{CryptoError, SignatureAlgorithm};

mod base;
mod component;
mod fields;
mod message;
mod params;
mod sign;
#[cfg(test)]
mod tests;
mod value;
mod verify;

pub use base::{Config, StructuredType, signature_base};
pub use component::{ComponentId, Derived};
pub use fields::{AcceptSignatureField, SignatureField, SignatureInputField};
pub use message::{Message, RequestContext, ResponseContext};
pub use params::{SignatureParams, SignatureRequest};
pub use sign::{MessageSignature, SignKey, sign};
pub use verify::{KeyLookup, Verified, VerifyKey, VerifyPolicy, verify, verify_with_fields};

/// `signature-input` (RFC 9421 §4.1).
pub const SIGNATURE_INPUT: HeaderName = HeaderName::from_static("signature-input");
/// `signature` (RFC 9421 §4.2).
pub const SIGNATURE: HeaderName = HeaderName::from_static("signature");
/// `accept-signature` (RFC 9421 §5.1).
pub const ACCEPT_SIGNATURE: HeaderName = HeaderName::from_static("accept-signature");

/// An algorithm of the "HTTP Signature Algorithms" registry (RFC 9421
/// §6.2.2).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// `rsa-pss-sha512`: RSASSA-PSS with SHA-512 (§3.3.1).
    RsaPssSha512,
    /// `rsa-v1_5-sha256`: RSASSA-PKCS1-v1_5 with SHA-256 (§3.3.2).
    RsaV1_5Sha256,
    /// `hmac-sha256`: HMAC with SHA-256 (§3.3.3).
    HmacSha256,
    /// `ecdsa-p256-sha256`: ECDSA over P-256 with SHA-256 (§3.3.4).
    EcdsaP256Sha256,
    /// `ecdsa-p384-sha384`: ECDSA over P-384 with SHA-384 (§3.3.5).
    EcdsaP384Sha384,
    /// `ed25519`: Ed25519 (§3.3.6).
    Ed25519,
}

impl Algorithm {
    /// Every registered algorithm, in registry order.
    pub const ALL: [Self; 6] = [
        Self::RsaPssSha512,
        Self::RsaV1_5Sha256,
        Self::HmacSha256,
        Self::EcdsaP256Sha256,
        Self::EcdsaP384Sha384,
        Self::Ed25519,
    ];

    /// The algorithm of a registered name; names are case-sensitive.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// The registered name, the value of the `alg` parameter.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RsaPssSha512 => "rsa-pss-sha512",
            Self::RsaV1_5Sha256 => "rsa-v1_5-sha256",
            Self::HmacSha256 => "hmac-sha256",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            Self::EcdsaP384Sha384 => "ecdsa-p384-sha384",
            Self::Ed25519 => "ed25519",
        }
    }

    /// The provider's signature algorithm; `None` for HMAC, which is built
    /// on the provider's hashes.
    pub const fn signature_algorithm(self) -> Option<SignatureAlgorithm> {
        match self {
            Self::RsaPssSha512 => Some(SignatureAlgorithm::RsaPssSha512),
            Self::RsaV1_5Sha256 => Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
            Self::HmacSha256 => None,
            Self::EcdsaP256Sha256 => Some(SignatureAlgorithm::EcdsaP256Sha256),
            Self::EcdsaP384Sha384 => Some(SignatureAlgorithm::EcdsaP384Sha384),
            Self::Ed25519 => Some(SignatureAlgorithm::Ed25519),
        }
    }

    /// The registered algorithm of a provider's signature algorithm, if it
    /// has one (RSASSA-PKCS1-v1_5 with SHA-1 has none).
    pub fn from_signature_algorithm(algorithm: SignatureAlgorithm) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.signature_algorithm() == Some(algorithm))
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// An error creating or verifying a signature, or handling its fields.
///
/// Every error makes the signature invalid: RFC 9421 §2.5 and §3.2 fail
/// the whole process on the first one.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A component identifier is malformed, unknown, has parameters it
    /// cannot have or does not apply to the message (RFC 9421 §2.5).
    InvalidComponent {
        /// The identifier, serialized.
        component: String,
        /// What is wrong, in a few words.
        reason: &'static str,
    },
    /// The same component identifier is covered twice (RFC 9421 §2.5).
    DuplicateComponent(String),
    /// A covered component is absent from the message: a field, a
    /// Dictionary member, a query parameter, the related request or a
    /// part of the target URI that the context lacks.
    MissingComponent {
        /// The identifier, serialized.
        component: String,
        /// What is missing, in a few words.
        reason: &'static str,
    },
    /// The value of a covered component cannot go into a signature base:
    /// it is not printable ASCII, or not the Structured Field that `sf` or
    /// `key` asks for, or a query parameter occurs twice.
    InvalidValue {
        /// The identifier, serialized.
        component: String,
        /// What is wrong, in a few words.
        reason: &'static str,
    },
    /// The signature parameters are malformed (RFC 9421 §2.3): a
    /// parameter of the wrong type, or covered components that are not an
    /// Inner List of Strings.
    InvalidParams(&'static str),
    /// A `Signature-Input`, `Signature` or `Accept-Signature` field is not
    /// a valid Structured Field Dictionary.
    Parse(ParseError),
    /// A member of a `Signature-Input`, `Signature` or `Accept-Signature`
    /// field has the wrong type.
    InvalidField(&'static str),
    /// A field or the policy names more labels than
    /// [`Config::max_labels`].
    TooManyLabels,
    /// A signature covers more components than
    /// [`Config::max_components`].
    TooManyComponents,
    /// A signature base would be longer than [`Config::max_base_len`].
    BaseTooLong,
    /// A value cannot be serialized as a Structured Field: a String
    /// parameter with a character outside printable ASCII.
    Serialize(SerializeError),
    /// The message has no signature to verify, or none with the label.
    MissingSignature,
    /// The label is in one of `Signature-Input` and `Signature` but not
    /// in the other (RFC 9421 §4).
    UnmatchedLabel,
    /// The `alg` parameter names an algorithm that is not registered.
    UnknownAlgorithm(String),
    /// The algorithm is not one the policy allows, or the key has no
    /// registered algorithm.
    AlgorithmNotAllowed,
    /// The `alg` parameter and the key's algorithm differ (RFC 9421 §3.2
    /// step 6.5).
    AlgorithmMismatch,
    /// The key lookup knows no key for the signature.
    UnknownKey,
    /// The signature lacks the `created` parameter that the policy
    /// requires.
    MissingCreated,
    /// The signature was created later than the verification time allows.
    CreatedInFuture,
    /// The signature is older than the policy's maximum age.
    TooOld,
    /// The signature's `expires` time has passed.
    Expired,
    /// The signature lacks the `tag` the policy requires, or has another.
    TagMismatch,
    /// The signature does not cover a component the policy requires.
    MissingRequiredComponent(String),
    /// The signature does not verify.
    BadSignature,
    /// The crypto provider failed.
    Crypto(CryptoError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidComponent { component, reason } => {
                write!(f, "invalid component {component}: {reason}")
            }
            Self::DuplicateComponent(c) => write!(f, "component {c} covered twice"),
            Self::MissingComponent { component, reason } => {
                write!(f, "missing component {component}: {reason}")
            }
            Self::InvalidValue { component, reason } => {
                write!(f, "invalid value of component {component}: {reason}")
            }
            Self::InvalidParams(reason) => write!(f, "invalid signature parameters: {reason}"),
            Self::Parse(e) => write!(f, "signature field: {e}"),
            Self::InvalidField(reason) => write!(f, "invalid signature field: {reason}"),
            Self::TooManyLabels => f.write_str("too many signature labels"),
            Self::TooManyComponents => f.write_str("too many covered components"),
            Self::BaseTooLong => f.write_str("signature base too long"),
            Self::Serialize(e) => write!(f, "signature parameters: {e}"),
            Self::MissingSignature => f.write_str("no signature to verify"),
            Self::UnmatchedLabel => {
                f.write_str("label in only one of Signature-Input and Signature")
            }
            Self::UnknownAlgorithm(name) => write!(f, "unknown signature algorithm {name:?}"),
            Self::AlgorithmNotAllowed => f.write_str("signature algorithm not allowed"),
            Self::AlgorithmMismatch => f.write_str("alg parameter does not match the key"),
            Self::UnknownKey => f.write_str("unknown signature key"),
            Self::MissingCreated => f.write_str("signature without a creation time"),
            Self::CreatedInFuture => f.write_str("signature created in the future"),
            Self::TooOld => f.write_str("signature too old"),
            Self::Expired => f.write_str("signature expired"),
            Self::TagMismatch => f.write_str("signature tag mismatch"),
            Self::MissingRequiredComponent(c) => {
                write!(f, "signature does not cover required component {c}")
            }
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::Crypto(e) => write!(f, "signature: {e}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Parse(e) => Some(e),
            Self::Serialize(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<SerializeError> for Error {
    fn from(e: SerializeError) -> Self {
        Self::Serialize(e)
    }
}

impl From<ParseError> for Error {
    fn from(e: ParseError) -> Self {
        Self::Parse(e)
    }
}
