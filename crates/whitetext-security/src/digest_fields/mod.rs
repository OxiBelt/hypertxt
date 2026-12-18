//! Digest Fields (RFC 9530): `Content-Digest`, `Repr-Digest`,
//! `Want-Content-Digest` and `Want-Repr-Digest`.
//!
//! RFC 9530 obsoletes the `Digest` and `Want-Digest` fields of RFC 3230,
//! which this module does not implement.
//!
//! With the `unencoded-digest` feature, the module also has
//! `Unencoded-Digest` and `Want-Unencoded-Digest`
//! (draft-ietf-httpbis-unencoded-digest-05): see [Unencoded
//! digests](#unencoded-digests).
//!
//! The integrity fields carry digests of message bytes, one per hash
//! algorithm, as a Structured Field Dictionary (RFC 9651) of algorithm keys
//! to Byte Sequences:
//!
//! - [`DigestField`] reads a received `Content-Digest` or `Repr-Digest`
//!   field and [`DigestField::verify`] checks it against digests the
//!   caller computed;
//! - [`DigestHasher`] computes [`Digests`] incrementally, over bytes the
//!   caller feeds it, and [`Digests::to_header_value`] builds the field;
//! - [`WantDigest`] reads and builds the preference fields, and
//!   [`WantDigest::preferred`] chooses the algorithm to send.
//!
//! # Which bytes to digest
//!
//! This module hashes the bytes it is given; choosing them is the
//! caller's job, from the HTTP semantics of the message (RFC 9530 §2, §3,
//! Appendix A, Appendix B):
//!
//! - `Content-Digest` covers the message content (RFC 9110 §6.4) as it is
//!   after any content coding and before any transfer coding: the content
//!   of a `206 (Partial Content)` response (the whole `multipart/byteranges`
//!   body when it has several parts), and the digest of no bytes (RFC 9530
//!   Appendix B.2) for a response to `HEAD` or a `204`/`304` response.
//! - `Repr-Digest` covers the selected representation data (RFC 9110
//!   §8.1): the whole representation, with its content coding
//!   (`Content-Encoding`), even when the message carries a range of it or
//!   no content at all (`HEAD`, `206`, `304`). In a state-changing request
//!   it covers the enclosed representation; in a response, the
//!   representation that the response describes (RFC 9530 §3.1, §3.2). A
//!   recipient of a response to `HEAD`, a `206` or a `304` cannot verify
//!   it from the message alone; a sender usually has the digest of the
//!   whole representation at hand, for [`Digests::from_known`].
//! - Transfer codings (HTTP/1.1 chunked) never take part: digest the
//!   decoded bytes.
//! - The digest of no bytes asserts that there were none (RFC 9530 §6.3).
//!
//! A content coding can encode the same content differently each time
//! (compression levels, `aes128gcm` with its random salt), so the digests
//! are of the bytes actually sent (RFC 9530 §6.5). The fields can be sent
//! in a trailer section, which lets the sender hash the bytes as it sends
//! them; a recipient then has to hold back the content until the trailer
//! arrives to act on a failed check (RFC 9530 §6.4). Since the algorithms
//! of a trailer field are not known while the content arrives, such a
//! recipient hashes with every algorithm it supports
//! ([`DigestHasher::supported_by`]) and verifies when the trailer comes.
//!
//! # Unencoded digests
//!
//! `Unencoded-Digest` (feature `unencoded-digest`) has the syntax of
//! `Repr-Digest` and is read with [`DigestField`] and built with
//! [`Digests`] the same way, but covers the selected representation data
//! with no content coding applied (draft-ietf-httpbis-unencoded-digest-05
//! §3): the bytes before `Content-Encoding` was applied, which a recipient
//! gets back by decoding every coding in order (§5). Without a content
//! coding it equals `Repr-Digest` ([`is_unencoded`]), and it stays the same
//! whatever coding a server picks, so a client can check a representation
//! put together from ranges with different codings (§1, §6).
//! `Want-Unencoded-Digest` is read and built with [`WantDigest`].
//!
//! [`IntegrityField`] names the three integrity fields and their preference
//! fields and reads them from a header or trailer section. A sender leaves
//! `Unencoded-Digest` out of an `aes128gcm` message, whose digest would leak
//! information about the plaintext ([`unencoded_digest_is_sensitive`],
//! §7). Decoding to verify feeds attacker-controlled data to a decoder: a
//! recipient can verify `Content-Digest` or `Repr-Digest` first (§7).
//!
//! ```
//! # #[cfg(all(feature = "rustcrypto", feature = "unencoded-digest"))] {
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::digest_fields::{Algorithm, DigestHasher, IntegrityField};
//! use whitetext_core::header::{HeaderMap, HeaderName, HeaderValue};
//!
//! // The example of draft §3: "An unexceptional string" and a line feed.
//! let mut hasher = DigestHasher::new(provider(), &[Algorithm::Sha256])?;
//! hasher.update(b"An unexceptional string\n");
//! let value = hasher.finish().to_header_value()?;
//! assert_eq!(value, "sha-256=:5Bv3NIx05BPnh0jMph6v1RJ5Q7kl9LKMtQxmvc9+Z7Y=:");
//!
//! let mut headers = HeaderMap::new();
//! headers.insert(IntegrityField::Unencoded.name(), value);
//! headers.insert(HeaderName::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
//! let field = IntegrityField::Unencoded.from_headers(&headers).unwrap()?;
//! assert!(field.has_supported());
//! assert!(!whitetext_security::digest_fields::is_unencoded(&headers));
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Algorithms
//!
//! The [`Algorithm`]s are the entries of the IANA "Hash Algorithms for
//! HTTP Digest Fields" registry (RFC 9530 §7.2). The `Active` ones,
//! `sha-256` and `sha-512`, are computed and verified with the hashes of a
//! [`CryptoProvider`](crate::crypto::CryptoProvider). The `Deprecated`
//! ones (`md5`, `sha`, `unixsum`, `unixcksum`, `adler`, `crc32c`) are
//! insecure: their keys are recognized, but this module never computes
//! them nor accepts them as proof of integrity (RFC 9530 §5). Keys of
//! other algorithms are ignored.
//!
//! The fields protect against accidental corruption only: an on-path
//! attacker can remove or replace a digest unless TLS or a signature
//! (RFC 9421) protects the field and the representation metadata
//! (RFC 9530 §6.1, §6.3).
//!
//! # Parsing
//!
//! A received field is either read whole or ignored whole, as RFC 9651
//! §2.2 and §4.2 require: a value that is not a valid Dictionary, or whose
//! member for a registered algorithm has a type or value the field does
//! not allow, fails with a [`FieldError`], and the recipient then treats
//! the field as absent. Members with unregistered keys and parameters are
//! ignored (RFC 9651 §3.1.2, §3.2). A field sent as several field lines is
//! parsed with `parse_lines`. The parsed fields hold at most one entry per
//! registered algorithm; their size in octets, and the parsing, are bounded
//! by the protocol layers' field size limits (an oversized digest is kept
//! and fails verification, so it is not mistaken for an absent field).
//! A member of a deprecated algorithm with a value of the wrong type also
//! invalidates the field, as RFC 9651 says: senders that migrate from RFC
//! 3230 must send Byte Sequences.
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::digest_fields::{Algorithm, DigestField, DigestHasher};
//!
//! // Sending: digest the content as it is sent.
//! let mut hasher = DigestHasher::new(provider(), &[Algorithm::Sha256])?;
//! hasher.update(b"{\"hello\": \"world\"}");
//! let digests = hasher.finish();
//! let value = digests.to_header_value()?;
//! assert_eq!(value, "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:");
//!
//! // Receiving: compute the algorithms of the field, then compare.
//! let received = DigestField::parse(value.as_bytes())?;
//! let mut hasher = DigestHasher::for_field(provider(), &received)?;
//! hasher.update(b"{\"hello\": \"world\"}");
//! let verified = received.verify(&hasher.finish())?;
//! assert_eq!(verified.matched(), [Algorithm::Sha256]);
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use core::fmt;

use whitetext_core::header::HeaderName;
use whitetext_core::sf::SerializeError;

use crate::crypto::{CryptoError, HashAlgorithm};

mod compute;
mod field;
#[cfg(test)]
mod tests;
#[cfg(feature = "unencoded-digest")]
mod unencoded;
#[cfg(all(test, feature = "unencoded-digest"))]
mod unencoded_tests;

pub use compute::{DigestHasher, Digests, Verified, VerifyError};
pub use field::{DigestField, FieldError, WantDigest};
#[cfg(feature = "unencoded-digest")]
pub use unencoded::{
    IntegrityField, UNENCODED_DIGEST, WANT_UNENCODED_DIGEST, content_codings, is_unencoded,
    unencoded_digest_is_sensitive,
};

/// `content-digest` (RFC 9530 §2).
pub const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");
/// `repr-digest` (RFC 9530 §3).
pub const REPR_DIGEST: HeaderName = HeaderName::from_static("repr-digest");
/// `want-content-digest` (RFC 9530 §4).
pub const WANT_CONTENT_DIGEST: HeaderName = HeaderName::from_static("want-content-digest");
/// `want-repr-digest` (RFC 9530 §4).
pub const WANT_REPR_DIGEST: HeaderName = HeaderName::from_static("want-repr-digest");

/// The largest preference of a `Want-*` field (RFC 9530 §4).
pub const MAX_PREFERENCE: u8 = 10;

/// The status of an algorithm in the IANA registry (RFC 9530 §5).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// Without known problems: computed and verified by this module.
    Active,
    /// Deprecated or insecure: recognized, never computed nor accepted.
    Deprecated,
    /// Provisional (no algorithm has this status yet): never computed nor
    /// accepted until it is reviewed.
    Provisional,
}

/// A hash algorithm of the "Hash Algorithms for HTTP Digest Fields"
/// registry (RFC 9530 §7.2).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// `sha-512`: SHA-512, Active.
    Sha512,
    /// `sha-256`: SHA-256, Active.
    Sha256,
    /// `md5`: MD5, Deprecated (collisions).
    Md5,
    /// `sha`: SHA-1, Deprecated (collisions).
    Sha,
    /// `unixsum`: the UNIX `sum` checksum, Deprecated.
    Unixsum,
    /// `unixcksum`: the UNIX `cksum` checksum, Deprecated.
    Unixcksum,
    /// `adler`: Adler-32, Deprecated.
    Adler,
    /// `crc32c`: CRC32c, Deprecated.
    Crc32c,
}

impl Algorithm {
    /// Every registered algorithm, in registry order.
    pub const ALL: &'static [Self] = &[
        Self::Sha512,
        Self::Sha256,
        Self::Md5,
        Self::Sha,
        Self::Unixsum,
        Self::Unixcksum,
        Self::Adler,
        Self::Crc32c,
    ];

    /// The Active algorithms, which this module computes and verifies,
    /// strongest first.
    pub const SUPPORTED: &'static [Self] = &[Self::Sha512, Self::Sha256];

    /// The algorithm of a Dictionary key; `None` for an unregistered key.
    /// Keys are case-sensitive (RFC 9651 §3.1.2).
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.key() == key)
    }

    /// The Dictionary key.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Sha512 => "sha-512",
            Self::Sha256 => "sha-256",
            Self::Md5 => "md5",
            Self::Sha => "sha",
            Self::Unixsum => "unixsum",
            Self::Unixcksum => "unixcksum",
            Self::Adler => "adler",
            Self::Crc32c => "crc32c",
        }
    }

    /// The registry status.
    pub const fn status(self) -> Status {
        match self {
            Self::Sha512 | Self::Sha256 => Status::Active,
            Self::Md5
            | Self::Sha
            | Self::Unixsum
            | Self::Unixcksum
            | Self::Adler
            | Self::Crc32c => Status::Deprecated,
        }
    }

    /// Whether this module computes and verifies the algorithm: whether it
    /// is Active.
    pub const fn is_supported(self) -> bool {
        matches!(self.status(), Status::Active)
    }

    /// The hash function of a supported algorithm; `None` for a
    /// deprecated one, which is never computed.
    pub const fn hash_algorithm(self) -> Option<HashAlgorithm> {
        match self {
            Self::Sha512 => Some(HashAlgorithm::Sha512),
            Self::Sha256 => Some(HashAlgorithm::Sha256),
            _ => None,
        }
    }

    /// The rank of a supported algorithm among [`Self::SUPPORTED`], lower
    /// for stronger ones.
    pub(crate) fn strength_rank(self) -> usize {
        Self::SUPPORTED
            .iter()
            .position(|&a| a == self)
            .unwrap_or(Self::SUPPORTED.len())
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// An error building digests or a field.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The algorithm is deprecated, so this module does not compute it.
    Deprecated(Algorithm),
    /// No algorithm to compute: none was given, or a received field had
    /// no supported one. For [`DigestHasher::for_field`], the case of
    /// [`VerifyError::NoSupportedDigest`].
    NoAlgorithm,
    /// The crypto provider failed, for example because it lacks the hash.
    Crypto(CryptoError),
    /// A known digest whose length is not that of its algorithm.
    InvalidDigest(Algorithm),
    /// A preference above [`MAX_PREFERENCE`].
    InvalidPreference(u8),
    /// The field cannot be serialized: a `Want-*` field without members,
    /// which is omitted instead.
    Serialize(SerializeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deprecated(a) => write!(f, "deprecated digest algorithm {a}"),
            Self::NoAlgorithm => f.write_str("no supported digest algorithm"),
            Self::Crypto(e) => write!(f, "digest: {e}"),
            Self::InvalidDigest(a) => write!(f, "{a} digest of the wrong length"),
            Self::InvalidPreference(p) => write!(f, "digest preference {p} above 10"),
            Self::Serialize(e) => write!(f, "digest field: {e}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            Self::Serialize(e) => Some(e),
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
