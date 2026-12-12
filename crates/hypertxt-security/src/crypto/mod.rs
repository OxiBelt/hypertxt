//! The cryptography interface of the security mechanisms.
//!
//! The mechanisms of this crate never call a cryptography library
//! directly: they use the algorithms of a [`CryptoProvider`], a table of
//! the primitives they need. Like the providers of `browntls-core`, a
//! provider can be built on any library; with the `rustcrypto` feature,
//! `rustcrypto::provider()` returns one built on the RustCrypto crates.
//!
//! The constructions every provider shares are built here over its
//! hashes: [`HmacKey`] (RFC 2104), [`hkdf_extract`] and [`hkdf_expand`]
//! (RFC 5869), [`pbkdf2_hmac`] (RFC 8018 §5.2) and [`constant_time_eq`].
//! Digital signatures are the provider's own: a [`SignatureScheme`] loads
//! [`SigningKey`]s and [`VerifyingKey`]s. So are the group operations of
//! the KAM3 key exchange of Mutual authentication (RFC 8121): a
//! [`KamGroup`](pake::KamGroup) of the [`pake`] module.

use alloc::boxed::Box;
use core::fmt;

use zeroize::Zeroize;

mod hmac;
mod kdf;
pub mod pake;
#[cfg(feature = "rustcrypto")]
pub mod rustcrypto;
mod signature;
#[cfg(test)]
mod signature_tests;
#[cfg(test)]
mod tests;

pub use hmac::{HmacContext, HmacKey};
pub use kdf::{hkdf_expand, hkdf_extract, pbkdf2_hmac};
pub use signature::{
    PrivateKeyFormat, PublicKeyFormat, SignatureAlgorithm, SignatureScheme, SigningKey,
    VerifyingKey,
};

/// The largest output of a [`HashAlgorithm`], in bytes (SHA-512).
pub const MAX_HASH_LEN: usize = 64;

/// The hash functions the mechanisms use.
///
/// MD5 and SHA-1 are broken as collision-resistant hashes. They are here
/// only because the protocols that name them still need them: MD5 for
/// Digest access authentication with older peers (RFC 7616 §3.2), SHA-1
/// for SCRAM-SHA-1 (RFC 7804) and HOBA's RSA-SHA1 (RFC 7486).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashAlgorithm {
    /// MD5 (RFC 1321).
    Md5,
    /// SHA-1 (FIPS 180-4).
    Sha1,
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-384 (FIPS 180-4).
    Sha384,
    /// SHA-512 (FIPS 180-4).
    Sha512,
    /// SHA-512/256 (FIPS 180-4 §5.3.6).
    Sha512_256,
}

impl HashAlgorithm {
    /// The length of a digest, in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sha512_256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The length of an input block, in bytes, which HMAC needs.
    pub const fn block_len(self) -> usize {
        match self {
            Self::Md5 | Self::Sha1 | Self::Sha256 => 64,
            Self::Sha384 | Self::Sha512 | Self::Sha512_256 => 128,
        }
    }
}

/// A hash function of a provider.
pub trait HashFunction: Send + Sync + fmt::Debug {
    /// The algorithm this function computes.
    fn algorithm(&self) -> HashAlgorithm;

    /// Starts an incremental computation.
    fn start(&self) -> Box<dyn HashContext>;

    /// Hashes `data` in one call.
    fn hash(&self, data: &[u8]) -> Output {
        let mut ctx = self.start();
        ctx.update(data);
        ctx.finish()
    }
}

/// An incremental hash computation.
///
/// The states of an HMAC key are contexts that have hashed the padded key,
/// so they are as secret as the key: implementations should clear their
/// state when dropped.
pub trait HashContext: Send + Sync {
    /// Adds `data` to the input.
    fn update(&mut self, data: &[u8]);

    /// Returns the digest of the input so far, consuming the context.
    fn finish(self: Box<Self>) -> Output;

    /// Returns an independent copy of the computation, which HMAC uses to
    /// reuse a keyed state.
    fn fork(&self) -> Box<dyn HashContext>;
}

/// A hash or MAC output of at most [`MAX_HASH_LEN`] bytes, cleared when
/// dropped.
#[derive(Clone)]
pub struct Output {
    buf: [u8; MAX_HASH_LEN],
    len: usize,
}

impl Output {
    /// Copies `bytes` into an output.
    ///
    /// # Panics
    ///
    /// When `bytes` is longer than [`MAX_HASH_LEN`]; providers pass the
    /// digests of their hashes, which never are.
    #[allow(clippy::panic)]
    pub fn new(bytes: &[u8]) -> Self {
        let mut buf = [0; MAX_HASH_LEN];
        match buf.get_mut(..bytes.len()) {
            Some(dst) => dst.copy_from_slice(bytes),
            None => panic!("hash output longer than MAX_HASH_LEN"),
        }
        Self {
            buf,
            len: bytes.len(),
        }
    }

    /// The bytes of the output.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl AsRef<[u8]> for Output {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A MAC or a derived key can be secret: show the length only.
        f.debug_struct("Output").field("len", &self.len).finish()
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// The AEAD algorithms the mechanisms use.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AeadAlgorithm {
    /// AES-128-GCM (NIST SP 800-38D) with a 96-bit nonce and a 128-bit
    /// tag, which the `aes128gcm` content coding uses (RFC 8188).
    Aes128Gcm,
}

impl AeadAlgorithm {
    /// The length of a key, in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
        }
    }
}

/// The length of an AEAD nonce, in bytes.
pub const AEAD_NONCE_LEN: usize = 12;

/// The length of an AEAD tag, in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// An AEAD algorithm of a provider.
pub trait Aead: Send + Sync + fmt::Debug {
    /// The algorithm.
    fn algorithm(&self) -> AeadAlgorithm;

    /// Sets up a key; fails with [`CryptoError::InvalidKey`] unless the
    /// key has the length of the algorithm.
    fn key(&self, key: &[u8]) -> Result<Box<dyn AeadKey>, CryptoError>;
}

/// A key of an AEAD algorithm.
pub trait AeadKey: Send + Sync {
    /// Encrypts `in_out` in place and returns the tag.
    fn seal(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], CryptoError>;

    /// Checks `tag` and decrypts `in_out` in place. On
    /// [`CryptoError::Decrypt`], the contents of `in_out` are unspecified
    /// and must not be used.
    fn open(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError>;
}

/// A source of cryptographically secure random bytes.
pub trait SecureRandom: Send + Sync + fmt::Debug {
    /// Fills `dest` with random bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), CryptoError>;
}

/// The primitives the mechanisms of this crate use.
///
/// The tables list what the provider supports; a mechanism that needs an
/// algorithm the provider lacks fails with
/// [`CryptoError::Unsupported`]. The fields are public so that a provider
/// can be a `static`, as in rustls; until the first release, new tables
/// are added as the mechanisms need them.
#[derive(Debug, Clone, Copy)]
pub struct CryptoProvider {
    /// The hash functions.
    pub hashes: &'static [&'static dyn HashFunction],
    /// The AEAD algorithms.
    pub aeads: &'static [&'static dyn Aead],
    /// The digital signature algorithms.
    pub signatures: &'static [&'static dyn SignatureScheme],
    /// The groups of the KAM3 key exchange (RFC 8121).
    pub kam_groups: &'static [&'static dyn pake::KamGroup],
    /// The source of random bytes.
    pub random: &'static dyn SecureRandom,
}

impl CryptoProvider {
    /// The provider's implementation of `algorithm`.
    pub fn hash(&self, algorithm: HashAlgorithm) -> Result<&'static dyn HashFunction, CryptoError> {
        self.hashes
            .iter()
            .copied()
            .find(|h| h.algorithm() == algorithm)
            .ok_or(CryptoError::Unsupported)
    }

    /// The provider's implementation of `algorithm`.
    pub fn aead(&self, algorithm: AeadAlgorithm) -> Result<&'static dyn Aead, CryptoError> {
        self.aeads
            .iter()
            .copied()
            .find(|a| a.algorithm() == algorithm)
            .ok_or(CryptoError::Unsupported)
    }

    /// The provider's implementation of `algorithm`.
    pub fn signature(
        &self,
        algorithm: SignatureAlgorithm,
    ) -> Result<&'static dyn SignatureScheme, CryptoError> {
        self.signatures
            .iter()
            .copied()
            .find(|s| s.algorithm() == algorithm)
            .ok_or(CryptoError::Unsupported)
    }

    /// The provider's implementation of the KAM3 group `id`.
    pub fn kam_group(
        &self,
        id: pake::KamGroupId,
    ) -> Result<&'static dyn pake::KamGroup, CryptoError> {
        self.kam_groups
            .iter()
            .copied()
            .find(|g| g.id() == id)
            .ok_or(CryptoError::Unsupported)
    }
}

/// An error of a cryptographic operation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// The provider does not support the algorithm.
    Unsupported,
    /// A key does not fit the algorithm.
    InvalidKey,
    /// A requested output length is out of the algorithm's range.
    InvalidLength,
    /// Decryption failed: the ciphertext, the tag, the nonce, the
    /// associated data or the key is wrong.
    Decrypt,
    /// The source of random bytes failed.
    Random,
    /// A signature does not verify: the signature, the message or the key
    /// is wrong.
    BadSignature,
    /// A received group element is not an element of the group, or a
    /// computed one is the identity (RFC 8121 §3).
    InvalidElement,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "algorithm not supported by the crypto provider",
            Self::InvalidKey => "invalid key for the algorithm",
            Self::InvalidLength => "output length out of range",
            Self::Decrypt => "decryption failed",
            Self::Random => "random number generation failed",
            Self::BadSignature => "signature verification failed",
            Self::InvalidElement => "invalid group element",
        })
    }
}

impl core::error::Error for CryptoError {}

/// Compares two byte strings in time that depends on their lengths only,
/// not on their contents, for MACs and other secrets.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // Each step goes through `black_box`, so that the optimizer cannot
    // turn the fold into an early exit.
    let diff = a
        .iter()
        .zip(b)
        .fold(0u8, |acc, (x, y)| core::hint::black_box(acc | (x ^ y)));
    diff == 0
}
