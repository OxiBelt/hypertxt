//! Digital signature algorithms of a provider.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use super::CryptoError;

/// The digital signature algorithms the mechanisms use.
///
/// RSASSA-PKCS1-v1_5 with SHA-1 is weak (SHA-1 collisions); it is here
/// only for HOBA's RSA-SHA1 (RFC 7486), not for new protocols.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// RSASSA-PSS (RFC 8017 §8.1) with SHA-512, MGF1 with SHA-512 and a
    /// 64-byte salt, as RFC 9421 §3.3.1 requires.
    RsaPssSha512,
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2) with SHA-256.
    RsaPkcs1v15Sha256,
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2) with SHA-1.
    RsaPkcs1v15Sha1,
    /// ECDSA over P-256 with SHA-256 (FIPS 186-5).
    EcdsaP256Sha256,
    /// ECDSA over P-384 with SHA-384 (FIPS 186-5).
    EcdsaP384Sha384,
    /// Ed25519 (RFC 8032 §5.1), without prehashing.
    Ed25519,
}

impl SignatureAlgorithm {
    /// The length of every signature, in bytes, when the algorithm fixes
    /// it: 64 for P-256 and Ed25519, 96 for P-384. An RSA signature is as
    /// long as the key's modulus.
    pub const fn signature_len(self) -> Option<usize> {
        match self {
            Self::EcdsaP256Sha256 | Self::Ed25519 => Some(64),
            Self::EcdsaP384Sha384 => Some(96),
            Self::RsaPssSha512 | Self::RsaPkcs1v15Sha256 | Self::RsaPkcs1v15Sha1 => None,
        }
    }
}

/// The encoding of a private key given to
/// [`SignatureScheme::signing_key`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivateKeyFormat {
    /// A DER `PrivateKeyInfo` (PKCS #8, RFC 5208 and RFC 5958), the
    /// format of every algorithm.
    Pkcs8Der,
    /// A DER `RSAPrivateKey` (PKCS #1, RFC 8017 Appendix A.1.2), for RSA.
    Pkcs1Der,
    /// A DER `ECPrivateKey` (SEC 1, RFC 5915), for ECDSA.
    Sec1Der,
    /// The 32-byte private key (seed) of RFC 8032 §5.1.5, for Ed25519.
    Raw,
}

/// The encoding of a public key given to
/// [`SignatureScheme::verifying_key`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PublicKeyFormat {
    /// A DER `SubjectPublicKeyInfo` (RFC 5280 §4.1), the format of every
    /// algorithm.
    SpkiDer,
    /// A DER `RSAPublicKey` (PKCS #1, RFC 8017 Appendix A.1.1), for RSA.
    Pkcs1Der,
    /// The public key alone: the 32 bytes of RFC 8032 §5.1.5 for Ed25519,
    /// an uncompressed or compressed SEC 1 point for ECDSA.
    Raw,
}

/// A digital signature algorithm of a provider: it loads keys.
///
/// A format that the algorithm does not use fails with
/// [`CryptoError::Unsupported`], a key that does not parse or is not a key
/// of the algorithm with [`CryptoError::InvalidKey`].
pub trait SignatureScheme: Send + Sync + fmt::Debug {
    /// The algorithm.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Loads a private key, for signing.
    fn signing_key(
        &self,
        format: PrivateKeyFormat,
        key: &[u8],
    ) -> Result<Box<dyn SigningKey>, CryptoError>;

    /// Loads a public key, for verifying.
    fn verifying_key(
        &self,
        format: PublicKeyFormat,
        key: &[u8],
    ) -> Result<Box<dyn VerifyingKey>, CryptoError>;
}

/// A private key of a [`SignatureScheme`].
///
/// Implementations clear the key when dropped and never show it in their
/// `Debug` output.
pub trait SigningKey: Send + Sync + fmt::Debug {
    /// The algorithm the key signs with.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Signs `message`. ECDSA signatures are the fixed-length
    /// concatenation of `r` and `s` (IEEE P1363), not DER. Randomized
    /// algorithms (RSASSA-PSS) take their randomness from the provider and
    /// fail with [`CryptoError::Random`] without it.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// The matching public key.
    fn verifying_key(&self) -> Box<dyn VerifyingKey>;
}

/// A public key of a [`SignatureScheme`].
pub trait VerifyingKey: Send + Sync + fmt::Debug {
    /// The algorithm the key verifies.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Checks that `signature` is a signature of `message`; fails with
    /// [`CryptoError::BadSignature`] otherwise, including for a signature
    /// of the wrong length or encoding.
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError>;
}
