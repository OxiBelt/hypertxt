//! The signature algorithms of the RustCrypto provider: `rsa`, `p256`,
//! `p384` and `ed25519-dalek`.
//!
//! RSA keys must have at least a 2048-bit modulus (`rsa` refuses more than
//! 8192 bits), and private keys two primes of at most half the modulus'
//! bits each, which `rsa` requires to import them (RFC 9421's
//! `test-key-rsa` has unbalanced primes: it loads for verifying only). The
//! private-key operations are blinded with the provider's random source,
//! which RSASSA-PSS also draws its salt from. ECDSA signs
//! with the deterministic nonces of RFC 6979 and verifies signatures with
//! a high or a low `s` alike, as FIPS 186-5 does. Ed25519 verifies with
//! `verify_strict`, which refuses the small-order keys and points that
//! allow several signatures of one message (RFC 8032 §5.1.7 leaves them to
//! the implementation).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::traits::PublicKeyParts;

use super::OsRandom;
use crate::crypto::{
    CryptoError, PrivateKeyFormat, PublicKeyFormat, SecureRandom, SignatureAlgorithm,
    SignatureScheme, SigningKey, VerifyingKey,
};

/// RSASSA-PSS with SHA-512 and a 64-byte salt.
pub(super) static RSA_PSS_SHA512: Rsa = Rsa(SignatureAlgorithm::RsaPssSha512);
/// RSASSA-PKCS1-v1_5 with SHA-256.
pub(super) static RSA_PKCS1_SHA256: Rsa = Rsa(SignatureAlgorithm::RsaPkcs1v15Sha256);
/// RSASSA-PKCS1-v1_5 with SHA-1.
pub(super) static RSA_PKCS1_SHA1: Rsa = Rsa(SignatureAlgorithm::RsaPkcs1v15Sha1);

/// The smallest RSA modulus accepted, in bits.
const RSA_MIN_BITS: u32 = 2048;

/// The provider's random source as the `rand_core` generator that `rsa`
/// takes.
struct Rng<'a>(&'a dyn SecureRandom);

impl TryRng for Rng<'_> {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, CryptoError> {
        let mut bytes = [0; 4];
        self.0.fill(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, CryptoError> {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fill(dst)
    }
}

impl TryCryptoRng for Rng<'_> {}

/// An RSA algorithm.
#[derive(Debug)]
pub(super) struct Rsa(SignatureAlgorithm);

impl SignatureScheme for Rsa {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0
    }

    fn signing_key(
        &self,
        format: PrivateKeyFormat,
        key: &[u8],
    ) -> Result<Box<dyn SigningKey>, CryptoError> {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        use rsa::pkcs8::DecodePrivateKey;
        let key = match format {
            PrivateKeyFormat::Pkcs8Der => rsa::PrivateKey::from_pkcs8_der(key).ok(),
            PrivateKeyFormat::Pkcs1Der => rsa::PrivateKey::from_pkcs1_der(key).ok(),
            _ => return Err(CryptoError::Unsupported),
        }
        .ok_or(CryptoError::InvalidKey)?;
        if key.n().bit_width() < RSA_MIN_BITS {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Box::new(RsaSigningKey {
            algorithm: self.0,
            key,
        }))
    }

    fn verifying_key(
        &self,
        format: PublicKeyFormat,
        key: &[u8],
    ) -> Result<Box<dyn VerifyingKey>, CryptoError> {
        use rsa::pkcs1::DecodeRsaPublicKey;
        use rsa::pkcs8::DecodePublicKey;
        let key = match format {
            PublicKeyFormat::SpkiDer => rsa::PublicKey::from_public_key_der(key).ok(),
            PublicKeyFormat::Pkcs1Der => rsa::PublicKey::from_pkcs1_der(key).ok(),
            _ => return Err(CryptoError::Unsupported),
        }
        .ok_or(CryptoError::InvalidKey)?;
        if key.n().bit_width() < RSA_MIN_BITS {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Box::new(RsaVerifyingKey {
            algorithm: self.0,
            key,
        }))
    }
}

/// An RSA private key, which `rsa` clears when dropped.
struct RsaSigningKey {
    algorithm: SignatureAlgorithm,
    key: rsa::PrivateKey,
}

impl SigningKey for RsaSigningKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut rng = Rng(&OsRandom);
        let result = match self.algorithm {
            SignatureAlgorithm::RsaPssSha512 => self
                .key
                .pss_sign_with_rng::<sha2::Sha512, _>(&mut rng, message),
            SignatureAlgorithm::RsaPkcs1v15Sha256 => self
                .key
                .pkcs1v15_sign_with_rng::<sha2::Sha256, _>(&mut rng, message),
            SignatureAlgorithm::RsaPkcs1v15Sha1 => self
                .key
                .pkcs1v15_sign_with_rng::<sha1::Sha1, _>(&mut rng, message),
            _ => return Err(CryptoError::Unsupported),
        };
        result.map_err(|e| match e {
            rsa::Error::Rng => CryptoError::Random,
            _ => CryptoError::InvalidKey,
        })
    }

    fn verifying_key(&self) -> Box<dyn VerifyingKey> {
        Box::new(RsaVerifyingKey {
            algorithm: self.algorithm,
            key: self.key.to_public_key(),
        })
    }
}

impl fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigningKey")
            .field("algorithm", &self.algorithm)
            .field("bits", &(self.key.size() * 8))
            .finish_non_exhaustive()
    }
}

/// An RSA public key.
struct RsaVerifyingKey {
    algorithm: SignatureAlgorithm,
    key: rsa::PublicKey,
}

impl VerifyingKey for RsaVerifyingKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        // `pss_verify` requires a salt as long as the digest: 64 bytes.
        let result = match self.algorithm {
            SignatureAlgorithm::RsaPssSha512 => {
                self.key.pss_verify::<sha2::Sha512>(message, signature)
            }
            SignatureAlgorithm::RsaPkcs1v15Sha256 => {
                self.key.pkcs1v15_verify::<sha2::Sha256>(message, signature)
            }
            SignatureAlgorithm::RsaPkcs1v15Sha1 => {
                self.key.pkcs1v15_verify::<sha1::Sha1>(message, signature)
            }
            _ => return Err(CryptoError::Unsupported),
        };
        result.map_err(|_| CryptoError::BadSignature)
    }
}

impl fmt::Debug for RsaVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaVerifyingKey")
            .field("algorithm", &self.algorithm)
            .field("bits", &(self.key.size() * 8))
            .finish_non_exhaustive()
    }
}

/// An ECDSA algorithm over the curve of `$krate`.
macro_rules! ecdsa {
    ($scheme:ident, $signing:ident, $verifying:ident, $krate:ident, $alg:expr) => {
        #[derive(Debug)]
        pub(super) struct $scheme;

        impl SignatureScheme for $scheme {
            fn algorithm(&self) -> SignatureAlgorithm {
                $alg
            }

            fn signing_key(
                &self,
                format: PrivateKeyFormat,
                key: &[u8],
            ) -> Result<Box<dyn SigningKey>, CryptoError> {
                use $krate::pkcs8::DecodePrivateKey;
                let key = match format {
                    PrivateKeyFormat::Pkcs8Der => $krate::ecdsa::SigningKey::from_pkcs8_der(key)
                        .map_err(|_| CryptoError::InvalidKey)?,
                    PrivateKeyFormat::Sec1Der => $krate::SecretKey::from_sec1_der(key)
                        .map(Into::into)
                        .map_err(|_| CryptoError::InvalidKey)?,
                    _ => return Err(CryptoError::Unsupported),
                };
                Ok(Box::new($signing(key)))
            }

            fn verifying_key(
                &self,
                format: PublicKeyFormat,
                key: &[u8],
            ) -> Result<Box<dyn VerifyingKey>, CryptoError> {
                use $krate::pkcs8::DecodePublicKey;
                let key = match format {
                    PublicKeyFormat::SpkiDer => {
                        $krate::ecdsa::VerifyingKey::from_public_key_der(key).ok()
                    }
                    PublicKeyFormat::Raw => $krate::ecdsa::VerifyingKey::from_sec1_bytes(key).ok(),
                    _ => return Err(CryptoError::Unsupported),
                }
                .ok_or(CryptoError::InvalidKey)?;
                Ok(Box::new($verifying(key)))
            }
        }

        /// An ECDSA private key, which the crate clears when dropped.
        struct $signing($krate::ecdsa::SigningKey);

        impl SigningKey for $signing {
            fn algorithm(&self) -> SignatureAlgorithm {
                $alg
            }

            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
                use $krate::ecdsa::signature::Signer;
                let signature: $krate::ecdsa::Signature = self
                    .0
                    .try_sign(message)
                    .map_err(|_| CryptoError::InvalidKey)?;
                Ok(signature.to_bytes().to_vec())
            }

            fn verifying_key(&self) -> Box<dyn VerifyingKey> {
                Box::new($verifying(*self.0.verifying_key()))
            }
        }

        impl fmt::Debug for $signing {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($signing)).finish_non_exhaustive()
            }
        }

        /// An ECDSA public key.
        #[derive(Debug)]
        struct $verifying($krate::ecdsa::VerifyingKey);

        impl VerifyingKey for $verifying {
            fn algorithm(&self) -> SignatureAlgorithm {
                $alg
            }

            fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
                use $krate::ecdsa::signature::Verifier;
                // The fixed-length `r || s` only: a DER signature has
                // another length and fails here.
                let signature = $krate::ecdsa::Signature::from_slice(signature)
                    .map_err(|_| CryptoError::BadSignature)?;
                self.0
                    .verify(message, &signature)
                    .map_err(|_| CryptoError::BadSignature)
            }
        }
    };
}

ecdsa!(
    EcdsaP256,
    EcdsaP256SigningKey,
    EcdsaP256VerifyingKey,
    p256,
    SignatureAlgorithm::EcdsaP256Sha256
);
ecdsa!(
    EcdsaP384,
    EcdsaP384SigningKey,
    EcdsaP384VerifyingKey,
    p384,
    SignatureAlgorithm::EcdsaP384Sha384
);

/// Ed25519.
#[derive(Debug)]
pub(super) struct Ed25519;

impl SignatureScheme for Ed25519 {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ed25519
    }

    fn signing_key(
        &self,
        format: PrivateKeyFormat,
        key: &[u8],
    ) -> Result<Box<dyn SigningKey>, CryptoError> {
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        let key = match format {
            PrivateKeyFormat::Pkcs8Der => ed25519_dalek::SigningKey::from_pkcs8_der(key)
                .map_err(|_| CryptoError::InvalidKey)?,
            PrivateKeyFormat::Raw => {
                let seed = <&[u8; 32]>::try_from(key).map_err(|_| CryptoError::InvalidKey)?;
                ed25519_dalek::SigningKey::from_bytes(seed)
            }
            _ => return Err(CryptoError::Unsupported),
        };
        Ok(Box::new(Ed25519SigningKey(key)))
    }

    fn verifying_key(
        &self,
        format: PublicKeyFormat,
        key: &[u8],
    ) -> Result<Box<dyn VerifyingKey>, CryptoError> {
        use ed25519_dalek::pkcs8::DecodePublicKey;
        let key = match format {
            PublicKeyFormat::SpkiDer => ed25519_dalek::VerifyingKey::from_public_key_der(key)
                .map_err(|_| CryptoError::InvalidKey)?,
            PublicKeyFormat::Raw => {
                let bytes = <&[u8; 32]>::try_from(key).map_err(|_| CryptoError::InvalidKey)?;
                ed25519_dalek::VerifyingKey::from_bytes(bytes)
                    .map_err(|_| CryptoError::InvalidKey)?
            }
            _ => return Err(CryptoError::Unsupported),
        };
        Ok(Box::new(Ed25519VerifyingKey(key)))
    }
}

/// An Ed25519 private key, which the crate clears when dropped.
struct Ed25519SigningKey(ed25519_dalek::SigningKey);

impl SigningKey for Ed25519SigningKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ed25519
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        use ed25519_dalek::Signer;
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn verifying_key(&self) -> Box<dyn VerifyingKey> {
        Box::new(Ed25519VerifyingKey(self.0.verifying_key()))
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey").finish_non_exhaustive()
    }
}

/// An Ed25519 public key.
#[derive(Debug)]
struct Ed25519VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey for Ed25519VerifyingKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ed25519
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let signature = ed25519_dalek::Signature::from_slice(signature)
            .map_err(|_| CryptoError::BadSignature)?;
        self.0
            .verify_strict(message, &signature)
            .map_err(|_| CryptoError::BadSignature)
    }
}
