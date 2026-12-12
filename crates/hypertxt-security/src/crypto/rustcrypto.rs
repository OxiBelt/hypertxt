//! A [`CryptoProvider`] built on the RustCrypto crates (`md-5`, `sha1`,
//! `sha2`, `aes-gcm`, `rsa`, `p256`, `p384`, `p521`, `ed25519-dalek`,
//! `crypto-bigint`) and the operating system's random numbers
//! (`getrandom`).

use alloc::boxed::Box;

use aes_gcm::aead::{AeadInOut, KeyInit};
use sha2::Digest;

use super::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, Aead, AeadAlgorithm, AeadKey, CryptoError, CryptoProvider,
    HashAlgorithm, HashContext, HashFunction, Output, SecureRandom,
};

mod pake;
mod pake_dl;
#[cfg(test)]
pub(crate) mod pake_tests;
#[cfg(test)]
pub(crate) mod pake_vectors;
mod signature;

/// The RustCrypto provider: every [`HashAlgorithm`], [`AeadAlgorithm`],
/// [`SignatureAlgorithm`](super::SignatureAlgorithm) and
/// [`KamGroupId`](super::pake::KamGroupId), and `getrandom` for random
/// bytes.
pub fn provider() -> &'static CryptoProvider {
    static PROVIDER: CryptoProvider = CryptoProvider {
        hashes: &[
            &RcHash(HashAlgorithm::Md5),
            &RcHash(HashAlgorithm::Sha1),
            &RcHash(HashAlgorithm::Sha256),
            &RcHash(HashAlgorithm::Sha384),
            &RcHash(HashAlgorithm::Sha512),
            &RcHash(HashAlgorithm::Sha512_256),
        ],
        aeads: &[&Aes128Gcm],
        signatures: &[
            &signature::RSA_PSS_SHA512,
            &signature::RSA_PKCS1_SHA256,
            &signature::RSA_PKCS1_SHA1,
            &signature::EcdsaP256,
            &signature::EcdsaP384,
            &signature::Ed25519,
        ],
        kam_groups: &[
            &pake_dl::MODP2048,
            &pake_dl::MODP4096,
            &pake::P256,
            &pake::P521,
        ],
        random: &OsRandom,
    };
    &PROVIDER
}

#[derive(Debug)]
struct RcHash(HashAlgorithm);

impl HashFunction for RcHash {
    fn algorithm(&self) -> HashAlgorithm {
        self.0
    }

    fn start(&self) -> Box<dyn HashContext> {
        match self.0 {
            HashAlgorithm::Md5 => Box::new(Ctx(md5::Md5::new())),
            HashAlgorithm::Sha1 => Box::new(Ctx(sha1::Sha1::new())),
            HashAlgorithm::Sha256 => Box::new(Ctx(sha2::Sha256::new())),
            HashAlgorithm::Sha384 => Box::new(Ctx(sha2::Sha384::new())),
            HashAlgorithm::Sha512 => Box::new(Ctx(sha2::Sha512::new())),
            HashAlgorithm::Sha512_256 => Box::new(Ctx(sha2::Sha512_256::new())),
        }
    }
}

#[derive(Clone)]
struct Ctx<D>(D);

impl<D: Digest + Clone + Send + Sync + 'static> HashContext for Ctx<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }

    fn finish(self: Box<Self>) -> Output {
        Output::new(&self.0.finalize())
    }

    fn fork(&self) -> Box<dyn HashContext> {
        Box::new(self.clone())
    }
}

#[derive(Debug)]
struct Aes128Gcm;

impl Aead for Aes128Gcm {
    fn algorithm(&self) -> AeadAlgorithm {
        AeadAlgorithm::Aes128Gcm
    }

    fn key(&self, key: &[u8]) -> Result<Box<dyn AeadKey>, CryptoError> {
        let cipher =
            aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Box::new(Aes128GcmKey(cipher)))
    }
}

struct Aes128GcmKey(aes_gcm::Aes128Gcm);

impl AeadKey for Aes128GcmKey {
    fn seal(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
        let tag = self
            .0
            .encrypt_inout_detached(nonce.into(), aad, in_out.into())
            .map_err(|_| CryptoError::InvalidLength)?;
        Ok(tag.into())
    }

    fn open(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        self.0
            .decrypt_inout_detached(nonce.into(), aad, in_out.into(), tag.into())
            .map_err(|_| CryptoError::Decrypt)
    }
}

#[derive(Debug)]
struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&self, dest: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::fill(dest).map_err(|_| CryptoError::Random)
    }
}
