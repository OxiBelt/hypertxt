//! HMAC (RFC 2104) over the hashes of a provider.

use alloc::boxed::Box;
use alloc::vec;
use core::fmt;

use zeroize::Zeroizing;

use super::{HashAlgorithm, HashContext, HashFunction, Output, constant_time_eq};

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// An HMAC key: the hash states after the inner and outer padded keys, so
/// that each MAC hashes only the message and the inner digest.
pub struct HmacKey {
    algorithm: HashAlgorithm,
    inner: Box<dyn HashContext>,
    outer: Box<dyn HashContext>,
}

impl HmacKey {
    /// Sets up `key` for HMAC with `hash` (RFC 2104 §2). A key longer than
    /// a block is hashed first; keys of any length are accepted, as some
    /// protocols derive short ones. A key that is a shared secret should be
    /// random and at least as long as the hash output (RFC 2104 §3), for
    /// example 32 bytes for `hmac-sha256` in RFC 9421.
    pub fn new(hash: &dyn HashFunction, key: &[u8]) -> Self {
        let algorithm = hash.algorithm();
        let block_len = algorithm.block_len();
        let mut block = Zeroizing::new(vec![0u8; block_len]);
        if key.len() > block_len {
            let digest = hash.hash(key);
            block[..digest.as_bytes().len()].copy_from_slice(digest.as_bytes());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        for b in block.iter_mut() {
            *b ^= IPAD;
        }
        let mut inner = hash.start();
        inner.update(&block);
        for b in block.iter_mut() {
            *b ^= IPAD ^ OPAD;
        }
        let mut outer = hash.start();
        outer.update(&block);
        Self {
            algorithm,
            inner,
            outer,
        }
    }

    /// The hash algorithm of the key.
    pub fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// Starts an incremental MAC computation.
    pub fn start(&self) -> HmacContext {
        HmacContext {
            inner: self.inner.fork(),
            outer: self.outer.fork(),
        }
    }

    /// Computes the MAC of the concatenation of `parts`.
    pub fn sign(&self, parts: &[&[u8]]) -> Output {
        let mut ctx = self.start();
        for part in parts {
            ctx.update(part);
        }
        ctx.finish()
    }

    /// Whether `tag` is the MAC of the concatenation of `parts`, compared
    /// in constant time. A truncated tag does not verify.
    pub fn verify(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        constant_time_eq(self.sign(parts).as_bytes(), tag)
    }
}

impl fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// An incremental HMAC computation.
pub struct HmacContext {
    inner: Box<dyn HashContext>,
    outer: Box<dyn HashContext>,
}

impl HmacContext {
    /// Adds `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Returns the MAC of the message.
    pub fn finish(self) -> Output {
        let inner = self.inner.finish();
        let mut outer = self.outer;
        outer.update(inner.as_bytes());
        outer.finish()
    }
}

impl fmt::Debug for HmacContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacContext").finish_non_exhaustive()
    }
}
