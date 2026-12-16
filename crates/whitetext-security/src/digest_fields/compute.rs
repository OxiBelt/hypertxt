//! Computing digests and verifying received fields (RFC 9530 §2, §3,
//! §6.6, §6.7).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::header::HeaderValue;
use whitetext_core::sf::Dictionary;

use super::field::digest_dictionary;
use super::{Algorithm, DigestField, Error};
use crate::crypto::{CryptoError, CryptoProvider, HashContext, Output, constant_time_eq};

/// An incremental digest computation over one or more supported
/// algorithms.
///
/// The caller feeds it the bytes the field covers, in order: the content
/// for `Content-Digest`, the selected representation data for
/// `Repr-Digest` (see the [module documentation](super)).
pub struct DigestHasher {
    contexts: Vec<(Algorithm, Box<dyn HashContext>)>,
}

impl DigestHasher {
    /// Starts computing `algorithms` with the hashes of `provider`.
    /// Repeated algorithms are computed once.
    ///
    /// Fails with [`Error::Deprecated`] for a deprecated algorithm, with
    /// [`Error::NoAlgorithm`] when `algorithms` is empty and with
    /// [`Error::Crypto`] when the provider lacks a hash.
    pub fn new(provider: &CryptoProvider, algorithms: &[Algorithm]) -> Result<Self, Error> {
        let mut contexts: Vec<(Algorithm, Box<dyn HashContext>)> = Vec::new();
        for &algorithm in algorithms {
            if contexts.iter().any(|(a, _)| *a == algorithm) {
                continue;
            }
            let hash = algorithm
                .hash_algorithm()
                .ok_or(Error::Deprecated(algorithm))?;
            contexts.push((algorithm, provider.hash(hash)?.start()));
        }
        if contexts.is_empty() {
            return Err(Error::NoAlgorithm);
        }
        Ok(Self { contexts })
    }

    /// Starts computing the supported algorithms of a received field that
    /// `provider` has, to verify it with [`DigestField::verify`].
    ///
    /// Fails with [`Error::NoAlgorithm`] when the field has no supported
    /// algorithm (it is empty or has deprecated ones only), and with
    /// [`Error::Crypto`] when the provider has none of them. These are the
    /// cases [`DigestField::verify`] reports as
    /// [`VerifyError::NoSupportedDigest`] and [`VerifyError::NotComputed`]:
    /// the field cannot be verified, and the caller's policy decides.
    pub fn for_field(provider: &CryptoProvider, field: &DigestField) -> Result<Self, Error> {
        let mut contexts: Vec<(Algorithm, Box<dyn HashContext>)> = Vec::new();
        let mut supported = false;
        for algorithm in field.algorithms() {
            let Some(hash) = algorithm.hash_algorithm() else {
                continue;
            };
            supported = true;
            if let Ok(function) = provider.hash(hash) {
                contexts.push((algorithm, function.start()));
            }
        }
        if !supported {
            return Err(Error::NoAlgorithm);
        }
        if contexts.is_empty() {
            return Err(Error::Crypto(CryptoError::Unsupported));
        }
        Ok(Self { contexts })
    }

    /// Starts computing every supported algorithm that `provider` has, for
    /// a field that is not known yet, such as one sent in the trailer
    /// section. Fails with [`Error::NoAlgorithm`] when the provider has
    /// none of them.
    pub fn supported_by(provider: &CryptoProvider) -> Result<Self, Error> {
        let contexts: Vec<(Algorithm, Box<dyn HashContext>)> = Algorithm::SUPPORTED
            .iter()
            .filter_map(|&algorithm| {
                let hash = provider.hash(algorithm.hash_algorithm()?).ok()?;
                Some((algorithm, hash.start()))
            })
            .collect();
        if contexts.is_empty() {
            return Err(Error::NoAlgorithm);
        }
        Ok(Self { contexts })
    }

    /// The algorithms being computed.
    pub fn algorithms(&self) -> impl ExactSizeIterator<Item = Algorithm> + '_ {
        self.contexts.iter().map(|(a, _)| *a)
    }

    /// Adds `data` to the input of every algorithm.
    pub fn update(&mut self, data: &[u8]) {
        for (_, context) in &mut self.contexts {
            context.update(data);
        }
    }

    /// The digests of the input so far.
    pub fn finish(self) -> Digests {
        let entries = self
            .contexts
            .into_iter()
            .map(|(a, context)| (a, context.finish()))
            .collect();
        Digests { entries }
    }
}

impl fmt::Debug for DigestHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestHasher")
            .field("algorithms", &self.algorithms().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Digests computed by a [`DigestHasher`]: at least one, each of a
/// supported algorithm, in the order the algorithms were given.
#[derive(Clone)]
pub struct Digests {
    entries: Vec<(Algorithm, Output)>,
}

impl Digests {
    /// Computes the digests of `data` in one call, as
    /// [`DigestHasher::new`], [`DigestHasher::update`] and
    /// [`DigestHasher::finish`] do.
    pub fn compute(
        provider: &CryptoProvider,
        algorithms: &[Algorithm],
        data: &[u8],
    ) -> Result<Self, Error> {
        let mut hasher = DigestHasher::new(provider, algorithms)?;
        hasher.update(data);
        Ok(hasher.finish())
    }

    /// Digests known in advance, such as those of a stored representation
    /// for the `Repr-Digest` of a response to `HEAD` or a `206`. Repeated
    /// algorithms keep the first digest.
    ///
    /// Fails with [`Error::Deprecated`] for a deprecated algorithm, with
    /// [`Error::InvalidDigest`] for a digest whose length is not the
    /// algorithm's, and with [`Error::NoAlgorithm`] when `known` is empty.
    pub fn from_known(known: &[(Algorithm, &[u8])]) -> Result<Self, Error> {
        let mut entries: Vec<(Algorithm, Output)> = Vec::new();
        for &(algorithm, digest) in known {
            let hash = algorithm
                .hash_algorithm()
                .ok_or(Error::Deprecated(algorithm))?;
            if digest.len() != hash.output_len() {
                return Err(Error::InvalidDigest(algorithm));
            }
            if !entries.iter().any(|(a, _)| *a == algorithm) {
                entries.push((algorithm, Output::new(digest)));
            }
        }
        if entries.is_empty() {
            return Err(Error::NoAlgorithm);
        }
        Ok(Self { entries })
    }

    /// The digest of `algorithm`, if it was computed.
    pub fn get(&self, algorithm: Algorithm) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(a, _)| *a == algorithm)
            .map(|(_, d)| d.as_bytes())
    }

    /// The digests, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (Algorithm, &[u8])> {
        self.entries.iter().map(|(a, d)| (*a, d.as_bytes()))
    }

    /// The number of digests.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are no digests; never the case for digests a
    /// [`DigestHasher`] computed.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The `Content-Digest` or `Repr-Digest` field as a Dictionary of
    /// Byte Sequences, in order.
    pub fn to_dictionary(&self) -> Dictionary {
        digest_dictionary(self.iter())
    }

    /// Serializes the field value canonically (RFC 9651 §4.1), for
    /// example `sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:`.
    pub fn serialize(&self) -> Result<String, Error> {
        Ok(self.to_dictionary().serialize()?)
    }

    /// The `Content-Digest` or `Repr-Digest` field value.
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        Ok(self.to_dictionary().to_header_value()?)
    }
}

impl fmt::Debug for Digests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// A successful verification by [`DigestField::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    matched: Vec<Algorithm>,
    unchecked: Vec<Algorithm>,
}

impl Verified {
    /// The supported algorithms whose digests matched, in field order: at
    /// least one.
    pub fn matched(&self) -> &[Algorithm] {
        &self.matched
    }

    /// The supported algorithms of the field that were not computed, so
    /// not checked, in field order. RFC 9530 §6.6 and §6.7 warn that
    /// skipping a stronger algorithm leaves room for a downgrade.
    pub fn unchecked(&self) -> &[Algorithm] {
        &self.unchecked
    }

    /// Whether every supported algorithm of the field was checked, which a
    /// strict recipient requires against the downgrade of RFC 9530 §6.6.
    pub fn is_complete(&self) -> bool {
        self.unchecked.is_empty()
    }
}

/// A failed verification by [`DigestField::verify`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The digest of a supported algorithm differs from the computed one,
    /// or has the wrong length for the algorithm. The first such algorithm
    /// in field order.
    Mismatch(Algorithm),
    /// The field has no digest of a supported algorithm: it is empty or
    /// has deprecated or unregistered ones only. RFC 9530 lets the
    /// recipient ignore digests; whether that is acceptable is its policy.
    NoSupportedDigest,
    /// The field has digests of supported algorithms, but none of them
    /// was computed.
    NotComputed,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch(a) => write!(f, "{a} digest mismatch"),
            Self::NoSupportedDigest => f.write_str("no digest of a supported algorithm"),
            Self::NotComputed => f.write_str("no digest of a computed algorithm"),
        }
    }
}

impl core::error::Error for VerifyError {}

impl DigestField {
    /// Checks the received digests against `computed`.
    ///
    /// Every supported algorithm of the field that was computed is
    /// compared, in constant time; a mismatch in any of them fails, even
    /// if another matched. Deprecated algorithms are never compared nor
    /// accepted. Succeeds when at least one digest matched and none
    /// differed; [`Verified::unchecked`] lists the supported algorithms
    /// that were not computed.
    pub fn verify(&self, computed: &Digests) -> Result<Verified, VerifyError> {
        let mut matched = Vec::new();
        let mut unchecked = Vec::new();
        let mut mismatch = None;
        let mut supported = false;
        for (algorithm, received) in self.iter() {
            if !algorithm.is_supported() {
                continue;
            }
            supported = true;
            match computed.get(algorithm) {
                Some(ours) if constant_time_eq(ours, received) => matched.push(algorithm),
                Some(_) => {
                    mismatch.get_or_insert(algorithm);
                }
                None => unchecked.push(algorithm),
            }
        }
        if let Some(algorithm) = mismatch {
            return Err(VerifyError::Mismatch(algorithm));
        }
        if !supported {
            return Err(VerifyError::NoSupportedDigest);
        }
        if matched.is_empty() {
            return Err(VerifyError::NotComputed);
        }
        Ok(Verified { matched, unchecked })
    }
}
