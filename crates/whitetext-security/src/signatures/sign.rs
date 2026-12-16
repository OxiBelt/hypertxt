//! Creating a signature (RFC 9421 §3.1).

use alloc::vec::Vec;

use whitetext_core::header::HeaderValue;
use whitetext_core::sf::Key;

use super::base::{Config, signature_base};
use super::fields::{SignatureField, SignatureInputField};
use super::message::Message;
use super::params::SignatureParams;
use super::{Algorithm, Error};
use crate::crypto::{self, HashAlgorithm, HmacKey};

/// The key a signature is created with.
#[derive(Clone, Copy, Debug)]
pub enum SignKey<'a> {
    /// A private key of the crypto provider, for an asymmetric algorithm.
    Asymmetric(&'a dyn crypto::SigningKey),
    /// A shared secret, for `hmac-sha256` (RFC 9421 §3.3.3): an HMAC key
    /// with SHA-256.
    Hmac(&'a HmacKey),
}

impl SignKey<'_> {
    /// The registered algorithm of the key; fails with
    /// [`Error::AlgorithmNotAllowed`] for a key without one (RSA with
    /// SHA-1, HMAC with another hash than SHA-256).
    pub fn algorithm(&self) -> Result<Algorithm, Error> {
        match self {
            Self::Asymmetric(key) => Algorithm::from_signature_algorithm(key.algorithm()),
            Self::Hmac(key) => {
                (key.algorithm() == HashAlgorithm::Sha256).then_some(Algorithm::HmacSha256)
            }
        }
        .ok_or(Error::AlgorithmNotAllowed)
    }
}

/// A signature and its label and parameters, which build the
/// `Signature-Input` and `Signature` fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageSignature {
    label: Key,
    params: SignatureParams,
    signature: Vec<u8>,
}

impl MessageSignature {
    /// The label.
    pub fn label(&self) -> &Key {
        &self.label
    }

    /// The signature parameters.
    pub fn params(&self) -> &SignatureParams {
        &self.params
    }

    /// The signature.
    pub fn signature_bytes(&self) -> &[u8] {
        &self.signature
    }

    /// A `Signature-Input` field value with this signature alone.
    pub fn signature_input(&self) -> Result<HeaderValue, Error> {
        let mut field = SignatureInputField::new();
        field.insert(self.label.clone(), self.params.clone());
        field.to_header_value()
    }

    /// A `Signature` field value with this signature alone.
    pub fn signature(&self) -> Result<HeaderValue, Error> {
        let mut field = SignatureField::new();
        field.insert(self.label.clone(), self.signature.clone());
        field.to_header_value()
    }

    /// Adds the signature to fields that hold others; its label must not
    /// be among theirs (RFC 9421 §4). The label of a field that is
    /// already there is refused with [`Error::InvalidField`].
    pub fn add_to(
        &self,
        input: &mut SignatureInputField,
        signatures: &mut SignatureField,
    ) -> Result<(), Error> {
        let label = self.label.as_str();
        if input.get(label).is_some() || signatures.get(label).is_some() {
            return Err(Error::InvalidField("label already in use"));
        }
        input.insert(self.label.clone(), self.params.clone());
        signatures.insert(self.label.clone(), self.signature.clone());
        Ok(())
    }
}

/// Signs `message` with `key` under `label` (RFC 9421 §3.1).
///
/// `params` holds the covered components and parameters, which the caller
/// chooses: RFC 9421 recommends `created` and, in a request, some of
/// `@method`, `@authority` and `@target-uri`. When `params` has `alg`, it
/// must name the key's algorithm. The signature base is created as
/// [`signature_base`] does, then signed: by the key of the crypto
/// provider, or with HMAC-SHA256.
pub fn sign(
    message: &Message<'_>,
    label: Key,
    params: SignatureParams,
    key: SignKey<'_>,
    config: &Config,
) -> Result<MessageSignature, Error> {
    let algorithm = key.algorithm()?;
    if params.algorithm()?.is_some_and(|alg| alg != algorithm) {
        return Err(Error::AlgorithmMismatch);
    }
    let base = signature_base(message, &params, config)?;
    let signature = match key {
        SignKey::Asymmetric(key) => key.sign(base.as_bytes())?,
        SignKey::Hmac(key) => key.sign(&[base.as_bytes()]).as_bytes().to_vec(),
    };
    Ok(MessageSignature {
        label,
        params,
        signature,
    })
}
