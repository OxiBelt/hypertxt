//! Verifying a signature (RFC 9421 §3.2).

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::sf::{Dictionary, Key};

use super::base::{Config, signature_base};
use super::component::ComponentId;
use super::fields::{SignatureField, SignatureInputField, params_of, signature_of};
use super::message::Message;
use super::params::SignatureParams;
use super::{Algorithm, Error, SIGNATURE, SIGNATURE_INPUT};
use crate::crypto::{self, HashAlgorithm, HmacKey};

/// The key a signature is verified with.
#[derive(Clone, Copy, Debug)]
pub enum VerifyKey<'a> {
    /// A public key of the crypto provider, for an asymmetric algorithm.
    Asymmetric(&'a dyn crypto::VerifyingKey),
    /// A shared secret, for `hmac-sha256`: an HMAC key with SHA-256.
    Hmac(&'a HmacKey),
}

impl VerifyKey<'_> {
    /// The registered algorithm of the key; fails with
    /// [`Error::AlgorithmNotAllowed`] for a key without one.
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

/// The verifier's keys (RFC 9421 §3.2 step 5).
///
/// The verifier decides which keys it trusts for a message; a key that
/// it does not know or trust fails the verification. The key's own
/// algorithm is the one used, and it must match `alg` when the signature
/// has one (§3.2 step 6).
///
/// `keyid` and `alg` come from the message, which the verifier does not
/// trust yet: they may select among keys the verifier holds, but never
/// decide what a key is. In particular a lookup must not build an HMAC key
/// from the bytes of a public key because `alg` says `hmac-sha256`, which
/// would let anyone who knows the public key sign (§7.3.6).
///
/// The crate keeps no state between verifications: a `nonce` the policy
/// requires unique (§3.2.1, §7.2.2) is for the caller to check and record
/// after [`verify`] returns, from [`Verified::params`]. Signatures are not
/// unique to their message (ECDSA accepts high and low `s`), so they must
/// not serve as replay-cache keys.
pub trait KeyLookup {
    /// The key for the signature's `keyid` and `alg` parameters, either
    /// of which can be absent; `None` when there is no trusted key.
    fn lookup(&self, keyid: Option<&str>, alg: Option<Algorithm>) -> Option<VerifyKey<'_>>;
}

/// The verifier's requirements (RFC 9421 §3.2.1) besides the key.
///
/// The defaults: every registered algorithm is allowed, no component is
/// required, `created` is optional, there is no maximum age, a creation
/// time up to 60 seconds after `now` is tolerated, a passed `expires` time
/// fails, and the [`Config`] defaults bound the work. Applications should
/// require the components they rely on and a maximum age.
#[derive(Clone, Debug)]
pub struct VerifyPolicy {
    now: i64,
    config: Config,
    allowed: Vec<Algorithm>,
    required: Vec<ComponentId>,
    require_created: bool,
    max_age: Option<u64>,
    max_skew: u64,
    tag: Option<String>,
}

impl VerifyPolicy {
    /// The default clock skew tolerated for `created`, in seconds.
    pub const DEFAULT_MAX_SKEW: u64 = 60;

    /// The default policy at the time `now`, in seconds since the Unix
    /// epoch.
    pub fn new(now: i64) -> Self {
        Self {
            now,
            config: Config::new(),
            allowed: Algorithm::ALL.to_vec(),
            required: Vec::new(),
            require_created: false,
            max_age: None,
            max_skew: Self::DEFAULT_MAX_SKEW,
            tag: None,
        }
    }

    /// Sets the configuration: Structured Field types and bounds.
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Allows only `algorithms`.
    pub fn with_algorithms(mut self, algorithms: &[Algorithm]) -> Self {
        self.allowed = algorithms.to_vec();
        self
    }

    /// Requires the signature to cover `component`.
    pub fn with_required(mut self, component: ComponentId) -> Self {
        self.required.push(component);
        self
    }

    /// Requires `created`.
    pub fn with_created_required(mut self) -> Self {
        self.require_created = true;
        self
    }

    /// Requires `created` and refuses signatures created more than
    /// `seconds` before the verification time.
    pub fn with_max_age(mut self, seconds: u64) -> Self {
        self.require_created = true;
        self.max_age = Some(seconds);
        self
    }

    /// Sets the clock skew tolerated for `created` after the verification
    /// time, in seconds.
    pub fn with_max_skew(mut self, seconds: u64) -> Self {
        self.max_skew = seconds;
        self
    }

    /// Requires the `tag` parameter to be `tag`.
    pub fn with_tag(mut self, tag: &str) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The checks of the parameters alone (§3.2 step 4), before any key or
    /// cryptography.
    fn check_params(&self, params: &SignatureParams) -> Result<Option<Algorithm>, Error> {
        for required in &self.required {
            if !params.components().contains(required) {
                return Err(Error::MissingRequiredComponent(required.describe()));
            }
        }
        if let Some(tag) = &self.tag
            && params.tag() != Some(tag.as_str())
        {
            return Err(Error::TagMismatch);
        }
        let now = i128::from(self.now);
        match params.created() {
            Some(created) => {
                let created = i128::from(created);
                if created > now + i128::from(self.max_skew) {
                    return Err(Error::CreatedInFuture);
                }
                if self
                    .max_age
                    .is_some_and(|max| now - created > i128::from(max))
                {
                    return Err(Error::TooOld);
                }
            }
            None if self.require_created => return Err(Error::MissingCreated),
            None => {}
        }
        if params
            .expires()
            .is_some_and(|expires| now > i128::from(expires))
        {
            return Err(Error::Expired);
        }
        let alg = params.algorithm()?;
        if alg.is_some_and(|alg| !self.allowed.contains(&alg)) {
            return Err(Error::AlgorithmNotAllowed);
        }
        Ok(alg)
    }
}

/// A verified signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    label: Key,
    params: SignatureParams,
    algorithm: Algorithm,
}

impl Verified {
    /// The label.
    pub fn label(&self) -> &Key {
        &self.label
    }

    /// The signature parameters: what the signature covers and when it
    /// was created.
    pub fn params(&self) -> &SignatureParams {
        &self.params
    }

    /// The algorithm the signature was verified with.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

/// Verifies a signature of `message` (RFC 9421 §3.2), reading the
/// `Signature-Input` and `Signature` header fields of the message.
///
/// With a `label`, the signature of that label is verified. Without one,
/// the labels of `Signature-Input` are tried in field order and the first
/// signature that verifies is returned; when none does, the error of the
/// first label is. Both fields must parse as Dictionaries of at most
/// [`Config::max_labels`](super::Config::max_labels) members, but only the
/// signatures tried are read further: a member that another party added,
/// with components or parameters this crate does not know (RFC 9421 §6.4,
/// §6.5), does not fail the verification of the others. A label tried
/// must be in both fields ([`Error::UnmatchedLabel`]).
pub fn verify(
    message: &Message<'_>,
    label: Option<&str>,
    keys: &dyn KeyLookup,
    policy: &VerifyPolicy,
) -> Result<Verified, Error> {
    let config = &policy.config;
    let headers = message.headers();
    let input = Dictionary::parse_lines(headers.get_all(SIGNATURE_INPUT.as_str()))?;
    let signatures = Dictionary::parse_lines(headers.get_all(SIGNATURE.as_str()))?;
    if input.len() > config.max_labels() || signatures.len() > config.max_labels() {
        return Err(Error::TooManyLabels);
    }
    select(input.iter(), label, |key, member| {
        let params = params_of(member, config.max_components())?;
        let signature = signatures
            .get(key.as_str())
            .ok_or(Error::UnmatchedLabel)
            .and_then(signature_of)?;
        verify_one(message, key, &params, signature, keys, policy)
    })
}

/// Verifies a signature of `message` (RFC 9421 §3.2) from fields the
/// caller parsed: for example from the trailers, where a signer can send
/// them (RFC 9421 §4.1). See [`verify`].
pub fn verify_with_fields(
    message: &Message<'_>,
    input: &SignatureInputField,
    signatures: &SignatureField,
    label: Option<&str>,
    keys: &dyn KeyLookup,
    policy: &VerifyPolicy,
) -> Result<Verified, Error> {
    select(input.iter(), label, |key, params| {
        let signature = signatures.get(key.as_str()).ok_or(Error::UnmatchedLabel)?;
        verify_one(message, key, params, signature, keys, policy)
    })
}

/// Verifies the entry of `label`, or else tries the entries in order and
/// returns the first that verifies or the first error.
fn select<'a, T: 'a>(
    mut entries: impl Iterator<Item = (&'a Key, &'a T)>,
    label: Option<&str>,
    mut verify: impl FnMut(&Key, &T) -> Result<Verified, Error>,
) -> Result<Verified, Error> {
    if let Some(label) = label {
        let (key, value) = entries
            .find(|(k, _)| k.as_str() == label)
            .ok_or(Error::MissingSignature)?;
        return verify(key, value);
    }
    let mut first_error = None;
    for (key, value) in entries {
        match verify(key, value) {
            Ok(verified) => return Ok(verified),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    Err(first_error.unwrap_or(Error::MissingSignature))
}

/// §3.2 steps 4 to 9 for one signature.
fn verify_one(
    message: &Message<'_>,
    label: &Key,
    params: &SignatureParams,
    signature: &[u8],
    keys: &dyn KeyLookup,
    policy: &VerifyPolicy,
) -> Result<Verified, Error> {
    let alg = policy.check_params(params)?;
    let key = keys.lookup(params.keyid(), alg).ok_or(Error::UnknownKey)?;
    let algorithm = key.algorithm()?;
    if !policy.allowed.contains(&algorithm) {
        return Err(Error::AlgorithmNotAllowed);
    }
    if alg.is_some_and(|alg| alg != algorithm) {
        return Err(Error::AlgorithmMismatch);
    }
    let base = signature_base(message, params, &policy.config)?;
    let valid = match key {
        VerifyKey::Asymmetric(key) => key.verify(base.as_bytes(), signature).is_ok(),
        // Compared in constant time.
        VerifyKey::Hmac(key) => key.verify(&[base.as_bytes()], signature),
    };
    if !valid {
        return Err(Error::BadSignature);
    }
    Ok(Verified {
        label: label.clone(),
        params: params.clone(),
        algorithm,
    })
}
