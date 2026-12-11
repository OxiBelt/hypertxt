//! The HOBA challenge, the to-be-signed blob and the client result (RFC
//! 7486 §2, §3).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use hypertxt_core::auth::{AuthData, AuthParam, Challenge, Credentials};
use hypertxt_core::encoding::{BASE64URL, BASE64URL_NOPAD};

use super::{
    Algorithm, CHALLENGE_LEN, Error, MAX_FIELD_LEN, MAX_RESULT_LEN, MAX_SIGNATURE_LEN, NONCE_LEN,
    SCHEME, check_field, check_origin, is_base64url, is_challenge,
};
use crate::crypto::{CryptoProvider, SigningKey, VerifyingKey, constant_time_eq};

/// A HOBA challenge (`WWW-Authenticate`, RFC 7486 §3): the `challenge`
/// to sign, the `max-age` of signatures in seconds, and an optional
/// `realm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HobaChallenge {
    challenge: String,
    max_age: u32,
    realm: Option<Vec<u8>>,
}

impl HobaChallenge {
    /// A fresh challenge: 256 random bits from the provider, in
    /// base64url without padding. RFC 7486 §3 requires a new challenge for
    /// every `401` response.
    pub fn new(provider: &CryptoProvider, max_age: u32) -> Result<Self, Error> {
        let mut bytes = [0u8; CHALLENGE_LEN];
        provider.random.fill(&mut bytes)?;
        Self::with_challenge(&BASE64URL_NOPAD.encode(&bytes), max_age)
    }

    /// A challenge with a given value, which must be unguessable (RFC 7486
    /// §2). Fails with [`Error::Malformed`] unless it is made of
    /// base64url characters (or base64's `+` and `/`), and with
    /// [`Error::TooLong`] past [`MAX_FIELD_LEN`].
    pub fn with_challenge(challenge: &str, max_age: u32) -> Result<Self, Error> {
        check_field(challenge, is_challenge)?;
        Ok(Self {
            challenge: String::from(challenge),
            max_age,
            realm: None,
        })
    }

    /// Adds a `realm`. Fails with [`Error::TooLong`] past
    /// [`MAX_FIELD_LEN`] octets, and with [`Error::Malformed`] for bytes a
    /// quoted string cannot hold.
    pub fn with_realm(mut self, realm: &[u8]) -> Result<Self, Error> {
        if realm.len() > MAX_FIELD_LEN {
            return Err(Error::TooLong);
        }
        AuthParam::quoted("realm", realm).map_err(|_| Error::Malformed)?;
        self.realm = Some(realm.to_vec());
        Ok(self)
    }

    /// Reads a challenge whose scheme is `HOBA`. `challenge` and `max-age`
    /// are required, `realm` optional, other parameters ignored.
    ///
    /// Fails with [`Error::NotHoba`] for another scheme, and with
    /// [`Error::Malformed`] or [`Error::TooLong`] for missing or invalid
    /// parameters.
    pub fn parse(challenge: &Challenge) -> Result<Self, Error> {
        if !challenge.scheme_is(SCHEME) {
            return Err(Error::NotHoba);
        }
        if !matches!(challenge.data(), AuthData::Params(_)) {
            return Err(Error::Malformed);
        }
        let value = challenge.param("challenge").ok_or(Error::Malformed)?;
        let value = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
        let max_age = challenge.param("max-age").ok_or(Error::Malformed)?;
        let out = Self::with_challenge(value, max_age_value(max_age)?)?;
        match challenge.realm() {
            Some(realm) => out.with_realm(realm),
            None => Ok(out),
        }
    }

    /// The challenge as a [`Challenge`]: `challenge`, `max-age`, then
    /// `realm` if any.
    pub fn to_challenge(&self) -> Result<Challenge, Error> {
        let mut params = alloc::vec![
            AuthParam::new("challenge", self.challenge.clone()).map_err(|_| Error::Malformed)?,
            AuthParam::new("max-age", self.max_age.to_string()).map_err(|_| Error::Malformed)?,
        ];
        if let Some(realm) = &self.realm {
            params.push(AuthParam::quoted("realm", realm.clone()).map_err(|_| Error::Malformed)?);
        }
        Challenge::new(SCHEME, AuthData::Params(params)).map_err(|_| Error::Malformed)
    }

    /// The challenge string.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// How long a signature of the challenge is accepted, in seconds from
    /// when the response was sent; 0 means one signature only.
    pub fn max_age(&self) -> u32 {
        self.max_age
    }

    /// The realm, if any.
    pub fn realm(&self) -> Option<&[u8]> {
        self.realm.as_deref()
    }
}

/// `max-age = 1*DIGIT`, at most `u32::MAX` seconds.
fn max_age_value(value: &[u8]) -> Result<u32, Error> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(Error::Malformed);
    }
    core::str::from_utf8(value)
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Malformed)
}

/// Builds the HOBA-TBS blob of RFC 7486 §2: each of the nonce, the
/// algorithm number, the origin, the realm (empty if none), the `kid` and
/// the challenge, preceded by its length in octets in decimal and a colon.
///
/// Fails with [`Error::Malformed`] when the nonce or `kid` is not
/// base64url, or the challenge not a challenge; with
/// [`Error::InvalidOrigin`] for an origin that is not `scheme "://" host
/// ":" port`; and with [`Error::TooLong`] for a field past
/// [`MAX_FIELD_LEN`].
pub fn to_be_signed(
    nonce: &str,
    algorithm: Algorithm,
    origin: &str,
    realm: Option<&[u8]>,
    kid: &str,
    challenge: &str,
) -> Result<Vec<u8>, Error> {
    check_field(nonce, is_base64url)?;
    check_origin(origin)?;
    check_field(kid, is_base64url)?;
    check_field(challenge, is_challenge)?;
    let realm = realm.unwrap_or_default();
    if realm.len() > MAX_FIELD_LEN {
        return Err(Error::TooLong);
    }
    let alg = algorithm.number().to_string();
    let fields: [&[u8]; 6] = [
        nonce.as_bytes(),
        alg.as_bytes(),
        origin.as_bytes(),
        realm,
        kid.as_bytes(),
        challenge.as_bytes(),
    ];
    let mut out = Vec::with_capacity(fields.iter().map(|f| f.len() + 5).sum());
    for field in fields {
        out.extend_from_slice(field.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(field);
    }
    Ok(out)
}

/// A HOBA client result, `kid "." challenge "." nonce "." sig` (RFC 7486
/// §2), sent in the `result` parameter of `Authorization: HOBA` (§3).
///
/// `Debug` shows the `kid` only: within `max-age`, a result can be
/// replayed like a bearer token (RFC 7486 §8).
#[derive(Clone, PartialEq, Eq)]
pub struct ClientResult {
    kid: String,
    challenge: String,
    nonce: String,
    signature: Vec<u8>,
}

impl ClientResult {
    /// Signs `challenge` for `origin` with the client's key for that
    /// origin and the key's `kid`, with a random nonce of 128 bits from the
    /// provider.
    ///
    /// Fails with [`Error::UnsupportedAlgorithm`] unless the key is an
    /// RSASSA-PKCS1-v1_5 key with SHA-256 or SHA-1, and as
    /// [`to_be_signed`] does.
    pub fn sign(
        provider: &CryptoProvider,
        key: &dyn SigningKey,
        kid: &str,
        origin: &str,
        challenge: &HobaChallenge,
    ) -> Result<Self, Error> {
        let mut bytes = [0u8; NONCE_LEN];
        provider.random.fill(&mut bytes)?;
        Self::sign_with_nonce(key, kid, origin, challenge, &BASE64URL_NOPAD.encode(&bytes))
    }

    /// Signs with a given nonce, for tests and for callers with their own
    /// random source; the nonce must be base64url and random (at least 32
    /// bits, 64 or more recommended, RFC 7486 §2).
    pub fn sign_with_nonce(
        key: &dyn SigningKey,
        kid: &str,
        origin: &str,
        challenge: &HobaChallenge,
        nonce: &str,
    ) -> Result<Self, Error> {
        let algorithm = Algorithm::from_signature_algorithm(key.algorithm())
            .ok_or(Error::UnsupportedAlgorithm)?;
        let tbs = to_be_signed(
            nonce,
            algorithm,
            origin,
            challenge.realm(),
            kid,
            challenge.challenge(),
        )?;
        let signature = key.sign(&tbs)?;
        if signature.len() > MAX_SIGNATURE_LEN {
            return Err(Error::TooLong);
        }
        Ok(Self {
            kid: String::from(kid),
            challenge: String::from(challenge.challenge()),
            nonce: String::from(nonce),
            signature,
        })
    }

    /// Reads a result string. Fails with [`Error::TooLong`] past
    /// [`MAX_RESULT_LEN`] octets (or a field past its limit), and with
    /// [`Error::Malformed`] unless it has four fields of the right
    /// characters and `sig` is canonical base64url.
    pub fn parse(result: &[u8]) -> Result<Self, Error> {
        if result.len() > MAX_RESULT_LEN {
            return Err(Error::TooLong);
        }
        let result = core::str::from_utf8(result).map_err(|_| Error::Malformed)?;
        let mut fields = result.split('.');
        let mut next = || fields.next().ok_or(Error::Malformed);
        let (kid, challenge, nonce, sig) = (next()?, next()?, next()?, next()?);
        if fields.next().is_some() {
            return Err(Error::Malformed);
        }
        check_field(kid, is_base64url)?;
        check_field(challenge, is_challenge)?;
        check_field(nonce, is_base64url)?;
        if !is_base64url(sig) {
            return Err(Error::Malformed);
        }
        let encoding = if sig.ends_with('=') {
            BASE64URL
        } else {
            BASE64URL_NOPAD
        };
        if encoding
            .decoded_len(sig.as_bytes())
            .map_err(|_| Error::Malformed)?
            > MAX_SIGNATURE_LEN
        {
            return Err(Error::TooLong);
        }
        let signature = encoding
            .decode(sig.as_bytes())
            .map_err(|_| Error::Malformed)?;
        Ok(Self {
            kid: String::from(kid),
            challenge: String::from(challenge),
            nonce: String::from(nonce),
            signature,
        })
    }

    /// Reads the `result` parameter of `HOBA` credentials. Fails with
    /// [`Error::NotHoba`] for another scheme and as [`ClientResult::parse`]
    /// does.
    pub fn from_credentials(credentials: &Credentials) -> Result<Self, Error> {
        if !credentials.scheme_is(SCHEME) {
            return Err(Error::NotHoba);
        }
        Self::parse(credentials.param("result").ok_or(Error::Malformed)?)
    }

    /// The result string, with the signature in base64url without
    /// padding.
    pub fn encode(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.kid,
            self.challenge,
            self.nonce,
            BASE64URL_NOPAD.encode(&self.signature)
        )
    }

    /// `HOBA result="…"` credentials, quoted as in RFC 7486 Appendix B.
    pub fn to_credentials(&self) -> Result<Credentials, Error> {
        let param = AuthParam::quoted("result", self.encode()).map_err(|_| Error::Malformed)?;
        Credentials::new(SCHEME, AuthData::Params(alloc::vec![param])).map_err(|_| Error::Malformed)
    }

    /// The key identifier, to look the client's public key up by.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The challenge the client signed, to look the issued challenge up
    /// by.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// The client's nonce.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// The signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Verifies the result on the server (RFC 7486 §3): the challenge must
    /// be `issued`, issued at `issued_at` and, unless its `max-age` is 0,
    /// not older than `max-age` seconds at `now` (both in seconds since
    /// the same epoch, a `now` before `issued_at` counting as no time
    /// elapsed); the signature must verify with `key`, the public
    /// key registered for [`kid`](Self::kid), over the blob built with
    /// the server's `origin` and the issued challenge's realm.
    ///
    /// Fails with [`Error::ChallengeMismatch`], [`Error::Expired`],
    /// [`Error::UnsupportedAlgorithm`] (a key of another algorithm),
    /// [`Error::InvalidOrigin`] or [`Error::InvalidSignature`].
    pub fn verify(
        &self,
        key: &dyn VerifyingKey,
        origin: &str,
        issued: &HobaChallenge,
        issued_at: u64,
        now: u64,
    ) -> Result<(), Error> {
        if !constant_time_eq(self.challenge.as_bytes(), issued.challenge.as_bytes()) {
            return Err(Error::ChallengeMismatch);
        }
        if issued.max_age > 0 && now.saturating_sub(issued_at) > u64::from(issued.max_age) {
            return Err(Error::Expired);
        }
        let algorithm = Algorithm::from_signature_algorithm(key.algorithm())
            .ok_or(Error::UnsupportedAlgorithm)?;
        let tbs = to_be_signed(
            &self.nonce,
            algorithm,
            origin,
            issued.realm(),
            &self.kid,
            &self.challenge,
        )?;
        key.verify(&tbs, &self.signature)
            .map_err(|_| Error::InvalidSignature)
    }
}

impl fmt::Debug for ClientResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientResult")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}
