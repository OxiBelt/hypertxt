//! Server nonces (RFC 7616 §3.3, §5.4, §5.5).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::encoding::BASE64;
use zeroize::Zeroizing;

use super::Error;
use crate::crypto::{CryptoProvider, HashAlgorithm, HmacKey};

/// The random octets of a [`random_nonce`]: 24, 32 characters of base64.
const RANDOM_NONCE_LEN: usize = 24;

/// The octets of a [`NonceKey`] nonce: an 8-octet timestamp, a 16-octet
/// salt and a 32-octet HMAC-SHA-256 tag.
const TIMESTAMP_LEN: usize = 8;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 32;
const NONCE_LEN: usize = TIMESTAMP_LEN + SALT_LEN + TAG_LEN;

/// Separates the MACs of these nonces from any other use of the key.
const LABEL: &[u8] = b"whitetext digest nonce v1\0";

/// The shortest key [`NonceKey::new`] takes, in octets.
const MIN_KEY_LEN: usize = 16;

/// How far in the future, in the unit of `now`, the timestamp of a
/// [`NonceKey`] nonce may be by default: 5, for 5 seconds when the
/// caller counts in seconds. See [`NonceKey::with_clock_skew`].
pub const DEFAULT_NONCE_CLOCK_SKEW: u64 = 5;

/// A random nonce for a server that keeps its nonces (and their counts)
/// itself: 24 octets of the provider's random source, in base64.
pub fn random_nonce(provider: &CryptoProvider) -> Result<String, Error> {
    let mut random = [0u8; RANDOM_NONCE_LEN];
    provider.random.fill(&mut random)?;
    Ok(BASE64.encode(&random))
}

/// What a server's nonce hook says of the nonce of verified credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NonceCheck {
    /// The nonce is the server's, fresh, and this nonce count was not seen
    /// before: the request is accepted.
    Valid,
    /// The nonce is the server's but too old (or used up): the server
    /// answers with a new challenge and `stale=true` (§3.3), and the
    /// client retries without asking the user.
    Stale,
    /// The nonce is not the server's, or the request is a replay: the
    /// request is refused.
    Invalid,
}

/// The nonce, nonce count and cnonce of credentials whose `response`
/// verified, for the server's nonce hook (§3.3, §5.5).
///
/// A server that remembers the nonce counts it has seen for a nonce
/// refuses a count it saw before: the request is then a replay (§3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceUse<'a> {
    /// The `nonce`.
    pub nonce: &'a [u8],
    /// The `nc`.
    pub nc: u32,
    /// The `cnonce`.
    pub cnonce: &'a [u8],
}

/// A key for stateless server nonces, after the construction that RFC
/// 7616 §3.3 suggests: a timestamp and a MAC under a server secret, which
/// the server checks without keeping the nonce.
///
/// A nonce is the base64 of a timestamp (seconds, as the caller counts
/// them), a random salt and an HMAC-SHA-256 tag over both and a caller
/// context, 76 characters long. The context binds the nonce to what the
/// caller chooses (the realm, a resource's `ETag`, a client identity) and
/// must be the same when checking. The tag is checked in constant time.
///
/// Such a nonce can be replayed until it expires: a server that must
/// refuse replays still keeps the nonce counts it has seen, at least for
/// the nonces of the last `max_age` seconds (§5.5).
pub struct NonceKey {
    provider: &'static CryptoProvider,
    key: HmacKey,
    clock_skew: u64,
}

impl NonceKey {
    /// A key from `secret`, which must be at least 16 octets of secret
    /// randomness (32 recommended) and is kept only as HMAC states.
    pub fn new(provider: &'static CryptoProvider, secret: &[u8]) -> Result<Self, Error> {
        if secret.len() < MIN_KEY_LEN {
            return Err(Error::WeakKey);
        }
        let hash = provider.hash(HashAlgorithm::Sha256)?;
        Ok(Self {
            provider,
            key: HmacKey::new(hash, secret),
            clock_skew: DEFAULT_NONCE_CLOCK_SKEW,
        })
    }

    /// The key with another tolerance for timestamps in the future, in
    /// the unit of `now` ([`DEFAULT_NONCE_CLOCK_SKEW`] by default).
    ///
    /// Servers that share a key may issue a nonce on a host whose clock
    /// is ahead of the host that checks it; [`check`](Self::check)
    /// accepts a nonce up to `skew` in the future, as one of age zero.
    /// Keep it small, a few seconds: it extends the life of a nonce by
    /// as much. `0` refuses any nonce from the future.
    pub fn with_clock_skew(mut self, skew: u64) -> Self {
        self.clock_skew = skew;
        self
    }

    /// The tolerance for timestamps in the future, in the unit of `now`.
    ///
    /// A server that keeps the nonce counts it has seen can forget a
    /// nonce first seen at `t` once `now` passes `t + max_age +
    /// clock_skew`: the nonce was issued by `t + clock_skew` at the
    /// latest, so [`check`](Self::check) finds it stale from then on.
    pub fn clock_skew(&self) -> u64 {
        self.clock_skew
    }

    /// A nonce for time `now`, bound to `context`, with a salt from the
    /// provider's random source.
    pub fn issue(&self, now: u64, context: &[u8]) -> Result<String, Error> {
        let mut salt = [0u8; SALT_LEN];
        self.provider.random.fill(&mut salt)?;
        Ok(self.issue_with_salt(now, &salt, context))
    }

    /// A nonce for time `now`, bound to `context`, with a salt the caller
    /// chose. Two nonces with the same time and salt are the same.
    pub fn issue_with_salt(&self, now: u64, salt: &[u8; SALT_LEN], context: &[u8]) -> String {
        let timestamp = now.to_be_bytes();
        let tag = self.tag(&timestamp, salt, context);
        let mut nonce = Zeroizing::new(Vec::with_capacity(NONCE_LEN));
        nonce.extend_from_slice(&timestamp);
        nonce.extend_from_slice(salt);
        nonce.extend_from_slice(tag.as_bytes());
        BASE64.encode(&nonce)
    }

    /// Checks a nonce at time `now` against `context`.
    ///
    /// [`NonceCheck::Invalid`] if it is not one of this key's nonces for
    /// `context`, or is from further in the future than the clock skew
    /// ([`with_clock_skew`](Self::with_clock_skew)); a nonce from the
    /// future within it is of age zero. [`NonceCheck::Stale`] if it is
    /// older than `max_age` (in the unit of `now`); [`NonceCheck::Valid`]
    /// otherwise. Nonce counts are not checked: see the type's
    /// documentation.
    pub fn check(&self, nonce: &[u8], now: u64, max_age: u64, context: &[u8]) -> NonceCheck {
        self.check_issued(nonce, now, max_age, context).0
    }

    /// [`check`](Self::check), with the time the nonce was issued at (its
    /// timestamp, in the unit of `now`) whenever the nonce is one of this
    /// key's for `context`.
    ///
    /// The first value is what [`check`](Self::check) returns. The second
    /// is `None` exactly when the nonce is not one of this key's for
    /// `context` (malformed, or its MAC does not verify), and the issue
    /// time otherwise, whatever the first says:
    ///
    /// - `(Valid, Some(t))`: `t` is at most `max_age` before `now` and at
    ///   most the clock skew after it;
    /// - `(Stale, Some(t))`: `t` is more than `max_age` before `now`;
    /// - `(Invalid, Some(t))`: the nonce is this key's but from further in
    ///   the future than the clock skew, `t > now + clock_skew`;
    /// - `(Invalid, None)`: the nonce is not this key's for `context`.
    ///
    /// A server that keeps the nonce counts it has seen in a bounded store
    /// needs the issue time to forget nonces safely: once it drops the
    /// counts of a nonce issued at `t` to make room, it must take every
    /// nonce issued at `t` or before that it does not hold for stale, or
    /// a request it saw on such a nonce could be replayed. It also needs
    /// the issue time of a nonce from too far in the future, which its
    /// clock may reach later (after the clock stepped back, or from a
    /// server sharing the key whose clock is ahead), to remember the
    /// request it refused on it.
    ///
    /// ```
    /// # #[cfg(feature = "rustcrypto")]
    /// # {
    /// use whitetext_security::crypto::rustcrypto::provider;
    /// use whitetext_security::digest_auth::{NonceCheck, NonceKey};
    ///
    /// let key = NonceKey::new(provider(), &[7; 32])?.with_clock_skew(5);
    /// let nonce = key.issue(1000, b"realm")?;
    /// let n = nonce.as_bytes();
    /// assert_eq!(key.check_issued(n, 1030, 60, b"realm"), (NonceCheck::Valid, Some(1000)));
    /// assert_eq!(key.check_issued(n, 1061, 60, b"realm"), (NonceCheck::Stale, Some(1000)));
    /// // Further in the future than the skew: refused, but this key's.
    /// assert_eq!(key.check_issued(n, 990, 60, b"realm"), (NonceCheck::Invalid, Some(1000)));
    /// assert_eq!(key.check(n, 990, 60, b"realm"), NonceCheck::Invalid);
    /// assert_eq!(key.check_issued(n, 1030, 60, b"other"), (NonceCheck::Invalid, None));
    /// # }
    /// # Ok::<(), whitetext_security::digest_auth::Error>(())
    /// ```
    pub fn check_issued(
        &self,
        nonce: &[u8],
        now: u64,
        max_age: u64,
        context: &[u8],
    ) -> (NonceCheck, Option<u64>) {
        const INVALID: (NonceCheck, Option<u64>) = (NonceCheck::Invalid, None);
        if nonce.len() != BASE64.encoded_len(NONCE_LEN).unwrap_or(0) {
            return INVALID;
        }
        let Ok(decoded) = BASE64.decode(nonce) else {
            return INVALID;
        };
        let (Some(timestamp), Some(salt), Some(tag)) = (
            decoded.get(..TIMESTAMP_LEN),
            decoded.get(TIMESTAMP_LEN..TIMESTAMP_LEN + SALT_LEN),
            decoded.get(TIMESTAMP_LEN + SALT_LEN..),
        ) else {
            return INVALID;
        };
        let expected = self.tag(timestamp, salt, context);
        if !crate::crypto::constant_time_eq(expected.as_bytes(), tag) {
            return INVALID;
        }
        let mut be = [0u8; TIMESTAMP_LEN];
        be.copy_from_slice(timestamp);
        let issued = u64::from_be_bytes(be);
        match now.checked_sub(issued) {
            Some(age) if age > max_age => (NonceCheck::Stale, Some(issued)),
            Some(_) => (NonceCheck::Valid, Some(issued)),
            // From the future: within the skew, of age zero.
            None if issued - now <= self.clock_skew => (NonceCheck::Valid, Some(issued)),
            // From further in the future: refused, but authentic.
            None => (NonceCheck::Invalid, Some(issued)),
        }
    }

    fn tag(&self, timestamp: &[u8], salt: &[u8], context: &[u8]) -> crate::crypto::Output {
        let len = (context.len() as u64).to_be_bytes();
        self.key.sign(&[LABEL, timestamp, salt, &len, context])
    }
}

impl fmt::Debug for NonceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceKey(<redacted>)")
    }
}
