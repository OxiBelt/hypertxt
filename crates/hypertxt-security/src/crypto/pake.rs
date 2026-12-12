//! The groups of the KAM3 password-authenticated key exchange (RFC 8121).
//!
//! The Mutual authentication scheme (RFC 8120) runs an augmented PAKE
//! whose group operations RFC 8121 §3 defines over four groups: the
//! 2048-bit and 4096-bit MODP groups of RFC 3526 (discrete logarithm,
//! generator `g = 2` of the subgroup of prime order `r = (q - 1) / 2`)
//! and the P-256 and P-521 curves (cofactor 1). A [`KamGroup`] of a
//! provider computes the operations of the exchange over one of them; the
//! hashing (`pi`, `t_1`, `t_2`, the verifiers) stays with the caller.
//!
//! Group elements travel as the octet strings of RFC 8120 §12.1: the
//! big-endian integer of their natural length
//! ([`KamGroupId::element_len`]): the residue itself for the MODP groups,
//! and `P(p) = 2x + (y mod 2)` for a curve point `p = (x, y)` (RFC 8121
//! §3.3). Integers taken from hash outputs (`pi`, `t_1`, `t_2`) are given
//! as big-endian octet strings of at most the group's hash length.
//!
//! Every operation checks the elements it receives, as RFC 8121 §3
//! requires, and fails with [`CryptoError::InvalidElement`] for an
//! element outside the group: for the MODP groups `1 < x < q - 1` and
//! membership of the subgroup of order `r` (the Legendre symbol of `x` is
//! 1); for the curves a valid point, which `P` cannot encode the identity
//! as. A result that would be the identity (`K_s1`, `z`) fails the same
//! way: RFC 8121 §5.2 rejects the exchange rather than retrying.
//! Implementations keep the secret exponents in constant-time arithmetic
//! (RFC 8121 §5.1).

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use super::{CryptoError, HashAlgorithm, SecureRandom};

/// The groups of RFC 8121 §3.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KamGroupId {
    /// The 2048-bit MODP group of RFC 3526 §3, with SHA-256
    /// (`iso-kam3-dl-2048-sha256`).
    Modp2048,
    /// The 4096-bit MODP group of RFC 3526 §5, with SHA-512
    /// (`iso-kam3-dl-4096-sha512`).
    Modp4096,
    /// The P-256 curve (FIPS 186-4 D.1.2.3), with SHA-256
    /// (`iso-kam3-ec-p256-sha256`).
    P256,
    /// The P-521 curve (FIPS 186-4 D.1.2.5), with SHA-512
    /// (`iso-kam3-ec-p521-sha512`).
    P521,
}

impl KamGroupId {
    /// The length of an element as octets (`OCTETS(K_c1)`, RFC 8121
    /// Appendix B): 256 and 512 for the MODP groups, 33 and 66 for P-256
    /// and P-521.
    pub const fn element_len(self) -> usize {
        match self {
            Self::Modp2048 => 256,
            Self::Modp4096 => 512,
            Self::P256 => 33,
            Self::P521 => 66,
        }
    }

    /// The hash function `H` that goes with the group (RFC 8121 §3).
    pub const fn hash(self) -> HashAlgorithm {
        match self {
            Self::Modp2048 | Self::P256 => HashAlgorithm::Sha256,
            Self::Modp4096 | Self::P521 => HashAlgorithm::Sha512,
        }
    }
}

/// Secret octets of an exchange (an exponent `S_c1` or `S_s1`, or the
/// session secret `z`), cleared when dropped and never shown by `Debug`.
#[derive(Clone)]
pub struct KamSecret(Zeroizing<Vec<u8>>);

impl KamSecret {
    /// Wraps `bytes`.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for KamSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KamSecret(<redacted>)")
    }
}

/// The operations of RFC 8121 §3.2 and §3.3 over one group.
///
/// Elements are octet strings of exactly
/// [`KamGroupId::element_len`] octets; a received element of another
/// length, or outside the group, fails with
/// [`CryptoError::InvalidElement`]. The integers `pi`, `t1` and `t2` are
/// big-endian octet strings no longer than the group's hash output.
pub trait KamGroup: Send + Sync + fmt::Debug {
    /// The group.
    fn id(&self) -> KamGroupId;

    /// Checks a received element: for the MODP groups `1 < x < q - 1` and
    /// membership of the subgroup of order `r`; for the curves a point on
    /// the curve (which `P` cannot encode the identity as).
    fn check_element(&self, element: &[u8]) -> Result<(), CryptoError>;

    /// The server-side credential `J(pi)`: `g^pi mod q`, or `[pi] * G`.
    fn password_element(&self, pi: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Draws a secret exponent `S` from `random` and returns it with
    /// `g^S mod q` or `P([S] * G)`: the client's `S_c1` and `K_c1`, or a
    /// random element. For the MODP groups `S` is also larger than the
    /// group's bit length (RFC 8121 §3.2), so that `g^S` wraps around `q`.
    fn client_share(&self, random: &dyn SecureRandom) -> Result<(KamSecret, Vec<u8>), CryptoError>;

    /// Draws the server's secret `S_s1` and computes
    /// `K_s1 = (J * K_c1^t1)^S_s1`, or `P([S_s1] * (J + [t1] * K_c1'))`.
    /// Fails with [`CryptoError::InvalidElement`] when `j` or `kc1` is not
    /// an element, or `K_s1` is not one (RFC 8121 §3.2, §3.3: the server
    /// rejects the exchange).
    fn server_share(
        &self,
        random: &dyn SecureRandom,
        j: &[u8],
        kc1: &[u8],
        t1: &[u8],
    ) -> Result<(KamSecret, Vec<u8>), CryptoError>;

    /// The client's session secret
    /// `z = K_s1^((S_c1 + t2) / (S_c1 * t1 + pi) mod r)`, as an element.
    /// Fails with [`CryptoError::InvalidElement`] when `ks1` is not an
    /// element, and when the divisor is 0 modulo `r`.
    fn client_secret(
        &self,
        s_c1: &KamSecret,
        pi: &[u8],
        t1: &[u8],
        t2: &[u8],
        ks1: &[u8],
    ) -> Result<KamSecret, CryptoError>;

    /// The server's session secret `z = (K_c1 * g^t2)^S_s1`, as an
    /// element. Fails with [`CryptoError::InvalidElement`] when `kc1` is
    /// not an element or `z` would be the identity.
    fn server_secret(
        &self,
        s_s1: &KamSecret,
        kc1: &[u8],
        t2: &[u8],
    ) -> Result<KamSecret, CryptoError>;
}
