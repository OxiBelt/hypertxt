//! The MODP groups of KAM3 (RFC 8121 §3.2) on `crypto-bigint`.
//!
//! Exponentiations with a secret exponent (`S_c1`, `S_s1` and the client's
//! quotient) and the inversion modulo `r` run in constant time over the
//! full width of the group; those with a hash exponent (`pi` for `J`,
//! `t1`, `t2`) run in constant time over the hash length. Elements are
//! checked in constant time too (range and Jacobi symbol): the stored `J`
//! is password-equivalent and goes through the same check as received
//! elements, and RFC 8121 §5.1 requires computation times independent of
//! the values of group elements.

use alloc::vec;
use alloc::vec::Vec;

use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{JacobiSymbol, Odd, U2048, U4096, Uint};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::pake::{KamGroup, KamGroupId, KamSecret};
use crate::crypto::{CryptoError, SecureRandom};

use super::pake::MAX_DRAWS;

/// The prime of the 2048-bit MODP group (RFC 3526 §3, RFC 8121
/// Appendix A).
const Q2048: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
);

/// The prime of the 4096-bit MODP group (RFC 3526 §5, RFC 8121
/// Appendix A).
const Q4096: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8",
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF",
);

/// The 2048-bit MODP group.
pub(super) static MODP2048: Modp<{ U2048::LIMBS }> = Modp {
    id: KamGroupId::Modp2048,
    q: Odd::<U2048>::from_be_hex(Q2048),
};

/// The 4096-bit MODP group.
pub(super) static MODP4096: Modp<{ U4096::LIMBS }> = Modp {
    id: KamGroupId::Modp4096,
    q: Odd::<U4096>::from_be_hex(Q4096),
};

/// A MODP group of RFC 3526 with generator 2, whose prime `q` is safe:
/// 2 generates the subgroup of prime order `r = (q - 1) / 2`.
#[derive(Debug)]
pub(super) struct Modp<const LIMBS: usize> {
    id: KamGroupId,
    q: Odd<Uint<LIMBS>>,
}

type Monty<const LIMBS: usize> = FixedMontyForm<LIMBS>;

impl<const LIMBS: usize> Modp<LIMBS> {
    /// The length of an element: the octets of `q`.
    const LEN: usize = Uint::<LIMBS>::BYTES;
    /// The bit length of `q`, which `S_c1` must exceed (`log(q) / log(2)`).
    const BITS: u32 = Uint::<LIMBS>::BITS;

    fn params(&self) -> FixedMontyParams<LIMBS> {
        FixedMontyParams::new_vartime(self.q)
    }

    /// `r = (q - 1) / 2`, which is odd for these primes.
    fn order(&self) -> Result<Odd<Uint<LIMBS>>, CryptoError> {
        Odd::new(self.q.get().shr_vartime(1))
            .into_option()
            .ok_or(CryptoError::Unsupported)
    }

    /// Reads an element and checks that `1 < x < q - 1` and that `x` is in
    /// the subgroup of order `r`: for a safe prime, the quadratic residues
    /// (RFC 8121 §3.2 asks for the range; the subgroup check excludes the
    /// elements of order `2r` as well).
    fn element(
        &self,
        bytes: &[u8],
        params: &FixedMontyParams<LIMBS>,
    ) -> Result<Monty<LIMBS>, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidElement);
        }
        let x = Uint::<LIMBS>::from_be_slice(bytes);
        let q_minus_one = self.q.get().wrapping_sub(&Uint::ONE);
        if x <= Uint::ONE || x >= q_minus_one {
            return Err(CryptoError::InvalidElement);
        }
        let x = Monty::new(&x, params);
        if !matches!(x.jacobi_symbol(), JacobiSymbol::One) {
            return Err(CryptoError::InvalidElement);
        }
        Ok(x)
    }

    /// Writes a computed element, which must not be 1 or `q - 1` (the
    /// identity, or outside the subgroup).
    fn encode(&self, x: &Monty<LIMBS>) -> Result<Vec<u8>, CryptoError> {
        let x = x.retrieve();
        let q_minus_one = self.q.get().wrapping_sub(&Uint::ONE);
        if x <= Uint::ONE || x >= q_minus_one {
            return Err(CryptoError::InvalidElement);
        }
        Ok(x.to_be_bytes().as_ref().to_vec())
    }

    /// An integer from the octets of a hash output (at most the length of
    /// an element), with its bit length.
    fn hash_int(bytes: &[u8]) -> Result<(Uint<LIMBS>, u32), CryptoError> {
        let start = Self::LEN
            .checked_sub(bytes.len())
            .ok_or(CryptoError::InvalidLength)?;
        let mut buf = Zeroizing::new(vec![0u8; Self::LEN]);
        buf.get_mut(start..)
            .ok_or(CryptoError::InvalidLength)?
            .copy_from_slice(bytes);
        let bits = u32::try_from(bytes.len() * 8).map_err(|_| CryptoError::InvalidLength)?;
        Ok((Uint::from_be_slice(&buf), bits))
    }

    /// A secret exponent: `min < S < r`, drawn by rejection.
    fn secret(
        &self,
        random: &dyn SecureRandom,
        r: &Uint<LIMBS>,
        min: &Uint<LIMBS>,
    ) -> Result<Uint<LIMBS>, CryptoError> {
        let mut buf = Zeroizing::new(vec![0u8; Self::LEN]);
        for _ in 0..MAX_DRAWS {
            random.fill(&mut buf)?;
            // r has one bit less than q.
            if let Some(first) = buf.first_mut() {
                *first &= 0x7f;
            }
            let mut s = Uint::<LIMBS>::from_be_slice(&buf);
            if s > *min && s < *r {
                return Ok(s);
            }
            s.zeroize();
        }
        Err(CryptoError::Random)
    }

    fn secret_from(s: &KamSecret) -> Result<Zeroizing<Uint<LIMBS>>, CryptoError> {
        if s.as_bytes().len() != Self::LEN {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Zeroizing::new(Uint::from_be_slice(s.as_bytes())))
    }

    fn generator(params: &FixedMontyParams<LIMBS>) -> Monty<LIMBS> {
        Monty::new(&Uint::from(2u8), params)
    }
}

impl<const LIMBS: usize> KamGroup for Modp<LIMBS> {
    fn id(&self) -> KamGroupId {
        self.id
    }

    fn check_element(&self, element: &[u8]) -> Result<(), CryptoError> {
        self.element(element, &self.params()).map(|_| ())
    }

    fn password_element(&self, pi: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let params = self.params();
        let (pi, bits) = Self::hash_int(pi)?;
        let pi = Zeroizing::new(pi);
        self.encode(&Self::generator(&params).pow_bounded_exp(&*pi, bits))
    }

    fn client_share(&self, random: &dyn SecureRandom) -> Result<(KamSecret, Vec<u8>), CryptoError> {
        let params = self.params();
        let r = self.order()?;
        let s = Zeroizing::new(self.secret(random, r.as_ref(), &Uint::from(Self::BITS))?);
        let k = self.encode(&Self::generator(&params).pow(&*s))?;
        Ok((secret_bytes(&s), k))
    }

    fn server_share(
        &self,
        random: &dyn SecureRandom,
        j: &[u8],
        kc1: &[u8],
        t1: &[u8],
    ) -> Result<(KamSecret, Vec<u8>), CryptoError> {
        let params = self.params();
        let r = self.order()?;
        let j = self.element(j, &params)?;
        let kc1 = self.element(kc1, &params)?;
        let (t1, t1_bits) = Self::hash_int(t1)?;
        let base = j.mul(&kc1.pow_bounded_exp(&t1, t1_bits));
        let s = Zeroizing::new(self.secret(random, r.as_ref(), &Uint::ZERO)?);
        let k = self.encode(&base.pow(&*s))?;
        Ok((secret_bytes(&s), k))
    }

    fn client_secret(
        &self,
        s_c1: &KamSecret,
        pi: &[u8],
        t1: &[u8],
        t2: &[u8],
        ks1: &[u8],
    ) -> Result<KamSecret, CryptoError> {
        let params = self.params();
        let ks1 = self.element(ks1, &params)?;
        let s = Self::secret_from(s_c1)?;
        // The exponent (S_c1 + t2) / (S_c1 * t1 + pi) mod r; every operand
        // is below r (the hashes have at most 512 bits).
        let r_params = FixedMontyParams::new_vartime(self.order()?);
        let s = Monty::new(&s, &r_params);
        let (t1, _) = Self::hash_int(t1)?;
        let (t2, _) = Self::hash_int(t2)?;
        let (pi, _) = Self::hash_int(pi)?;
        let pi = Zeroizing::new(pi);
        let numerator = s.add(&Monty::new(&t2, &r_params));
        let divisor = s
            .mul(&Monty::new(&t1, &r_params))
            .add(&Monty::new(&pi, &r_params));
        let inverse = divisor
            .invert()
            .into_option()
            .ok_or(CryptoError::InvalidElement)?;
        let exponent = Zeroizing::new(numerator.mul(&inverse).retrieve());
        Ok(KamSecret::new(self.encode(&ks1.pow(&*exponent))?))
    }

    fn server_secret(
        &self,
        s_s1: &KamSecret,
        kc1: &[u8],
        t2: &[u8],
    ) -> Result<KamSecret, CryptoError> {
        let params = self.params();
        let kc1 = self.element(kc1, &params)?;
        let s = Self::secret_from(s_s1)?;
        let (t2, t2_bits) = Self::hash_int(t2)?;
        let base = kc1.mul(&Self::generator(&params).pow_bounded_exp(&t2, t2_bits));
        Ok(KamSecret::new(self.encode(&base.pow(&*s))?))
    }
}

/// The octets of a secret exponent, with the copy cleared.
fn secret_bytes<const LIMBS: usize>(s: &Uint<LIMBS>) -> KamSecret {
    let mut encoded = s.to_be_bytes();
    let bytes = encoded.as_ref().to_vec();
    encoded.zeroize();
    KamSecret::new(bytes)
}
