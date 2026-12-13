//! The KAM3 groups of the RustCrypto provider (RFC 8121 §3): the MODP
//! groups on `crypto-bigint` ([`pake_dl`](super::pake_dl)) and the P-256
//! and P-521 curves on the arithmetic of `p256` and `p521`.
//!
//! The curve operations are the constant-time ones of the RustCrypto
//! curves (scalar multiplication, inversion); decoding a received point
//! (`P'`, RFC 8121 §3.3) goes through the SEC 1 compressed form, whose
//! decoder refuses an `x` outside the field and an `x` with no point.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use p256::elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use p256::elliptic_curve::{
    AffinePoint, CurveArithmetic, Field, FieldBytes, FieldBytesSize, Group, PrimeField,
    ProjectivePoint, Scalar, ops::Reduce,
};

use crate::crypto::pake::{KamGroup, KamGroupId, KamSecret};
use crate::crypto::{CryptoError, SecureRandom};

/// How many times a secret is drawn before the random source is deemed
/// broken: for every group a draw is rejected with a negligible
/// probability (below 2^-64), so reaching the bound means a broken source.
pub(super) const MAX_DRAWS: usize = 128;

/// The P-256 group.
pub(super) static P256: Ec<p256::NistP256> = Ec {
    id: KamGroupId::P256,
    top_mask: 0xff,
    curve: PhantomData,
};

/// The P-521 group.
pub(super) static P521: Ec<p521::NistP521> = Ec {
    id: KamGroupId::P521,
    top_mask: 0x01,
    curve: PhantomData,
};

/// A prime-order curve with cofactor 1, `y^2 = x^3 - 3x + b`.
pub(super) struct Ec<C> {
    id: KamGroupId,
    /// The bits of the first octet of a scalar that the order can have.
    top_mask: u8,
    curve: PhantomData<fn() -> C>,
}

impl<C> fmt::Debug for Ec<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ec").field(&self.id).finish()
    }
}

impl<C> Ec<C>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    /// The length of a field element.
    fn field_len() -> usize {
        FieldBytes::<C>::default().len()
    }

    /// `P'(z)`: the point `(x, y)` with `2x + (y mod 2) = z`.
    fn decode(&self, z: &[u8]) -> Result<ProjectivePoint<C>, CryptoError> {
        let len = self.id.element_len();
        let field_len = Self::field_len();
        if z.len() != len {
            return Err(CryptoError::InvalidElement);
        }
        // x = z >> 1, over the element's octets.
        let mut x = vec![0u8; len];
        let mut carry = 0u8;
        for (dst, &src) in x.iter_mut().zip(z) {
            *dst = (src >> 1) | (carry << 7);
            carry = src & 1;
        }
        let (high, low) = x.split_at(len - field_len);
        if high.iter().any(|&b| b != 0) {
            return Err(CryptoError::InvalidElement);
        }
        let mut sec1 = Vec::with_capacity(1 + field_len);
        sec1.push(0x02 | carry);
        sec1.extend_from_slice(low);
        let point =
            AffinePoint::<C>::from_sec1_bytes(&sec1).map_err(|_| CryptoError::InvalidElement)?;
        Ok(point.into())
    }

    /// `P(p) = 2x + (y mod 2)`; the identity has no encoding.
    fn encode(&self, point: &ProjectivePoint<C>) -> Result<Vec<u8>, CryptoError> {
        if bool::from(point.is_identity()) {
            return Err(CryptoError::InvalidElement);
        }
        let affine: AffinePoint<C> = (*point).into();
        let sec1 = affine.to_sec1_point(true);
        let bytes = sec1.as_bytes();
        let (&tag, x) = bytes.split_first().ok_or(CryptoError::InvalidElement)?;
        let len = self.id.element_len();
        let start = len
            .checked_sub(x.len())
            .ok_or(CryptoError::InvalidElement)?;
        let mut out = vec![0u8; len];
        out.get_mut(start..)
            .ok_or(CryptoError::InvalidElement)?
            .copy_from_slice(x);
        // out = 2x + (tag & 1); x has at least one free bit on top.
        let mut carry = tag & 1;
        for byte in out.iter_mut().rev() {
            let next = *byte >> 7;
            *byte = (*byte << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            return Err(CryptoError::InvalidElement);
        }
        Ok(out)
    }

    /// A scalar from a hash output, reduced modulo the order.
    fn hash_scalar(bytes: &[u8]) -> Result<Scalar<C>, CryptoError> {
        let mut repr = FieldBytes::<C>::default();
        let start = repr
            .len()
            .checked_sub(bytes.len())
            .ok_or(CryptoError::InvalidLength)?;
        repr.get_mut(start..)
            .ok_or(CryptoError::InvalidLength)?
            .copy_from_slice(bytes);
        let scalar = <Scalar<C> as Reduce<FieldBytes<C>>>::reduce(&repr);
        zeroize::Zeroize::zeroize(repr.as_mut_slice());
        Ok(scalar)
    }

    /// A secret scalar in `[1, r - 1]`, drawn by rejection.
    fn random_scalar(&self, random: &dyn SecureRandom) -> Result<Scalar<C>, CryptoError> {
        let mut repr = FieldBytes::<C>::default();
        for _ in 0..MAX_DRAWS {
            random.fill(&mut repr)?;
            if let Some(first) = repr.first_mut() {
                *first &= self.top_mask;
            }
            let scalar = Scalar::<C>::from_repr(repr).into_option();
            zeroize::Zeroize::zeroize(repr.as_mut_slice());
            if let Some(scalar) = scalar
                && !bool::from(scalar.is_zero())
            {
                return Ok(scalar);
            }
        }
        Err(CryptoError::Random)
    }

    fn secret_scalar(s: &KamSecret) -> Result<Scalar<C>, CryptoError> {
        let mut repr = FieldBytes::<C>::default();
        if s.as_bytes().len() != repr.len() {
            return Err(CryptoError::InvalidKey);
        }
        repr.copy_from_slice(s.as_bytes());
        let scalar = Scalar::<C>::from_repr(repr).into_option();
        zeroize::Zeroize::zeroize(repr.as_mut_slice());
        scalar.ok_or(CryptoError::InvalidKey)
    }

    fn scalar_secret(s: &Scalar<C>) -> KamSecret {
        let mut repr = s.to_repr();
        let secret = KamSecret::new(repr.to_vec());
        zeroize::Zeroize::zeroize(repr.as_mut_slice());
        secret
    }
}

impl<C> KamGroup for Ec<C>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    fn id(&self) -> KamGroupId {
        self.id
    }

    fn check_element(&self, element: &[u8]) -> Result<(), CryptoError> {
        self.decode(element).map(|_| ())
    }

    fn password_element(&self, pi: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let pi = Self::hash_scalar(pi)?;
        self.encode(&(ProjectivePoint::<C>::generator() * pi))
    }

    fn client_share(&self, random: &dyn SecureRandom) -> Result<(KamSecret, Vec<u8>), CryptoError> {
        let s = self.random_scalar(random)?;
        let k = self.encode(&(ProjectivePoint::<C>::generator() * s))?;
        Ok((Self::scalar_secret(&s), k))
    }

    fn server_share(
        &self,
        random: &dyn SecureRandom,
        j: &[u8],
        kc1: &[u8],
        t1: &[u8],
    ) -> Result<(KamSecret, Vec<u8>), CryptoError> {
        let j = self.decode(j)?;
        let kc1 = self.decode(kc1)?;
        let t1 = Self::hash_scalar(t1)?;
        let s = self.random_scalar(random)?;
        let k = self.encode(&((j + kc1 * t1) * s))?;
        Ok((Self::scalar_secret(&s), k))
    }

    fn client_secret(
        &self,
        s_c1: &KamSecret,
        pi: &[u8],
        t1: &[u8],
        t2: &[u8],
        ks1: &[u8],
    ) -> Result<KamSecret, CryptoError> {
        let ks1 = self.decode(ks1)?;
        let s = Self::secret_scalar(s_c1)?;
        let pi = Self::hash_scalar(pi)?;
        let t1 = Self::hash_scalar(t1)?;
        let t2 = Self::hash_scalar(t2)?;
        let inverse = Option::<Scalar<C>>::from(Field::invert(&(s * t1 + pi)))
            .ok_or(CryptoError::InvalidElement)?;
        let exponent = (s + t2) * inverse;
        Ok(KamSecret::new(self.encode(&(ks1 * exponent))?))
    }

    fn server_secret(
        &self,
        s_s1: &KamSecret,
        kc1: &[u8],
        t2: &[u8],
    ) -> Result<KamSecret, CryptoError> {
        let kc1 = self.decode(kc1)?;
        let s = Self::secret_scalar(s_s1)?;
        let t2 = Self::hash_scalar(t2)?;
        let base = kc1 + ProjectivePoint::<C>::generator() * t2;
        Ok(KamSecret::new(self.encode(&(base * s))?))
    }
}
