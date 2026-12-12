//! The default functions of RFC 8120 §12 (`pi`, `VK_c`, `VK_s`) and the
//! hashes `t_1` and `t_2` of RFC 8121 §3, over the provider's hashes.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::{Algorithm, Error, ITERATIONS};
use crate::crypto::pake::KamGroup;
use crate::crypto::{CryptoProvider, HashFunction, MAX_HASH_LEN, Output, pbkdf2_hmac};

/// `VI(n)` (RFC 8120 §12.1): big-endian base 128, every digit but the last
/// with the high bit set.
pub(super) fn vi(n: u64, out: &mut Vec<u8>) {
    let mut digits = [0u8; 10];
    let mut len = 0;
    let mut n = n;
    loop {
        if let Some(d) = digits.get_mut(len) {
            *d = (n & 0x7f) as u8;
        }
        len += 1;
        n >>= 7;
        if n == 0 {
            break;
        }
    }
    for (i, d) in digits.iter().take(len).enumerate().rev() {
        out.push(if i == 0 { *d } else { *d | 0x80 });
    }
}

/// `VS(s) = VI(length(s)) | s` (RFC 8120 §12.1).
pub(super) fn vs(s: &[u8], out: &mut Vec<u8>) {
    vi(s.len() as u64, out);
    out.extend_from_slice(s);
}

/// The provider's group and hash of `algorithm`.
pub(super) fn primitives(
    provider: &CryptoProvider,
    algorithm: Algorithm,
) -> Result<(&'static dyn KamGroup, &'static dyn HashFunction), Error> {
    let group = provider
        .kam_group(algorithm.group())
        .map_err(|_| Error::UnsupportedAlgorithm)?;
    let hash = provider
        .hash(algorithm.hash())
        .map_err(|_| Error::UnsupportedAlgorithm)?;
    Ok((group, hash))
}

/// `pi = INT(PBKDF2(HMAC_H, password, VS(algorithm) | VS(auth-scope) |
/// VS(realm) | VS(username), nIterPi, hSize / 8))` (RFC 8120 §12.2), as
/// octets. `username` and `password` are prepared already.
pub(super) fn pi(
    hash: &dyn HashFunction,
    algorithm: Algorithm,
    auth_scope: &str,
    realm: &[u8],
    username: &str,
    password: &str,
) -> Result<Output, Error> {
    let mut salt = Vec::new();
    vs(algorithm.token().as_bytes(), &mut salt);
    vs(auth_scope.as_bytes(), &mut salt);
    vs(realm, &mut salt);
    vs(username.as_bytes(), &mut salt);
    let len = hash.algorithm().output_len();
    let mut buf = Zeroizing::new([0u8; MAX_HASH_LEN]);
    let out = buf.get_mut(..len).ok_or(Error::UnsupportedAlgorithm)?;
    pbkdf2_hmac(hash, password.as_bytes(), &salt, ITERATIONS, out)?;
    Ok(Output::new(out))
}

/// `t_1 = INT(H(octet(1) | OCTETS(K_c1)))` (RFC 8121 §3.2, §3.3).
pub(super) fn t1(hash: &dyn HashFunction, kc1: &[u8]) -> Output {
    let mut ctx = hash.start();
    ctx.update(&[1]);
    ctx.update(kc1);
    ctx.finish()
}

/// `t_2 = INT(H(octet(2) | OCTETS(K_c1) | OCTETS(K_s1)))`.
pub(super) fn t2(hash: &dyn HashFunction, kc1: &[u8], ks1: &[u8]) -> Output {
    let mut ctx = hash.start();
    ctx.update(&[2]);
    ctx.update(kc1);
    ctx.update(ks1);
    ctx.finish()
}

/// The octet that starts `VK_c` (4) and `VK_s` (3).
pub(super) const VKC: u8 = 4;
/// See [`VKC`].
pub(super) const VKS: u8 = 3;

/// `VK = INT(H(octet(tag) | OCTETS(K_c1) | OCTETS(K_s1) | OCTETS(z) |
/// VI(nc) | VS(vh)))` (RFC 8120 §12.2).
pub(super) fn verifier(
    hash: &dyn HashFunction,
    tag: u8,
    kc1: &[u8],
    ks1: &[u8],
    z: &[u8],
    nc: u64,
    vh: &[u8],
) -> Output {
    let mut tail = Vec::new();
    vi(nc, &mut tail);
    vs(vh, &mut tail);
    let mut ctx = hash.start();
    ctx.update(&[tag]);
    ctx.update(kc1);
    ctx.update(ks1);
    ctx.update(z);
    ctx.update(&tail);
    ctx.finish()
}
