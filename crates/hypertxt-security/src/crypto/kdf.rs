//! Key derivation over HMAC: HKDF (RFC 5869) and PBKDF2 (RFC 8018 §5.2).

use zeroize::Zeroizing;

use super::{CryptoError, HashFunction, HmacKey, MAX_HASH_LEN, Output};

/// HKDF-Extract (RFC 5869 §2.2): the pseudorandom key of `ikm` with
/// `salt`. An empty salt stands for a block of zeros, as the RFC says.
pub fn hkdf_extract(hash: &dyn HashFunction, salt: &[u8], ikm: &[u8]) -> Output {
    // HMAC pads a short key with zeros, so an empty key is the RFC's
    // string of HashLen zeros.
    HmacKey::new(hash, salt).sign(&[ikm])
}

/// HKDF-Expand (RFC 5869 §2.3): fills `out` from the pseudorandom key
/// `prk` and `info`. Fails with [`CryptoError::InvalidKey`] when `prk` is
/// shorter than the hash output, and with [`CryptoError::InvalidLength`]
/// when `out` is longer than 255 times the hash length; an empty `out` is
/// left as it is.
pub fn hkdf_expand(
    hash: &dyn HashFunction,
    prk: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let hash_len = hash.algorithm().output_len();
    if prk.len() < hash_len {
        return Err(CryptoError::InvalidKey);
    }
    if out.len() > 255 * hash_len {
        return Err(CryptoError::InvalidLength);
    }
    let key = HmacKey::new(hash, prk);
    let mut previous: Option<Output> = None;
    for (i, chunk) in out.chunks_mut(hash_len).enumerate() {
        // At most 255 chunks, checked above.
        let counter = [u8::try_from(i + 1).map_err(|_| CryptoError::InvalidLength)?];
        let mut ctx = key.start();
        if let Some(t) = &previous {
            ctx.update(t.as_bytes());
        }
        ctx.update(info);
        ctx.update(&counter);
        let t = ctx.finish();
        copy_prefix(chunk, t.as_bytes())?;
        previous = Some(t);
    }
    Ok(())
}

/// PBKDF2 with HMAC as its pseudorandom function (RFC 8018 §5.2): fills
/// `out` from `password`, `salt` and `iterations`. Fails with
/// [`CryptoError::InvalidLength`] when `iterations` is 0 or `out` is
/// empty or longer than the RFC allows.
///
/// The work grows with `iterations`; a caller that takes the count from a
/// peer must bound it first.
pub fn pbkdf2_hmac(
    hash: &dyn HashFunction,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let hash_len = hash.algorithm().output_len();
    if iterations == 0
        || out.is_empty()
        || (out.len() as u64) > u64::from(u32::MAX) * hash_len as u64
    {
        return Err(CryptoError::InvalidLength);
    }
    let key = HmacKey::new(hash, password);
    let mut t = Zeroizing::new([0u8; MAX_HASH_LEN]);
    for (i, chunk) in out.chunks_mut(hash_len).enumerate() {
        let index = u32::try_from(i + 1).map_err(|_| CryptoError::InvalidLength)?;
        let mut u = key.sign(&[salt, &index.to_be_bytes()]);
        copy_prefix(&mut t[..hash_len], u.as_bytes())?;
        for _ in 1..iterations {
            u = key.sign(&[u.as_bytes()]);
            for (a, b) in t.iter_mut().zip(u.as_bytes()) {
                *a ^= b;
            }
        }
        copy_prefix(chunk, &t[..])?;
    }
    Ok(())
}

/// Fills `dst` from the start of `src`; a provider whose digests are
/// shorter than their algorithm's output length gets an error, not a
/// panic.
fn copy_prefix(dst: &mut [u8], src: &[u8]) -> Result<(), CryptoError> {
    let src = src.get(..dst.len()).ok_or(CryptoError::InvalidLength)?;
    dst.copy_from_slice(src);
    Ok(())
}
