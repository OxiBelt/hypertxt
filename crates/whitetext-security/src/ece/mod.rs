//! The `aes128gcm` encrypted content coding (RFC 8188).
//!
//! An `aes128gcm` body is a header followed by records:
//!
//! ```text
//! salt (16) | rs (4) | idlen (1) | keyid (idlen) | record | ... | record
//! ```
//!
//! The content-encryption key and the nonce base are derived with HKDF
//! (SHA-256) from the salt and the input keying material (IKM) that the
//! key ID names; how the parties share the IKM is up to the application.
//! Each record is the AES-128-GCM encryption of a slice of the data, a
//! delimiter octet (`1`, or `2` in the last record) and zero padding. Every
//! record is exactly `rs` octets long except the last, which can be
//! shorter. RFC 8188 §2 speaks of "zero or more" records but also requires
//! the last record to carry the delimiter `2`; this module reads that as at
//! least one record, so an empty body still has one record and a body that
//! ends after its header is refused as truncated.
//!
//! The coding is sans-I/O: an [`Encoder`] turns data into the coded body
//! and a [`Decoder`] turns the coded body back into data, both in pieces of
//! any size. [`encrypt`] and [`decrypt`] do it in one call.
//!
//! The record size is chosen by the sender, up to 2^32 - 1 octets, and a
//! decoder buffers one record: it refuses record sizes above a limit,
//! [`DEFAULT_MAX_RECORD_SIZE`] unless changed. It releases the data of a
//! record only once the record's tag has been verified, but the body as a
//! whole is authentic only once [`Decoder::finish`] succeeds, since an
//! attacker can cut a body between records.
//!
//! ```
//! # #[cfg(feature = "rustcrypto")]
//! # fn main() -> Result<(), whitetext_security::ece::Error> {
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::ece;
//!
//! let ikm = [7u8; 16];
//! let body = ece::encrypt(provider(), &ikm, 4096, b"key 1", b"secret")?;
//! assert_eq!(ece::decrypt(provider(), &ikm, &body)?, b"secret");
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "rustcrypto"))]
//! # fn main() {}
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::crypto::{
    AEAD_NONCE_LEN, AeadAlgorithm, AeadKey, CryptoError, CryptoProvider, HashAlgorithm,
    hkdf_expand, hkdf_extract,
};

mod decoder;
mod encoder;
#[cfg(test)]
mod tests;

pub use decoder::Decoder;
pub use encoder::Encoder;

/// The name of the content coding, for `Content-Encoding`.
pub const CONTENT_CODING: &str = "aes128gcm";

/// The length of the salt, in octets.
pub const SALT_LEN: usize = 16;

/// The smallest valid record size: a delimiter octet, one data octet and
/// the 16-octet tag (RFC 8188 §2.1 refuses values below 18).
pub const MIN_RECORD_SIZE: u32 = 18;

/// The largest record size a [`Decoder`] accepts unless told otherwise:
/// 1 MiB.
pub const DEFAULT_MAX_RECORD_SIZE: u32 = 1 << 20;

/// The longest key ID, in octets.
pub const MAX_KEY_ID_LEN: usize = 255;

/// The octets of the header before the key ID: salt, `rs` and `idlen`.
const HEADER_FIXED_LEN: usize = SALT_LEN + 4 + 1;

/// The octets a record adds to its data: the delimiter and the tag.
const RECORD_OVERHEAD: usize = 1 + crate::crypto::AEAD_TAG_LEN;

/// The delimiter of every record but the last.
const DELIMITER: u8 = 1;

/// The delimiter of the last record.
const LAST_DELIMITER: u8 = 2;

const CEK_INFO: &[u8] = b"Content-Encoding: aes128gcm\0";
const NONCE_INFO: &[u8] = b"Content-Encoding: nonce\0";
const CEK_LEN: usize = 16;

/// The header of a coded body (RFC 8188 §2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    salt: [u8; SALT_LEN],
    record_size: u32,
    key_id: Vec<u8>,
}

impl Header {
    /// The salt of the key derivation.
    pub fn salt(&self) -> &[u8; SALT_LEN] {
        &self.salt
    }

    /// The record size `rs`, in octets.
    pub fn record_size(&self) -> u32 {
        self.record_size
    }

    /// The key ID, which names the input keying material; RFC 8188
    /// recommends UTF-8 but does not require it.
    pub fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    /// Appends the encoded header to `out`.
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.record_size.to_be_bytes());
        // The constructors keep the key ID within 255 octets.
        out.push(u8::try_from(self.key_id.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&self.key_id);
    }
}

/// The content-encryption key and the nonce base (RFC 8188 §2.2, §2.3).
type Secrets = (Zeroizing<[u8; CEK_LEN]>, Zeroizing<[u8; AEAD_NONCE_LEN]>);

/// Derives the content-encryption key and the nonce base from `salt` and
/// `ikm`.
fn derive_secrets(
    provider: &CryptoProvider,
    salt: &[u8; SALT_LEN],
    ikm: &[u8],
) -> Result<Secrets, Error> {
    let hash = provider.hash(HashAlgorithm::Sha256)?;
    let prk = hkdf_extract(hash, salt, ikm);
    let mut cek = Zeroizing::new([0; CEK_LEN]);
    hkdf_expand(hash, prk.as_bytes(), CEK_INFO, &mut cek[..])?;
    let mut nonce = Zeroizing::new([0; AEAD_NONCE_LEN]);
    hkdf_expand(hash, prk.as_bytes(), NONCE_INFO, &mut nonce[..])?;
    Ok((cek, nonce))
}

/// The keys of a body and the sequence number of its next record.
struct RecordKey {
    key: Box<dyn AeadKey>,
    nonce_base: Zeroizing<[u8; AEAD_NONCE_LEN]>,
    seq: u64,
}

impl RecordKey {
    fn derive(provider: &CryptoProvider, salt: &[u8; SALT_LEN], ikm: &[u8]) -> Result<Self, Error> {
        let (cek, nonce_base) = derive_secrets(provider, salt, ikm)?;
        let key = provider.aead(AeadAlgorithm::Aes128Gcm)?.key(&cek[..])?;
        Ok(Self {
            key,
            nonce_base,
            seq: 0,
        })
    }

    /// The nonce of the next record: the nonce base XOR the sequence
    /// number as a 96-bit big-endian integer. Counts up to 2^64 - 1
    /// records, far beyond any body, and fails after that rather than
    /// reusing a nonce.
    fn next_nonce(&mut self) -> Result<[u8; AEAD_NONCE_LEN], Error> {
        let seq = self.seq;
        self.seq = seq.checked_add(1).ok_or(Error::SequenceOverflow)?;
        let mut nonce = *self.nonce_base;
        let low = nonce.iter_mut().skip(AEAD_NONCE_LEN - 8);
        for (n, s) in low.zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        Ok(nonce)
    }
}

/// Encrypts `data` into a complete `aes128gcm` body, with a random salt,
/// records of `record_size` octets and no padding.
///
/// See [`Encoder`] for the errors.
pub fn encrypt(
    provider: &CryptoProvider,
    ikm: &[u8],
    record_size: u32,
    key_id: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut encoder = Encoder::new(provider, ikm, record_size, key_id)?;
    let mut out = Vec::new();
    encoder.push(data, &mut out)?;
    encoder.finish(&mut out)?;
    Ok(out)
}

/// Decrypts a complete `aes128gcm` body with `ikm`, whatever its key ID,
/// and with record sizes up to [`DEFAULT_MAX_RECORD_SIZE`].
///
/// See [`Decoder`] for the errors; a [`Decoder`] can also pick the key by
/// the key ID.
pub fn decrypt(provider: &CryptoProvider, ikm: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut decoder = Decoder::new(provider, |_: &Header| Some(ikm));
    // The data of a failed body is cleared before it is dropped.
    // The data is never longer than the body: reserve it at once, so that
    // no reallocation leaves a copy of it behind.
    let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
    decoder.push(body, &mut out)?;
    decoder.finish(&mut out)?;
    Ok(core::mem::take(&mut *out))
}

/// An error of the `aes128gcm` content coding.
///
/// After an error, an [`Encoder`] or a [`Decoder`] returns the same error
/// from every call.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The crypto provider failed, or lacks SHA-256 or AES-128-GCM.
    Crypto(CryptoError),
    /// The record size is below [`MIN_RECORD_SIZE`].
    RecordSizeTooSmall,
    /// The record size is above the decoder's limit, or does not fit in
    /// memory on this platform.
    RecordSizeTooLarge,
    /// The key ID is longer than [`MAX_KEY_ID_LEN`].
    KeyIdTooLong,
    /// The padding leaves no room for data in a record.
    InvalidPadding,
    /// The decoder's key lookup found no key for the header.
    UnknownKey,
    /// A record failed authentication: the key or the body is wrong.
    Decrypt,
    /// A record holds no delimiter: its plaintext is all zeros.
    MissingDelimiter,
    /// A record's delimiter is neither 1 nor 2.
    InvalidDelimiter,
    /// The body ends inside the header, before any record or after a
    /// record that is not the last.
    Truncated,
    /// The final record is shorter than a delimiter and a tag.
    RecordTooShort,
    /// The body goes on after its last record (delimiter 2).
    TrailingData,
    /// The body has more records than the sequence number can count.
    SequenceOverflow,
}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Crypto(e) => return write!(f, "aes128gcm: {e}"),
            Self::RecordSizeTooSmall => "aes128gcm: record size below 18",
            Self::RecordSizeTooLarge => "aes128gcm: record size above the limit",
            Self::KeyIdTooLong => "aes128gcm: key ID longer than 255 octets",
            Self::InvalidPadding => "aes128gcm: padding leaves no room for data",
            Self::UnknownKey => "aes128gcm: no key for the key ID",
            Self::Decrypt => "aes128gcm: record authentication failed",
            Self::MissingDelimiter => "aes128gcm: record without a delimiter",
            Self::InvalidDelimiter => "aes128gcm: invalid record delimiter",
            Self::Truncated => "aes128gcm: truncated body",
            Self::RecordTooShort => "aes128gcm: final record too short",
            Self::TrailingData => "aes128gcm: data after the last record",
            Self::SequenceOverflow => "aes128gcm: too many records",
        })
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}
