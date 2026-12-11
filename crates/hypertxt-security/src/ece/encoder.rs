//! The encoder of the `aes128gcm` content coding.

use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, Zeroizing};

use super::{
    DELIMITER, Error, HEADER_FIXED_LEN, Header, LAST_DELIMITER, MAX_KEY_ID_LEN, MIN_RECORD_SIZE,
    RECORD_OVERHEAD, RecordKey, SALT_LEN,
};
use crate::crypto::CryptoProvider;

/// Encrypts a body into the `aes128gcm` content coding, in pieces.
///
/// [`push`](Self::push) takes the data as it comes and appends the header
/// and every record it can complete to an output buffer;
/// [`finish`](Self::finish) appends the last record. The output does not
/// depend on how the data is split between calls.
///
/// Each record but the last holds `rs - 17 - padding` octets of data, its
/// delimiter and `padding` zero octets, which fill it to `rs` octets. The
/// last record holds the rest of the data (at most `rs - 17` octets), its
/// delimiter and as much of the padding as still fits. The encoder
/// buffers at most `rs - 17` octets of data.
///
/// After an error the encoder returns the same error from every call.
pub struct Encoder {
    keys: RecordKey,
    /// The header, until it has been written.
    header: Option<Vec<u8>>,
    record_size: u32,
    /// The most data a record can hold: `rs - 17`.
    max_data: usize,
    padding: usize,
    /// Data not yet in a record, at most `max_data` octets.
    pending: Zeroizing<Vec<u8>>,
    error: Option<Error>,
}

impl Encoder {
    /// An encoder with a random salt from the provider.
    ///
    /// `record_size` is the `rs` of the header: at least
    /// [`MIN_RECORD_SIZE`]; the receiver must accept it, and receivers
    /// commonly limit it. `key_id` names `ikm` for the receiver and is at
    /// most [`MAX_KEY_ID_LEN`] octets long.
    ///
    /// Fails with [`Error::RecordSizeTooSmall`], [`Error::KeyIdTooLong`],
    /// or [`Error::Crypto`] when the provider lacks SHA-256 or AES-128-GCM
    /// or its random numbers fail.
    pub fn new(
        provider: &CryptoProvider,
        ikm: &[u8],
        record_size: u32,
        key_id: &[u8],
    ) -> Result<Self, Error> {
        let mut salt = [0; SALT_LEN];
        provider.random.fill(&mut salt)?;
        Self::with_salt(provider, ikm, &salt, record_size, key_id)
    }

    /// An encoder with the given salt, as [`new`](Self::new) otherwise.
    ///
    /// A salt must never be used twice with the same `ikm` (RFC 8188
    /// §2.1): the bodies would share their key and nonces. Prefer
    /// [`new`](Self::new) unless the salt is known to be fresh.
    pub fn with_salt(
        provider: &CryptoProvider,
        ikm: &[u8],
        salt: &[u8; SALT_LEN],
        record_size: u32,
        key_id: &[u8],
    ) -> Result<Self, Error> {
        if record_size < MIN_RECORD_SIZE {
            return Err(Error::RecordSizeTooSmall);
        }
        if key_id.len() > MAX_KEY_ID_LEN {
            return Err(Error::KeyIdTooLong);
        }
        let max_data =
            usize::try_from(record_size).map_err(|_| Error::RecordSizeTooLarge)? - RECORD_OVERHEAD;
        let keys = RecordKey::derive(provider, salt, ikm)?;
        let header = Header {
            salt: *salt,
            record_size,
            key_id: key_id.to_vec(),
        };
        let mut encoded = Vec::with_capacity(HEADER_FIXED_LEN + key_id.len());
        header.encode(&mut encoded);
        Ok(Self {
            keys,
            header: Some(encoded),
            record_size,
            max_data,
            padding: 0,
            pending: Zeroizing::new(Vec::new()),
            error: None,
        })
    }

    /// Sets the number of zero octets after the delimiter of each record
    /// not yet written; the default is none. Padding hides the length of
    /// the data from observers of the coded body's length.
    ///
    /// Fails with [`Error::InvalidPadding`] unless `padding` leaves room
    /// for one octet of data in a record: at most `rs - 18`.
    pub fn set_padding(&mut self, padding: usize) -> Result<(), Error> {
        if padding >= self.max_data {
            return Err(Error::InvalidPadding);
        }
        self.padding = padding;
        Ok(())
    }

    /// The record size `rs`.
    pub fn record_size(&self) -> u32 {
        self.record_size
    }

    /// Takes `data` and appends to `out` the header, on the first call,
    /// and every record that the data so far fills and that is known not
    /// to be the last.
    ///
    /// Fails with [`Error::Crypto`] when the provider fails to encrypt and
    /// with [`Error::SequenceOverflow`] after 2^64 - 1 records; `out` then
    /// holds only complete records.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let result = self.push_inner(data, out);
        if let Err(e) = result {
            self.error = Some(e);
        }
        result
    }

    /// Appends to `out` the header, if no call wrote it yet, and the last
    /// record, which holds the data not yet in a record.
    ///
    /// Fails as [`push`](Self::push) does.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        self.write_header(out);
        let len = self.pending.len();
        let padding = self.padding.min(self.max_data - len);
        self.seal(len, LAST_DELIMITER, padding, out)
    }

    fn push_inner(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        self.write_header(out);
        while !data.is_empty() {
            if self.pending.len() == self.max_data {
                // More data follows, so the record is not the last.
                let len = self.max_data - self.padding;
                self.seal(len, DELIMITER, self.padding, out)?;
            }
            let take = (self.max_data - self.pending.len()).min(data.len());
            let (head, rest) = data.split_at(take);
            // Grow by at most one record's data and never reallocate past
            // it, so that no freed allocation keeps a copy of the data.
            if self.pending.capacity() < self.pending.len() + take {
                let want = self
                    .pending
                    .capacity()
                    .saturating_mul(2)
                    .clamp(self.pending.len() + take, self.max_data);
                grow_zeroized(&mut self.pending, want);
            }
            self.pending.extend_from_slice(head);
            data = rest;
        }
        Ok(())
    }

    fn write_header(&mut self, out: &mut Vec<u8>) {
        if let Some(header) = self.header.take() {
            out.extend_from_slice(&header);
        }
    }

    /// Appends the record of the first `len` pending octets to `out`.
    fn seal(
        &mut self,
        len: usize,
        delimiter: u8,
        padding: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let nonce = self.keys.next_nonce()?;
        let data = self.pending.get(..len).ok_or(Error::InvalidPadding)?;
        let start = out.len();
        out.reserve(len + padding + RECORD_OVERHEAD);
        out.extend_from_slice(data);
        out.push(delimiter);
        out.resize(out.len() + padding, 0);
        let plaintext = out.get_mut(start..).unwrap_or_default();
        match self.keys.key.seal(&nonce, &[], plaintext) {
            Ok(tag) => out.extend_from_slice(&tag),
            Err(e) => {
                plaintext.zeroize();
                out.truncate(start);
                return Err(e.into());
            }
        }
        self.pending.drain(..len);
        Ok(())
    }
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The keys and the buffered data are secret.
        f.debug_struct("Encoder")
            .field("record_size", &self.record_size)
            .field("padding", &self.padding)
            .field("records", &self.keys.seq)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Moves `buf` into an allocation of `capacity` octets, clearing the old
/// one, unlike `Vec::reserve`, which frees it as it is.
fn grow_zeroized(buf: &mut Zeroizing<Vec<u8>>, capacity: usize) {
    let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
    grown.extend_from_slice(buf);
    *buf = grown;
}
