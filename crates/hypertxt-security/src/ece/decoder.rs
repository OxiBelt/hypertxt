//! The decoder of the `aes128gcm` content coding.

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use super::{
    DEFAULT_MAX_RECORD_SIZE, DELIMITER, Error, HEADER_FIXED_LEN, Header, LAST_DELIMITER,
    MIN_RECORD_SIZE, RECORD_OVERHEAD, RecordKey, SALT_LEN,
};
use crate::crypto::{AEAD_TAG_LEN, CryptoError, CryptoProvider};

/// Decrypts a body in the `aes128gcm` content coding, in pieces.
///
/// The decoder is built with a key lookup: a closure that gets the
/// [`Header`] of the body once it has been read and returns its input
/// keying material, chosen by [`Header::key_id`], or `None` when it has
/// none. Return a borrowed slice or a [`Zeroizing`] buffer, so that the
/// key does not linger in memory.
///
/// [`push`](Self::push) takes the body as it comes and appends the data
/// of every record it completes to an output buffer;
/// [`finish`](Self::finish) checks the end of the body and appends the
/// data of a last record shorter than `rs`. A record's data is appended
/// only once its tag has been verified, but the body as a whole is
/// authentic only once `finish` succeeds: the data of a body that fails
/// must be discarded.
///
/// The decoder buffers the header and then one record at a time, so it
/// refuses record sizes above a limit,
/// [`DEFAULT_MAX_RECORD_SIZE`] unless
/// [`with_max_record_size`](Self::with_max_record_size) changes it, as
/// soon as it reads `rs` and before it allocates for a record. Its work is
/// linear in the length of the body.
///
/// After an error the decoder returns the same error from every call.
pub struct Decoder<F> {
    provider: CryptoProvider,
    lookup: F,
    max_record_size: u32,
    header: Option<Header>,
    keys: Option<RecordKey>,
    /// The record size once the header has given it, or 0.
    record_size: usize,
    /// The header, then the record, read so far.
    buf: Zeroizing<Vec<u8>>,
    /// Whether the last record (delimiter 2) has been read.
    done: bool,
    error: Option<Error>,
}

impl<F, K> Decoder<F>
where
    F: FnMut(&Header) -> Option<K>,
    K: AsRef<[u8]>,
{
    /// A decoder that gets the input keying material from `lookup`.
    pub fn new(provider: &CryptoProvider, lookup: F) -> Self {
        Self {
            provider: *provider,
            lookup,
            max_record_size: DEFAULT_MAX_RECORD_SIZE,
            header: None,
            keys: None,
            record_size: 0,
            buf: Zeroizing::new(Vec::new()),
            done: false,
            error: None,
        }
    }

    /// Sets the largest record size the decoder accepts, which bounds its
    /// buffer; the default is [`DEFAULT_MAX_RECORD_SIZE`].
    pub fn with_max_record_size(mut self, max_record_size: u32) -> Self {
        self.max_record_size = max_record_size;
        self
    }

    /// The header, once it has been read.
    pub fn header(&self) -> Option<&Header> {
        self.header.as_ref()
    }

    /// Takes the next piece of the body and appends to `out` the data of
    /// every record it completes.
    ///
    /// Fails with:
    ///
    /// - [`Error::RecordSizeTooSmall`] or [`Error::RecordSizeTooLarge`]
    ///   for the header's `rs`;
    /// - [`Error::UnknownKey`] when the lookup returns `None`;
    /// - [`Error::Decrypt`] when a record fails authentication;
    /// - [`Error::MissingDelimiter`] or [`Error::InvalidDelimiter`] for a
    ///   record's padding;
    /// - [`Error::TrailingData`] when the body goes on after its last
    ///   record;
    /// - [`Error::SequenceOverflow`] after 2^64 - 1 records, or
    ///   [`Error::Crypto`] when the provider fails.
    ///
    /// `out` then holds the data of the records whose tags verified: on
    /// [`Error::TrailingData`] after a full-size last record, that record's
    /// data too.
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let result = self.push_inner(input, out);
        if let Err(e) = result {
            self.error = Some(e);
        }
        result
    }

    /// Ends the body: appends to `out` the data of the last record if it
    /// is still buffered, and checks that the body is complete.
    ///
    /// Fails with [`Error::Truncated`] when the body ends inside the
    /// header, before any record or after a record that is not the last;
    /// with [`Error::RecordTooShort`] when the last record is shorter than
    /// 17 octets; and as [`push`](Self::push) does for the last record.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        if self.done {
            return Ok(());
        }
        if self.keys.is_none() || self.buf.is_empty() {
            return Err(Error::Truncated);
        }
        self.open_record(true, out)
    }

    fn push_inner(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        while !input.is_empty() {
            if self.done {
                return Err(Error::TrailingData);
            }
            if self.keys.is_none() {
                input = self.read_header(input)?;
                continue;
            }
            let take = (self.record_size - self.buf.len()).min(input.len());
            let (head, rest) = input.split_at(take);
            // Grow the buffer as data arrives, but never past one record:
            // `Vec` would otherwise double it to up to twice `rs`.
            let len = self.buf.len();
            if self.buf.capacity() < len + take {
                let want = self
                    .buf
                    .capacity()
                    .saturating_mul(2)
                    .clamp(len + take, self.record_size);
                self.buf.reserve_exact(want - len);
            }
            self.buf.extend_from_slice(head);
            input = rest;
            if self.buf.len() == self.record_size {
                // A full record can be the last one: its delimiter says.
                self.open_record(false, out)?;
            }
        }
        Ok(())
    }

    /// Reads header octets from `input` and returns the rest; once the
    /// header is complete, looks up the key.
    fn read_header<'i>(&mut self, mut input: &'i [u8]) -> Result<&'i [u8], Error> {
        loop {
            let need = header_len(&self.buf);
            let take = (need - self.buf.len()).min(input.len());
            let (head, rest) = input.split_at(take);
            self.buf.extend_from_slice(head);
            input = rest;
            if self.record_size == 0
                && let Some(rs) = self.buf.get(SALT_LEN..SALT_LEN + 4)
            {
                self.record_size = self.check_record_size(rs)?;
            }
            if self.buf.len() < need {
                return Ok(input);
            }
            if header_len(&self.buf) == self.buf.len() {
                break;
            }
        }
        let (salt, rest) = self
            .buf
            .split_first_chunk::<SALT_LEN>()
            .ok_or(Error::Truncated)?;
        let (rs, rest) = rest.split_first_chunk::<4>().ok_or(Error::Truncated)?;
        let header = Header {
            salt: *salt,
            record_size: u32::from_be_bytes(*rs),
            key_id: rest.get(1..).unwrap_or_default().to_vec(),
        };
        // The header is kept before the lookup, so that a caller can see
        // which key ID was unknown.
        let header = &*self.header.insert(header);
        let ikm = (self.lookup)(header).ok_or(Error::UnknownKey)?;
        let keys = RecordKey::derive(&self.provider, &header.salt, ikm.as_ref())?;
        drop(ikm);
        self.keys = Some(keys);
        self.buf.clear();
        Ok(input)
    }

    fn check_record_size(&self, rs: &[u8]) -> Result<usize, Error> {
        let rs = <[u8; 4]>::try_from(rs).map_err(|_| Error::Truncated)?;
        let rs = u32::from_be_bytes(rs);
        if rs < MIN_RECORD_SIZE {
            return Err(Error::RecordSizeTooSmall);
        }
        if rs > self.max_record_size {
            return Err(Error::RecordSizeTooLarge);
        }
        usize::try_from(rs).map_err(|_| Error::RecordSizeTooLarge)
    }

    /// Decrypts the buffered record and appends its data to `out`; `last`
    /// tells that the body ends after it.
    fn open_record(&mut self, last: bool, out: &mut Vec<u8>) -> Result<(), Error> {
        let keys = self.keys.as_mut().ok_or(Error::Truncated)?;
        let len = self.buf.len();
        if len < RECORD_OVERHEAD {
            return Err(Error::RecordTooShort);
        }
        let nonce = keys.next_nonce()?;
        let (plaintext, tag) = self.buf.split_at_mut(len - AEAD_TAG_LEN);
        let tag = <&[u8; AEAD_TAG_LEN]>::try_from(&*tag).map_err(|_| Error::RecordTooShort)?;
        keys.key
            .open(&nonce, &[], plaintext, tag)
            .map_err(|e| match e {
                CryptoError::Decrypt => Error::Decrypt,
                e => Error::Crypto(e),
            })?;
        // The delimiter is the last non-zero octet; zeros follow it.
        let at = plaintext
            .iter()
            .rposition(|&b| b != 0)
            .ok_or(Error::MissingDelimiter)?;
        match plaintext.get(at) {
            Some(&DELIMITER) if last => return Err(Error::Truncated),
            Some(&DELIMITER) => {}
            Some(&LAST_DELIMITER) => self.done = true,
            _ => return Err(Error::InvalidDelimiter),
        }
        out.extend_from_slice(plaintext.get(..at).unwrap_or_default());
        self.buf.clear();
        Ok(())
    }

    /// The capacity of the buffer, for the tests of the memory bound.
    #[cfg(all(test, feature = "rustcrypto"))]
    pub(super) fn buffer_capacity(&self) -> usize {
        self.buf.capacity()
    }
}

/// The length of the header whose first octets are `buf`, as far as they
/// tell: the fixed part, then the fixed part and the key ID.
fn header_len(buf: &[u8]) -> usize {
    match buf.get(HEADER_FIXED_LEN - 1) {
        Some(&idlen) => HEADER_FIXED_LEN + usize::from(idlen),
        None => HEADER_FIXED_LEN,
    }
}

impl<F> fmt::Debug for Decoder<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The keys and the buffered record are secret.
        f.debug_struct("Decoder")
            .field("max_record_size", &self.max_record_size)
            .field("header", &self.header)
            .field("records", &self.keys.as_ref().map(|k| k.seq))
            .field("done", &self.done)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}
