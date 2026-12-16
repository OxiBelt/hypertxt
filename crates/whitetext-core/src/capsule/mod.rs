//! The Capsule Protocol and HTTP Datagrams in capsules (RFC 9297),
//! without I/O.
//!
//! Upgrade tokens such as `connect-udp` (RFC 9298) and `connect-ip` (RFC
//! 9484) carry a sequence of capsules on the request's data stream: the
//! bytes after the 101 response over HTTP/1.1, or the `DATA` frames of an
//! extended `CONNECT` stream over HTTP/2 (§3.1). A capsule is a type, a
//! length and a value, the first two as variable-length integers
//! ([`varint`], §3.2). The `DATAGRAM` capsule ([`DATAGRAM`]) carries an
//! HTTP Datagram (§3.5); HTTP/3 datagrams in QUIC `DATAGRAM` frames (§2.1)
//! wait for the HTTP/3 work.
//!
//! ```
//! use whitetext_core::capsule::{Capsule, Decoder, Event, DATAGRAM};
//!
//! let mut stream = Vec::new();
//! Capsule::datagram(b"\x00payload".to_vec()).encode(&mut stream)?;
//! Capsule::new(0x2a, b"unknown".to_vec()).encode(&mut stream)?;
//!
//! let mut decoder = Decoder::new(1500);
//! decoder.push(&stream);
//! let Some(Event::Capsule(first)) = decoder.next() else { panic!() };
//! assert_eq!(first.capsule_type, DATAGRAM);
//! assert_eq!(first.value, b"\x00payload");
//! // Endpoints skip capsules of unknown types (§3.2).
//! assert!(matches!(decoder.next(), Some(Event::Capsule(c)) if c.capsule_type == 0x2a));
//! assert!(decoder.next().is_none());
//! decoder.finish()?; // nothing truncated
//! # Ok::<(), whitetext_core::capsule::CapsuleError>(())
//! ```
//!
//! The [`Decoder`] buffers a capsule until it is whole, up to a maximum
//! value length; a longer capsule is skipped as it arrives, without being
//! buffered (§3.5), and reported as [`Event::Skipped`]. A data stream that
//! ends inside a capsule is malformed (§3.3): see [`Decoder::finish`].
//!
//! A message that uses the Capsule Protocol has no content: it must not
//! carry `Content-Length`, `Content-Type` or `Transfer-Encoding`, and a
//! response must not be 204, 205 or 206 (§3.2); [`check_request`] and
//! [`check_response`] check that. Endpoints say they use the protocol with
//! `Capsule-Protocol: ?1` (§3.4, [`header_value`], [`is_signaled`]).

pub mod varint;

use alloc::vec::Vec;
use core::fmt;

use crate::sf::Item;
use crate::{HeaderMap, HeaderName, HeaderValue, RequestHead, ResponseHead, StatusCode};

/// The `DATAGRAM` capsule type (§3.5): its value is an HTTP Datagram
/// payload.
pub const DATAGRAM: u64 = 0x00;

/// One capsule: its type and value (§3.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Capsule {
    /// The capsule type.
    pub capsule_type: u64,
    /// The value.
    pub value: Vec<u8>,
}

impl Capsule {
    /// A capsule of `capsule_type` holding `value`.
    pub fn new(capsule_type: u64, value: Vec<u8>) -> Self {
        Self {
            capsule_type,
            value,
        }
    }

    /// A `DATAGRAM` capsule holding the HTTP Datagram `payload` (§3.5).
    pub fn datagram(payload: Vec<u8>) -> Self {
        Self::new(DATAGRAM, payload)
    }

    /// Appends the capsule to `out`: type, length, value. Fails, appending
    /// nothing, if the type is above [`varint::MAX`].
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CapsuleError> {
        encode_header(self.capsule_type, self.value.len(), out)?;
        out.extend_from_slice(&self.value);
        Ok(())
    }

    /// The encoded length of the capsule.
    pub fn encoded_len(&self) -> Option<usize> {
        let len = u64::try_from(self.value.len()).ok()?;
        Some(varint::encoded_len(self.capsule_type)? + varint::encoded_len(len)? + self.value.len())
    }
}

/// Appends the type and length of a capsule whose value of `len` bytes
/// follows, for writing a value without copying it into a [`Capsule`].
pub fn encode_header(capsule_type: u64, len: usize, out: &mut Vec<u8>) -> Result<(), CapsuleError> {
    let len = u64::try_from(len).map_err(|_| CapsuleError::TooLarge)?;
    if varint::encoded_len(capsule_type).is_none() || varint::encoded_len(len).is_none() {
        return Err(CapsuleError::TooLarge);
    }
    varint::encode(capsule_type, out);
    varint::encode(len, out);
    Ok(())
}

/// What a [`Decoder`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A whole capsule.
    Capsule(Capsule),
    /// A capsule whose value is longer than the decoder's maximum: it is
    /// skipped as it arrives, without being buffered (§3.5). Whether that
    /// is acceptable depends on its type.
    Skipped {
        /// The capsule type.
        capsule_type: u64,
        /// The length of the value.
        length: u64,
    },
}

/// Decodes the capsules of a data stream as its bytes arrive.
#[derive(Clone, Debug)]
pub struct Decoder {
    buf: Vec<u8>,
    pos: usize,
    /// Bytes of an oversized capsule still to be skipped.
    skip: u64,
    max_value_len: usize,
}

impl Decoder {
    /// A decoder that buffers capsule values of at most `max_value_len`
    /// bytes and skips longer ones.
    pub fn new(max_value_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            skip: 0,
            max_value_len,
        }
    }

    /// Adds received bytes. Call [`next`](Self::next) until it returns
    /// `None` after each push, so that at most one capsule is buffered.
    pub fn push(&mut self, mut data: &[u8]) {
        if self.skip > 0 {
            let n = usize::try_from(self.skip)
                .unwrap_or(usize::MAX)
                .min(data.len());
            data = &data[n..];
            self.skip -= n as u64;
        }
        if self.pos > 0 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// The next capsule, or `None` until more bytes arrive.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Event> {
        let input = &self.buf[self.pos..];
        let (capsule_type, a) = varint::decode(input)?;
        let (length, b) = varint::decode(&input[a..])?;
        let start = a + b;
        if length > self.max_value_len as u64 {
            let available = (input.len() - start) as u64;
            let taken = available.min(length);
            self.skip = length - taken;
            // `taken` is at most the buffered length.
            self.pos += start + usize::try_from(taken).unwrap_or(0);
            return Some(Event::Skipped {
                capsule_type,
                length,
            });
        }
        // Not above `max_value_len`, so it fits in usize.
        let length = usize::try_from(length).ok()?;
        let end = start.checked_add(length)?;
        let value = input.get(start..end)?.to_vec();
        self.pos += end;
        Some(Event::Capsule(Capsule::new(capsule_type, value)))
    }

    /// Whether the decoder holds part of a capsule.
    pub fn is_partial(&self) -> bool {
        self.skip > 0 || self.pos < self.buf.len()
    }

    /// Checks, at the end of the data stream, that no capsule was cut
    /// short: a truncated last capsule makes the message malformed
    /// (§3.3).
    pub fn finish(&self) -> Result<(), CapsuleError> {
        if self.is_partial() {
            return Err(CapsuleError::Truncated);
        }
        Ok(())
    }
}

/// Whether `headers` say the Capsule Protocol is in use:
/// `Capsule-Protocol: ?1` (§3.4). Any other value, a field sent in
/// several lines (which makes it a List) or a value that does not parse
/// counts as absent; parameters are ignored.
pub fn is_signaled(headers: &HeaderMap) -> bool {
    let mut lines = headers.get_all(HeaderName::CAPSULE_PROTOCOL).peekable();
    if lines.peek().is_none() {
        return false;
    }
    Item::parse_lines(lines)
        .ok()
        .and_then(|item| item.bare_item.as_boolean())
        .unwrap_or(false)
}

/// The value `?1` of `Capsule-Protocol` (§3.4).
pub fn header_value() -> HeaderValue {
    HeaderValue::from_static("?1")
}

/// Checks that a request that uses the Capsule Protocol carries no
/// content fields (§3.2): `Content-Length`, `Content-Type` and
/// `Transfer-Encoding` make it malformed.
pub fn check_request(head: &RequestHead) -> Result<(), CapsuleError> {
    check_fields(&head.headers)
}

/// Checks that a response that uses the Capsule Protocol carries no
/// content fields and is not 204, 205 or 206 (§3.2). The Capsule Protocol
/// is in use only after a 2xx or 101 response ([`in_use`]).
pub fn check_response(head: &ResponseHead) -> Result<(), CapsuleError> {
    if matches!(head.status.as_u16(), 204..=206) {
        return Err(CapsuleError::Malformed);
    }
    check_fields(&head.headers)
}

/// Whether a response with `status` starts the data stream: 2xx or 101
/// (§3.1, §3.2).
pub fn in_use(status: StatusCode) -> bool {
    status.is_success() || status == StatusCode::SWITCHING_PROTOCOLS
}

fn check_fields(headers: &HeaderMap) -> Result<(), CapsuleError> {
    let content = [
        HeaderName::CONTENT_LENGTH,
        HeaderName::CONTENT_TYPE,
        HeaderName::TRANSFER_ENCODING,
    ];
    if content.iter().any(|name| headers.contains(name)) {
        return Err(CapsuleError::Malformed);
    }
    Ok(())
}

/// An error of the Capsule Protocol, which makes the HTTP message
/// malformed or incomplete (§3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CapsuleError {
    /// The data stream ended inside a capsule.
    Truncated,
    /// A capsule's value holds more or fewer bytes than its type defines.
    InvalidValue,
    /// A message that uses the Capsule Protocol has content fields or a
    /// forbidden status (§3.2).
    Malformed,
    /// A type or length is above the largest variable-length integer.
    TooLarge,
}

impl fmt::Display for CapsuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "data stream ended inside a capsule",
            Self::InvalidValue => "malformed capsule value",
            Self::Malformed => "message cannot use the Capsule Protocol",
            Self::TooLarge => "capsule type or length too large",
        })
    }
}

impl core::error::Error for CapsuleError {}

#[cfg(test)]
mod tests;
