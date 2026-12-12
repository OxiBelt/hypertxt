//! The `ORIGIN` frame (RFC 8336 §2).
//!
//! It is an extension frame, which the decoder returns as
//! [`Frame::Unknown`](super::Frame::Unknown): [`OriginFrame::decode`]
//! reads its payload.

use super::encode::{check_len, put_header};
use super::{EncodeError, ErrorCode, FrameError, FrameType, StreamId, Unknown};

/// An `ORIGIN` frame (type 0xc) on stream 0: a server lists origins that
/// it would like the client to add to the connection's Origin Set
/// (RFC 8336 §2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginFrame<'a> {
    /// The flags of the frame. RFC 8336 defines none; see
    /// [`is_understood`](Self::is_understood).
    pub flags: u8,
    /// The `Origin-Entry` fields, each checked to fit the payload.
    entries: &'a [u8],
}

impl<'a> OriginFrame<'a> {
    /// The flags reserved for changes that clients of RFC 8336 do not
    /// understand: a frame with any of them MUST be ignored (§2.2).
    pub const RESERVED_FLAGS: u8 = 0x0f;

    /// Reads an `ORIGIN` frame that the decoder returned as unknown.
    ///
    /// `None` if `frame` has another type, or is on a stream other than 0,
    /// where the frame is invalid and MUST be ignored (§2.2). A payload
    /// whose last entry is shorter than its `Origin-Len` field says is a
    /// `FRAME_SIZE_ERROR` (RFC 9113 §4.2), a connection error, unless a
    /// [reserved flag](Self::RESERVED_FLAGS) is set: such a frame MUST be
    /// ignored, and may lay out its payload otherwise, so it is not
    /// checked and its [entries](Self::entries) stop at the first that
    /// does not fit.
    pub fn decode(frame: &Unknown<'a>) -> Option<Result<Self, FrameError>> {
        if frame.header.frame_type != FrameType::ORIGIN || !frame.header.stream_id.is_zero() {
            return None;
        }
        let checked = frame.header.flags & Self::RESERVED_FLAGS == 0;
        let mut rest = if checked { frame.payload } else { &[][..] };
        while !rest.is_empty() {
            match entry(rest) {
                Some((_, next)) => rest = next,
                None => {
                    return Some(Err(FrameError::Connection {
                        code: ErrorCode::FRAME_SIZE_ERROR,
                        reason: "ORIGIN entry shorter than its length",
                    }));
                }
            }
        }
        Some(Ok(Self {
            flags: frame.header.flags,
            entries: frame.payload,
        }))
    }

    /// Whether no [reserved flag](Self::RESERVED_FLAGS) is set, so that a
    /// client processes the frame rather than ignore it.
    pub fn is_understood(&self) -> bool {
        self.flags & Self::RESERVED_FLAGS == 0
    }

    /// The `ASCII-Origin` fields in order, not checked: a field that does
    /// not parse as an origin MUST be ignored (§2.2).
    pub fn entries(&self) -> OriginEntries<'a> {
        OriginEntries { rest: self.entries }
    }
}

/// The entries of an [`OriginFrame`].
#[derive(Clone, Debug)]
pub struct OriginEntries<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for OriginEntries<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (origin, rest) = entry(self.rest)?;
        self.rest = rest;
        Some(origin)
    }
}

/// The first `Origin-Entry` of `bytes` and what follows it, or `None` if
/// it does not fit.
fn entry(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes(*len));
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// Appends an `ORIGIN` frame on stream 0 with one entry per origin, in
/// order. The caller keeps the frame within the peer's
/// `SETTINGS_MAX_FRAME_SIZE`. Fails for an origin longer than 65,535
/// octets and an oversized frame.
pub fn encode_origin(out: &mut Vec<u8>, origins: &[&[u8]]) -> Result<(), EncodeError> {
    let mut len: usize = 0;
    for origin in origins {
        if origin.len() > usize::from(u16::MAX) {
            return Err(EncodeError::PayloadTooLarge);
        }
        len = len.saturating_add(2 + origin.len());
    }
    check_len(len)?;
    put_header(out, len, FrameType::ORIGIN, 0, StreamId::ZERO);
    for origin in origins {
        // Checked above.
        let origin_len = u16::try_from(origin.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&origin_len.to_be_bytes());
        out.extend_from_slice(origin);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{FRAME_HEADER_LEN, Frame, FrameHeader, decode_frame};
    use super::*;

    fn unknown(bytes: &[u8]) -> Unknown<'_> {
        let (n, frame) = decode_frame(bytes, 16_384).unwrap();
        assert_eq!(n, bytes.len());
        let Ok(Frame::Unknown(u)) = frame else {
            panic!("{frame:?}")
        };
        Unknown {
            header: u.header,
            payload: &bytes[FRAME_HEADER_LEN..],
        }
    }

    fn raw(stream: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = FrameHeader {
            length: u32::try_from(payload.len()).unwrap(),
            frame_type: FrameType::ORIGIN,
            flags,
            stream_id: StreamId::new(stream).unwrap(),
        }
        .encode()
        .to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn round_trip() {
        let mut out = Vec::new();
        let origins: [&[u8]; 3] = [b"https://example.com", b"", b"https://a.example:8443"];
        encode_origin(&mut out, &origins).unwrap();
        assert_eq!(out[3], 0xc);
        assert_eq!(&out[5..9], &[0; 4]);
        assert_eq!(&out[9..11], &[0, 19]);
        let u = unknown(&out);
        let frame = OriginFrame::decode(&u).unwrap().unwrap();
        assert!(frame.is_understood());
        assert_eq!(frame.entries().collect::<Vec<_>>(), origins);

        // No entries at all.
        out.clear();
        encode_origin(&mut out, &[]).unwrap();
        let u = unknown(&out);
        let frame = OriginFrame::decode(&u).unwrap().unwrap();
        assert_eq!(frame.entries().count(), 0);

        let long = [b'a'; 65_536];
        assert_eq!(
            encode_origin(&mut out, &[&long[..]]),
            Err(EncodeError::PayloadTooLarge)
        );
    }

    #[test]
    fn malformed_and_ignored_frames() {
        for payload in [&[0][..], &[0, 2, b'a'], &[0, 1, b'a', 0]] {
            let bytes = raw(0, 0, payload);
            assert!(matches!(
                OriginFrame::decode(&unknown(&bytes)),
                Some(Err(FrameError::Connection {
                    code: ErrorCode::FRAME_SIZE_ERROR,
                    ..
                }))
            ));
            // Invalid on another stream, so ignored before reading it.
            let bytes = raw(3, 0, payload);
            assert!(OriginFrame::decode(&unknown(&bytes)).is_none());
        }
        // A reserved flag: whatever the payload, the frame is not checked.
        for payload in [&[0][..], &[0, 2, b'a'], &[0, 1, b'a', 0]] {
            let bytes = raw(0, 0x1, payload);
            let frame = OriginFrame::decode(&unknown(&bytes)).unwrap().unwrap();
            assert!(!frame.is_understood());
            assert!(frame.entries().count() <= 1);
        }
        for (flags, understood) in [(0x1, false), (0x8, false), (0x10, true), (0xf0, true)] {
            let bytes = raw(0, flags, &[0, 1, b'a']);
            let frame = OriginFrame::decode(&unknown(&bytes)).unwrap().unwrap();
            assert_eq!(frame.flags, flags);
            assert_eq!(frame.is_understood(), understood);
        }
        let mut bytes = raw(0, 0, &[]);
        bytes[3] = 0xb;
        assert!(OriginFrame::decode(&unknown(&bytes)).is_none());
    }
}
