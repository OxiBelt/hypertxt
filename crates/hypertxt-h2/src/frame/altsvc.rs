//! The `ALTSVC` frame of alternative services (RFC 7838 §4).
//!
//! It is an extension frame, which the decoder returns as
//! [`Frame::Unknown`](super::Frame::Unknown): [`AltSvcFrame::decode`]
//! reads its payload.

use super::encode::{check_len, put_header};
use super::{EncodeError, ErrorCode, FrameError, FrameType, StreamId, Unknown};

/// An `ALTSVC` frame (type 0xa): a server advertises the alternative
/// services of an origin, given in the frame on stream 0, or of the
/// origin of the stream the frame is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltSvcFrame<'a> {
    /// The ASCII serialization of an origin (RFC 6454 §6.2), not checked
    /// here; empty on a stream other than 0.
    pub origin: &'a [u8],
    /// The value of an `Alt-Svc` field (RFC 7838 §3), not checked here.
    pub field_value: &'a [u8],
}

impl<'a> AltSvcFrame<'a> {
    /// Reads an `ALTSVC` frame that the decoder returned as unknown, or
    /// `None` if `frame` has another type. A payload too short for its
    /// `Origin-Len` field and origin is a `FRAME_SIZE_ERROR` (RFC 9113
    /// §4.2): a connection error on stream 0 and a stream error on others.
    /// RFC 7838 §4 makes a server ignore the frame instead, which is the
    /// caller's part.
    pub fn decode(frame: &Unknown<'a>) -> Option<Result<Self, FrameError>> {
        if frame.header.frame_type != FrameType::ALTSVC {
            return None;
        }
        Some(Self::decode_payload(frame))
    }

    fn decode_payload(frame: &Unknown<'a>) -> Result<Self, FrameError> {
        let too_short = || {
            let reason = "ALTSVC shorter than its origin";
            let stream_id = frame.header.stream_id;
            if stream_id.is_zero() {
                FrameError::Connection {
                    code: ErrorCode::FRAME_SIZE_ERROR,
                    reason,
                }
            } else {
                FrameError::Stream {
                    stream_id,
                    code: ErrorCode::FRAME_SIZE_ERROR,
                    reason,
                }
            }
        };
        let (len, rest) = frame
            .payload
            .split_first_chunk::<2>()
            .ok_or_else(too_short)?;
        let len = usize::from(u16::from_be_bytes(*len));
        if rest.len() < len {
            return Err(too_short());
        }
        let (origin, field_value) = rest.split_at(len);
        Ok(Self {
            origin,
            field_value,
        })
    }
}

/// Appends an `ALTSVC` frame on `stream_id` for `origin` (empty on a stream
/// other than 0) with the `Alt-Svc` field value `field_value`. The caller
/// keeps the frame within the peer's `SETTINGS_MAX_FRAME_SIZE`. Fails for
/// an origin longer than 65,535 octets and an oversized frame.
pub fn encode_altsvc(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    origin: &[u8],
    field_value: &[u8],
) -> Result<(), EncodeError> {
    let origin_len = u16::try_from(origin.len()).map_err(|_| EncodeError::PayloadTooLarge)?;
    let len = field_value.len().saturating_add(2 + origin.len());
    check_len(len)?;
    put_header(out, len, FrameType::ALTSVC, 0, stream_id);
    out.extend_from_slice(&origin_len.to_be_bytes());
    out.extend_from_slice(origin);
    out.extend_from_slice(field_value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{FRAME_HEADER_LEN, Frame, FrameHeader, decode_frame};
    use super::*;

    fn decoded(bytes: &[u8]) -> Result<AltSvcFrame<'_>, FrameError> {
        let (n, frame) = decode_frame(bytes, 16_384).unwrap();
        assert_eq!(n, bytes.len());
        let Ok(Frame::Unknown(u)) = frame else {
            panic!("{frame:?}")
        };
        let header = u.header;
        let payload = &bytes[FRAME_HEADER_LEN..];
        AltSvcFrame::decode(&Unknown { header, payload }).unwrap()
    }

    #[test]
    fn round_trip() {
        let mut out = Vec::new();
        encode_altsvc(
            &mut out,
            StreamId::ZERO,
            b"https://example.com",
            br#"h2=":443""#,
        )
        .unwrap();
        assert_eq!(out[3], 0xa);
        assert_eq!(&out[9..11], &[0, 19]);
        let frame = decoded(&out).unwrap();
        assert_eq!(frame.origin, b"https://example.com");
        assert_eq!(frame.field_value, br#"h2=":443""#);

        out.clear();
        let id = StreamId::new(3).unwrap();
        encode_altsvc(&mut out, id, b"", b"clear").unwrap();
        let frame = decoded(&out).unwrap();
        assert_eq!(frame.origin, b"");
        assert_eq!(frame.field_value, b"clear");
        assert_eq!(
            encode_altsvc(&mut out, id, &[b'a'; 65_536], b""),
            Err(EncodeError::PayloadTooLarge)
        );
    }

    #[test]
    fn short_payloads_are_frame_size_errors() {
        let frame = |stream: u32, payload: &[u8]| {
            let mut out = FrameHeader {
                length: u32::try_from(payload.len()).unwrap(),
                frame_type: FrameType::ALTSVC,
                flags: 0,
                stream_id: StreamId::new(stream).unwrap(),
            }
            .encode()
            .to_vec();
            out.extend_from_slice(payload);
            out
        };
        for payload in [&[][..], &[0], &[0, 2, b'a']] {
            let bytes = frame(0, payload);
            assert!(matches!(
                decoded(&bytes),
                Err(FrameError::Connection {
                    code: ErrorCode::FRAME_SIZE_ERROR,
                    ..
                })
            ));
            let bytes = frame(5, payload);
            assert!(matches!(
                decoded(&bytes),
                Err(FrameError::Stream {
                    code: ErrorCode::FRAME_SIZE_ERROR,
                    ..
                })
            ));
        }
        // Flags are ignored, and the field value may be empty.
        let mut bytes = frame(0, &[0, 1, b'a']);
        bytes[4] = 0xff;
        assert_eq!(decoded(&bytes).unwrap().origin, b"a");
        let other = Unknown {
            header: FrameHeader {
                length: 0,
                frame_type: FrameType(0xb),
                flags: 0,
                stream_id: StreamId::ZERO,
            },
            payload: &[],
        };
        assert!(AltSvcFrame::decode(&other).is_none());
    }
}
