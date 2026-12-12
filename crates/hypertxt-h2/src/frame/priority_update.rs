//! The `PRIORITY_UPDATE` frame of extensible priorities (RFC 9218 §7.1).
//!
//! It is an extension frame, which the decoder returns as
//! [`Frame::Unknown`](super::Frame::Unknown): [`PriorityUpdate::decode`]
//! reads its payload.

use super::encode::{check_len, check_stream, put_header};
use super::{EncodeError, ErrorCode, FrameError, FrameType, StreamId, Unknown};

/// A `PRIORITY_UPDATE` frame (type 0x10): the priority parameters a client
/// asks for the response on another stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorityUpdate<'a> {
    /// The stream whose response is prioritized, never 0.
    pub prioritized_stream_id: StreamId,
    /// The priority parameters, in the syntax of the `Priority` field
    /// (RFC 9218 §5), not checked here.
    pub field_value: &'a [u8],
}

impl<'a> PriorityUpdate<'a> {
    /// Reads a `PRIORITY_UPDATE` frame that the decoder returned as
    /// unknown, or `None` if `frame` has another type. The errors are the
    /// connection errors of RFC 9218 §7.1: the frame is not on stream 0,
    /// or prioritizes stream 0, and a payload too short for the stream
    /// identifier is a `FRAME_SIZE_ERROR`.
    pub fn decode(frame: &Unknown<'a>) -> Option<Result<Self, FrameError>> {
        if frame.header.frame_type != FrameType::PRIORITY_UPDATE {
            return None;
        }
        Some(Self::decode_payload(frame))
    }

    fn decode_payload(frame: &Unknown<'a>) -> Result<Self, FrameError> {
        if !frame.header.stream_id.is_zero() {
            return Err(FrameError::connection(
                ErrorCode::PROTOCOL_ERROR,
                "PRIORITY_UPDATE on a stream other than 0",
            ));
        }
        let Some((id, field_value)) = frame.payload.split_first_chunk::<4>() else {
            return Err(FrameError::connection(
                ErrorCode::FRAME_SIZE_ERROR,
                "PRIORITY_UPDATE shorter than 4 octets",
            ));
        };
        let prioritized_stream_id = StreamId::from_masked(u32::from_be_bytes(*id));
        if prioritized_stream_id.is_zero() {
            return Err(FrameError::connection(
                ErrorCode::PROTOCOL_ERROR,
                "PRIORITY_UPDATE for stream 0",
            ));
        }
        Ok(Self {
            prioritized_stream_id,
            field_value,
        })
    }
}

/// Appends a `PRIORITY_UPDATE` frame for `prioritized_stream_id` with the
/// priority parameters `field_value`, such as
/// `Priority::serialize` gives. Fails for stream 0 and an oversized value.
pub fn encode_priority_update(
    out: &mut Vec<u8>,
    prioritized_stream_id: StreamId,
    field_value: &[u8],
) -> Result<(), EncodeError> {
    check_stream(prioritized_stream_id)?;
    let len = field_value.len().saturating_add(4);
    check_len(len)?;
    put_header(out, len, FrameType::PRIORITY_UPDATE, 0, StreamId::ZERO);
    out.extend_from_slice(&prioritized_stream_id.value().to_be_bytes());
    out.extend_from_slice(field_value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{FRAME_HEADER_LEN, Frame, FrameHeader, decode_frame};
    use super::*;

    fn decoded(bytes: &[u8]) -> Result<PriorityUpdate<'_>, FrameError> {
        let (n, frame) = decode_frame(bytes, 16_384).unwrap();
        assert_eq!(n, bytes.len());
        let Ok(Frame::Unknown(u)) = frame else {
            panic!("{frame:?}")
        };
        let header = u.header;
        let payload = &bytes[FRAME_HEADER_LEN..];
        PriorityUpdate::decode(&Unknown { header, payload }).unwrap()
    }

    #[test]
    fn round_trip() {
        let mut out = Vec::new();
        let id = StreamId::new(5).unwrap();
        encode_priority_update(&mut out, id, b"u=1, i").unwrap();
        assert_eq!(out[3], 0x10);
        let update = decoded(&out).unwrap();
        assert_eq!(update.prioritized_stream_id, id);
        assert_eq!(update.field_value, b"u=1, i");
        // An empty value asks for the defaults.
        out.clear();
        encode_priority_update(&mut out, id, b"").unwrap();
        assert_eq!(decoded(&out).unwrap().field_value, b"");
        assert_eq!(
            encode_priority_update(&mut out, StreamId::ZERO, b""),
            Err(EncodeError::StreamZero)
        );
    }

    #[test]
    fn invalid_frames_are_connection_errors() {
        let frame = |stream: u32, payload: &[u8]| {
            let mut out = FrameHeader {
                length: u32::try_from(payload.len()).unwrap(),
                frame_type: FrameType::PRIORITY_UPDATE,
                flags: 0,
                stream_id: StreamId::new(stream).unwrap(),
            }
            .encode()
            .to_vec();
            out.extend_from_slice(payload);
            out
        };
        let code = |bytes: Vec<u8>| decoded(&bytes).unwrap_err().code();
        assert_eq!(code(frame(1, &[0, 0, 0, 3])), ErrorCode::PROTOCOL_ERROR);
        assert_eq!(
            code(frame(0, &[0, 0, 0, 0, b'i'])),
            ErrorCode::PROTOCOL_ERROR
        );
        // The reserved bit is ignored.
        assert_eq!(code(frame(0, &[0x80, 0, 0, 0])), ErrorCode::PROTOCOL_ERROR);
        assert_eq!(code(frame(0, &[0, 0, 3])), ErrorCode::FRAME_SIZE_ERROR);
        let bytes = frame(0, &[0x80, 0, 0, 7]);
        let ok = decoded(&bytes).unwrap();
        assert_eq!(ok.prioritized_stream_id, StreamId::new(7).unwrap());
        // Other unknown frames are not this one.
        let other = Unknown {
            header: FrameHeader {
                length: 0,
                frame_type: FrameType(0x20),
                flags: 0,
                stream_id: StreamId::ZERO,
            },
            payload: &[],
        };
        assert_eq!(PriorityUpdate::decode(&other), None);
    }
}
