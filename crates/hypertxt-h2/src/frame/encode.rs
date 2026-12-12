//! Encoding of frames into a byte buffer.

use core::fmt;

use super::settings::{Setting, SettingId};
use super::{
    DEFAULT_MAX_FRAME_SIZE, ErrorCode, FrameHeader, FrameType, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE,
    StreamId, flags,
};

/// A frame the encoders refuse to write because the peer would have to
/// reject it. Nothing is appended to the output when an encoder fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The payload is longer than any frame can carry (2^24 - 1 octets).
    PayloadTooLarge,
    /// A frame type that belongs to a stream was given stream 0.
    StreamZero,
    /// A `PUSH_PROMISE` promised stream 0 or a client-initiated stream.
    InvalidPromisedStream,
    /// A `PUSH_PROMISE` on a stream the server initiated: a promise must
    /// be associated with a request of the client (RFC 9113 §6.6).
    InvalidAssociatedStream,
    /// A `WINDOW_UPDATE` increment of 0 or above 2^31 - 1.
    InvalidIncrement,
    /// A setting value out of the range its identifier allows.
    InvalidSetting(SettingId),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => {
                f.write_str("HTTP/2 frame payload longer than 2^24 - 1 octets")
            }
            Self::StreamZero => f.write_str("HTTP/2 stream frame on stream 0"),
            Self::InvalidPromisedStream => f.write_str("invalid HTTP/2 promised stream"),
            Self::InvalidAssociatedStream => {
                f.write_str("HTTP/2 push promise on a server-initiated stream")
            }
            Self::InvalidIncrement => f.write_str("HTTP/2 window increment out of range"),
            Self::InvalidSetting(id) => write!(f, "HTTP/2 setting {id:?} out of range"),
        }
    }
}

impl core::error::Error for EncodeError {}

/// Appends a frame header. Every caller checks `length` with `check_len`
/// (or bounds it by a clamped maximum frame size) first.
pub(super) fn put_header(
    out: &mut Vec<u8>,
    length: usize,
    frame_type: FrameType,
    flags: u8,
    id: StreamId,
) {
    debug_assert!(length <= MAX_MAX_FRAME_SIZE as usize);
    let length = u32::try_from(length).unwrap_or(u32::MAX);
    let header = FrameHeader {
        length,
        frame_type,
        flags,
        stream_id: id,
    };
    out.extend_from_slice(&header.encode());
}

pub(super) fn check_len(len: usize) -> Result<(), EncodeError> {
    if len > MAX_MAX_FRAME_SIZE as usize {
        Err(EncodeError::PayloadTooLarge)
    } else {
        Ok(())
    }
}

pub(super) fn check_stream(id: StreamId) -> Result<(), EncodeError> {
    if id.is_zero() {
        Err(EncodeError::StreamZero)
    } else {
        Ok(())
    }
}

/// Appends a `DATA` frame without padding.
///
/// The caller keeps `data` within the peer's `SETTINGS_MAX_FRAME_SIZE` and
/// its flow-control windows. Fails on stream 0 and on data longer than
/// 2^24 - 1 octets.
pub fn encode_data(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    data: &[u8],
    end_stream: bool,
) -> Result<(), EncodeError> {
    check_stream(stream_id)?;
    check_len(data.len())?;
    let f = if end_stream { flags::END_STREAM } else { 0 };
    put_header(out, data.len(), FrameType::DATA, f, stream_id);
    out.extend_from_slice(data);
    Ok(())
}

/// Splits a field block into a first fragment and continuation fragments
/// of at most `max_frame_size` octets (clamped to the valid range).
fn split_block(block: &[u8], first_room: usize, max_frame_size: u32) -> (&[u8], &[u8], usize) {
    let max = max_frame_size.clamp(DEFAULT_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE) as usize;
    let first_len = block.len().min(max - first_room);
    let (first, rest) = block.split_at(first_len);
    (first, rest, max)
}

fn put_continuations(out: &mut Vec<u8>, stream_id: StreamId, mut rest: &[u8], max: usize) {
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(rest.len().min(max));
        let f = if tail.is_empty() {
            flags::END_HEADERS
        } else {
            0
        };
        put_header(out, chunk.len(), FrameType::CONTINUATION, f, stream_id);
        out.extend_from_slice(chunk);
        rest = tail;
    }
}

/// Appends a `HEADERS` frame carrying the encoded field block `block`,
/// followed by as many `CONTINUATION` frames as `max_frame_size` (the
/// peer's `SETTINGS_MAX_FRAME_SIZE`, clamped to the valid range) requires.
/// Fails on stream 0.
pub fn encode_headers(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    block: &[u8],
    end_stream: bool,
    max_frame_size: u32,
) -> Result<(), EncodeError> {
    check_stream(stream_id)?;
    let (first, rest, max) = split_block(block, 0, max_frame_size);
    let mut f = if end_stream { flags::END_STREAM } else { 0 };
    if rest.is_empty() {
        f |= flags::END_HEADERS;
    }
    put_header(out, first.len(), FrameType::HEADERS, f, stream_id);
    out.extend_from_slice(first);
    put_continuations(out, stream_id, rest, max);
    Ok(())
}

/// Appends a `PUSH_PROMISE` frame reserving `promised_stream_id`, followed
/// by as many `CONTINUATION` frames as `max_frame_size` requires. Fails
/// unless the associated stream is client-initiated and the promised stream
/// server-initiated.
pub fn encode_push_promise(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    promised_stream_id: StreamId,
    block: &[u8],
    max_frame_size: u32,
) -> Result<(), EncodeError> {
    check_stream(stream_id)?;
    if !stream_id.is_client_initiated() {
        return Err(EncodeError::InvalidAssociatedStream);
    }
    if !promised_stream_id.is_server_initiated() {
        return Err(EncodeError::InvalidPromisedStream);
    }
    let (first, rest, max) = split_block(block, 4, max_frame_size);
    let f = if rest.is_empty() {
        flags::END_HEADERS
    } else {
        0
    };
    put_header(out, first.len() + 4, FrameType::PUSH_PROMISE, f, stream_id);
    out.extend_from_slice(&promised_stream_id.value().to_be_bytes());
    out.extend_from_slice(first);
    put_continuations(out, stream_id, rest, max);
    Ok(())
}

/// Appends a single `CONTINUATION` frame. Fails on stream 0 and on a
/// fragment longer than 2^24 - 1 octets.
pub fn encode_continuation(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    fragment: &[u8],
    end_headers: bool,
) -> Result<(), EncodeError> {
    check_stream(stream_id)?;
    check_len(fragment.len())?;
    let f = if end_headers { flags::END_HEADERS } else { 0 };
    put_header(out, fragment.len(), FrameType::CONTINUATION, f, stream_id);
    out.extend_from_slice(fragment);
    Ok(())
}

/// Appends a `RST_STREAM` frame. Fails on stream 0.
pub fn encode_rst_stream(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    error_code: ErrorCode,
) -> Result<(), EncodeError> {
    check_stream(stream_id)?;
    put_header(out, 4, FrameType::RST_STREAM, 0, stream_id);
    out.extend_from_slice(&error_code.0.to_be_bytes());
    Ok(())
}

/// Appends a `SETTINGS` frame with `settings`, in order. Fails if a value
/// is out of its range ([`Setting::validate`]) or the frame would be longer
/// than 2^24 - 1 octets.
pub fn encode_settings(out: &mut Vec<u8>, settings: &[Setting]) -> Result<(), EncodeError> {
    let len = settings.len().saturating_mul(Setting::LEN);
    check_len(len)?;
    if let Some(bad) = settings.iter().find(|s| s.validate().is_err()) {
        return Err(EncodeError::InvalidSetting(bad.id));
    }
    put_header(out, len, FrameType::SETTINGS, 0, StreamId::ZERO);
    for setting in settings {
        out.extend_from_slice(&setting.encode());
    }
    Ok(())
}

/// Appends a `SETTINGS` frame that acknowledges the peer's settings.
pub fn encode_settings_ack(out: &mut Vec<u8>) {
    put_header(out, 0, FrameType::SETTINGS, flags::ACK, StreamId::ZERO);
}

/// Appends a `PING` frame.
pub fn encode_ping(out: &mut Vec<u8>, payload: [u8; 8], ack: bool) {
    let f = if ack { flags::ACK } else { 0 };
    put_header(out, 8, FrameType::PING, f, StreamId::ZERO);
    out.extend_from_slice(&payload);
}

/// Appends a `GOAWAY` frame.
pub fn encode_goaway(
    out: &mut Vec<u8>,
    last_stream_id: StreamId,
    error_code: ErrorCode,
    debug_data: &[u8],
) -> Result<(), EncodeError> {
    check_len(debug_data.len().saturating_add(8))?;
    put_header(
        out,
        debug_data.len() + 8,
        FrameType::GOAWAY,
        0,
        StreamId::ZERO,
    );
    out.extend_from_slice(&last_stream_id.value().to_be_bytes());
    out.extend_from_slice(&error_code.0.to_be_bytes());
    out.extend_from_slice(debug_data);
    Ok(())
}

/// Appends a `WINDOW_UPDATE` frame for a stream, or for the connection on
/// stream 0. Fails unless `increment` is between 1 and 2^31 - 1.
pub fn encode_window_update(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    increment: u32,
) -> Result<(), EncodeError> {
    if increment == 0 || increment > MAX_WINDOW_SIZE {
        return Err(EncodeError::InvalidIncrement);
    }
    put_header(out, 4, FrameType::WINDOW_UPDATE, 0, stream_id);
    out.extend_from_slice(&increment.to_be_bytes());
    Ok(())
}
