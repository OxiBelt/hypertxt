//! Encoding of frames into a byte buffer.

use core::fmt;

use super::settings::Setting;
use super::{
    DEFAULT_MAX_FRAME_SIZE, ErrorCode, FrameHeader, FrameType, MAX_MAX_FRAME_SIZE, StreamId, flags,
};

/// A payload longer than any frame can carry (2^24 - 1 octets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadTooLarge;

impl fmt::Display for PayloadTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HTTP/2 frame payload longer than 2^24 - 1 octets")
    }
}

impl core::error::Error for PayloadTooLarge {}

fn put_header(out: &mut Vec<u8>, length: usize, frame_type: FrameType, flags: u8, id: StreamId) {
    // Callers bound `length` by MAX_MAX_FRAME_SIZE, which fits in u32.
    let length = u32::try_from(length).unwrap_or(MAX_MAX_FRAME_SIZE);
    let header = FrameHeader {
        length,
        frame_type,
        flags,
        stream_id: id,
    };
    out.extend_from_slice(&header.encode());
}

fn check_len(len: usize) -> Result<(), PayloadTooLarge> {
    if len > MAX_MAX_FRAME_SIZE as usize {
        Err(PayloadTooLarge)
    } else {
        Ok(())
    }
}

/// Appends a `DATA` frame without padding.
///
/// The caller keeps `data` within the peer's `SETTINGS_MAX_FRAME_SIZE` and
/// its flow-control windows.
pub fn encode_data(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    data: &[u8],
    end_stream: bool,
) -> Result<(), PayloadTooLarge> {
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
/// peer's `SETTINGS_MAX_FRAME_SIZE`) requires.
pub fn encode_headers(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    block: &[u8],
    end_stream: bool,
    max_frame_size: u32,
) {
    let (first, rest, max) = split_block(block, 0, max_frame_size);
    let mut f = if end_stream { flags::END_STREAM } else { 0 };
    if rest.is_empty() {
        f |= flags::END_HEADERS;
    }
    put_header(out, first.len(), FrameType::HEADERS, f, stream_id);
    out.extend_from_slice(first);
    put_continuations(out, stream_id, rest, max);
}

/// Appends a `PUSH_PROMISE` frame reserving `promised_stream_id`, followed
/// by as many `CONTINUATION` frames as `max_frame_size` requires.
pub fn encode_push_promise(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    promised_stream_id: StreamId,
    block: &[u8],
    max_frame_size: u32,
) {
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
}

/// Appends a single `CONTINUATION` frame.
pub fn encode_continuation(
    out: &mut Vec<u8>,
    stream_id: StreamId,
    fragment: &[u8],
    end_headers: bool,
) -> Result<(), PayloadTooLarge> {
    check_len(fragment.len())?;
    let f = if end_headers { flags::END_HEADERS } else { 0 };
    put_header(out, fragment.len(), FrameType::CONTINUATION, f, stream_id);
    out.extend_from_slice(fragment);
    Ok(())
}

/// Appends a `RST_STREAM` frame.
pub fn encode_rst_stream(out: &mut Vec<u8>, stream_id: StreamId, error_code: ErrorCode) {
    put_header(out, 4, FrameType::RST_STREAM, 0, stream_id);
    out.extend_from_slice(&error_code.0.to_be_bytes());
}

/// Appends a `SETTINGS` frame with `settings`, in order.
pub fn encode_settings(out: &mut Vec<u8>, settings: &[Setting]) {
    put_header(
        out,
        settings.len().saturating_mul(Setting::LEN),
        FrameType::SETTINGS,
        0,
        StreamId::ZERO,
    );
    for setting in settings {
        out.extend_from_slice(&setting.encode());
    }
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
) -> Result<(), PayloadTooLarge> {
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

/// Appends a `WINDOW_UPDATE` frame. `increment` must be between 1 and
/// 2^31 - 1; its reserved high bit is cleared.
pub fn encode_window_update(out: &mut Vec<u8>, stream_id: StreamId, increment: u32) {
    put_header(out, 4, FrameType::WINDOW_UPDATE, 0, stream_id);
    out.extend_from_slice(&(increment & 0x7fff_ffff).to_be_bytes());
}
