//! Decoding of frames from a byte buffer.

use super::settings::{SettingsFrame, validate_settings};
use super::{
    DEFAULT_MAX_FRAME_SIZE, ErrorCode, FRAME_HEADER_LEN, FrameError, FrameHeader, FrameType,
    StreamId, flags,
};

/// A decoded frame, borrowing its payload from the input buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// `DATA` (RFC 9113 §6.1).
    Data(Data<'a>),
    /// `HEADERS` (RFC 9113 §6.2).
    Headers(Headers<'a>),
    /// `PRIORITY` (RFC 9113 §6.3).
    Priority(PriorityFrame),
    /// `RST_STREAM` (RFC 9113 §6.4).
    RstStream(RstStream),
    /// `SETTINGS` (RFC 9113 §6.5).
    Settings(SettingsFrame<'a>),
    /// `PUSH_PROMISE` (RFC 9113 §6.6).
    PushPromise(PushPromise<'a>),
    /// `PING` (RFC 9113 §6.7).
    Ping(Ping),
    /// `GOAWAY` (RFC 9113 §6.8).
    GoAway(GoAway<'a>),
    /// `WINDOW_UPDATE` (RFC 9113 §6.9).
    WindowUpdate(WindowUpdate),
    /// `CONTINUATION` (RFC 9113 §6.10).
    Continuation(Continuation<'a>),
    /// A frame of a type this crate does not know.
    Unknown(Unknown<'a>),
}

impl Frame<'_> {
    /// The stream the frame belongs to (0 for connection frames).
    pub const fn stream_id(&self) -> StreamId {
        match self {
            Self::Data(f) => f.stream_id,
            Self::Headers(f) => f.stream_id,
            Self::Priority(f) => f.stream_id,
            Self::RstStream(f) => f.stream_id,
            Self::PushPromise(f) => f.stream_id,
            Self::WindowUpdate(f) => f.stream_id,
            Self::Continuation(f) => f.stream_id,
            Self::Unknown(f) => f.header.stream_id,
            Self::Settings(_) | Self::Ping(_) | Self::GoAway(_) => StreamId::ZERO,
        }
    }
}

/// A `DATA` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data<'a> {
    /// The stream, never 0.
    pub stream_id: StreamId,
    /// The data, without padding.
    pub data: &'a [u8],
    /// Whether `END_STREAM` is set.
    pub end_stream: bool,
    /// The whole payload length, padding included, which is what flow
    /// control counts (RFC 9113 §6.9).
    pub flow_controlled_len: u32,
}

/// The priority fields of `HEADERS` and `PRIORITY` (RFC 7540 §5.3). RFC
/// 9113 §5.3.2 deprecates this scheme; it is parsed so that a stream
/// depending on itself can be rejected as RFC 7540 §5.3.1 requires, and
/// otherwise ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    /// The exclusive flag.
    pub exclusive: bool,
    /// The stream this one depends on.
    pub dependency: StreamId,
    /// The weight minus one.
    pub weight: u8,
}

/// A `HEADERS` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Headers<'a> {
    /// The stream, never 0.
    pub stream_id: StreamId,
    /// The priority fields, if `PRIORITY` is set. A dependency on the
    /// stream itself is a stream error (`PROTOCOL_ERROR`) that the caller
    /// reports after decoding the field block, which keeps the HPACK state
    /// in step.
    pub priority: Option<Priority>,
    /// The field block fragment, without padding.
    pub fragment: &'a [u8],
    /// Whether `END_STREAM` is set.
    pub end_stream: bool,
    /// Whether `END_HEADERS` is set.
    pub end_headers: bool,
}

/// A `PRIORITY` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorityFrame {
    /// The stream, never 0.
    pub stream_id: StreamId,
    /// The priority fields.
    pub priority: Priority,
}

/// A `RST_STREAM` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RstStream {
    /// The stream, never 0.
    pub stream_id: StreamId,
    /// Why the stream is reset.
    pub error_code: ErrorCode,
}

/// A `PUSH_PROMISE` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushPromise<'a> {
    /// The stream the promise is associated with, never 0.
    pub stream_id: StreamId,
    /// The stream the server reserves.
    pub promised_stream_id: StreamId,
    /// The field block fragment, without padding.
    pub fragment: &'a [u8],
    /// Whether `END_HEADERS` is set.
    pub end_headers: bool,
}

/// A `PING` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ping {
    /// Whether `ACK` is set.
    pub ack: bool,
    /// The opaque data.
    pub payload: [u8; 8],
}

/// A `GOAWAY` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoAway<'a> {
    /// The last stream the sender might have processed.
    pub last_stream_id: StreamId,
    /// Why the connection closes.
    pub error_code: ErrorCode,
    /// Opaque diagnostic data.
    pub debug_data: &'a [u8],
}

/// A `WINDOW_UPDATE` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowUpdate {
    /// The stream, or 0 for the connection window.
    pub stream_id: StreamId,
    /// The increment, between 1 and 2^31 - 1.
    pub increment: u32,
}

/// A `CONTINUATION` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Continuation<'a> {
    /// The stream, never 0.
    pub stream_id: StreamId,
    /// The field block fragment.
    pub fragment: &'a [u8],
    /// Whether `END_HEADERS` is set.
    pub end_headers: bool,
}

/// A frame of a type this crate does not know (RFC 9113 §4.1 says to
/// ignore it, except in the middle of a field block).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unknown<'a> {
    /// The frame header.
    pub header: FrameHeader,
    /// The payload.
    pub payload: &'a [u8],
}

/// Decodes the frame at the front of `buf`.
///
/// Returns `None` if `buf` does not hold a whole frame yet. Otherwise
/// returns the number of bytes the frame takes and the frame, or the error
/// RFC 9113 requires for it. `max_frame_size` is the
/// `SETTINGS_MAX_FRAME_SIZE` this endpoint advertised, raised to 16,384 if
/// lower (while a smaller value awaits acknowledgement, pass the larger of
/// the old and new values); a longer frame is a `FRAME_SIZE_ERROR`
/// connection error, reported as soon as its header is in `buf`.
///
/// After a [`FrameError::Stream`] the frame is consumed and decoding can go
/// on with the next one; after a [`FrameError::Connection`] the connection
/// must be closed.
pub fn decode_frame(
    buf: &[u8],
    max_frame_size: u32,
) -> Option<(usize, Result<Frame<'_>, FrameError>)> {
    let header_bytes: &[u8; FRAME_HEADER_LEN] = buf.get(..FRAME_HEADER_LEN)?.try_into().ok()?;
    let header = FrameHeader::parse(header_bytes);
    if header.length > max_frame_size.max(DEFAULT_MAX_FRAME_SIZE) {
        return Some((
            FRAME_HEADER_LEN,
            Err(FrameError::connection(
                ErrorCode::FRAME_SIZE_ERROR,
                "frame longer than SETTINGS_MAX_FRAME_SIZE",
            )),
        ));
    }
    // The length has 24 bits and fits in usize on every supported target.
    let total = FRAME_HEADER_LEN + header.length as usize;
    let payload = buf.get(FRAME_HEADER_LEN..total)?;
    Some((total, decode_payload(header, payload)))
}

fn conn_err<T>(code: ErrorCode, reason: &'static str) -> Result<T, FrameError> {
    Err(FrameError::connection(code, reason))
}

fn protocol<T>(reason: &'static str) -> Result<T, FrameError> {
    conn_err(ErrorCode::PROTOCOL_ERROR, reason)
}

fn frame_size<T>(reason: &'static str) -> Result<T, FrameError> {
    conn_err(ErrorCode::FRAME_SIZE_ERROR, reason)
}

fn decode_payload(header: FrameHeader, payload: &[u8]) -> Result<Frame<'_>, FrameError> {
    let id = header.stream_id;
    match header.frame_type {
        FrameType::DATA => {
            if id.is_zero() {
                return protocol("DATA on stream 0");
            }
            let data = strip_padding(header, payload)?;
            Ok(Frame::Data(Data {
                stream_id: id,
                data,
                end_stream: header.has_flag(flags::END_STREAM),
                flow_controlled_len: header.length,
            }))
        }
        FrameType::HEADERS => {
            if id.is_zero() {
                return protocol("HEADERS on stream 0");
            }
            let mut fragment = strip_padding(header, payload)?;
            let priority = if header.has_flag(flags::PRIORITY) {
                let Some((fields, rest)) = fragment.split_first_chunk::<5>() else {
                    return frame_size("HEADERS too short for its priority fields");
                };
                fragment = rest;
                Some(parse_priority(fields))
            } else {
                None
            };
            // A self-dependency is a stream error, but the field block must
            // still be decoded to keep the HPACK state in step, so the
            // connection layer checks it (`Headers::priority`).
            Ok(Frame::Headers(Headers {
                stream_id: id,
                priority,
                fragment,
                end_stream: header.has_flag(flags::END_STREAM),
                end_headers: header.has_flag(flags::END_HEADERS),
            }))
        }
        FrameType::PRIORITY => {
            if id.is_zero() {
                return protocol("PRIORITY on stream 0");
            }
            let Ok(fields) = <&[u8; 5]>::try_from(payload) else {
                return Err(FrameError::Stream {
                    stream_id: id,
                    code: ErrorCode::FRAME_SIZE_ERROR,
                    reason: "PRIORITY payload is not 5 octets",
                });
            };
            let priority = parse_priority(fields);
            check_self_dependency(id, Some(priority))?;
            Ok(Frame::Priority(PriorityFrame {
                stream_id: id,
                priority,
            }))
        }
        FrameType::RST_STREAM => {
            if id.is_zero() {
                return protocol("RST_STREAM on stream 0");
            }
            let Ok(code) = <[u8; 4]>::try_from(payload) else {
                return frame_size("RST_STREAM payload is not 4 octets");
            };
            Ok(Frame::RstStream(RstStream {
                stream_id: id,
                error_code: ErrorCode(u32::from_be_bytes(code)),
            }))
        }
        FrameType::SETTINGS => {
            if !id.is_zero() {
                return protocol("SETTINGS on a stream other than 0");
            }
            let ack = header.has_flag(flags::ACK);
            if ack && !payload.is_empty() {
                return frame_size("SETTINGS acknowledgement with a payload");
            }
            validate_settings(payload)?;
            Ok(Frame::Settings(SettingsFrame::from_validated(ack, payload)))
        }
        FrameType::PUSH_PROMISE => {
            if id.is_zero() {
                return protocol("PUSH_PROMISE on stream 0");
            }
            let fragment = strip_padding(header, payload)?;
            let Some((promised, fragment)) = fragment.split_first_chunk::<4>() else {
                return frame_size("PUSH_PROMISE too short for its promised stream");
            };
            Ok(Frame::PushPromise(PushPromise {
                stream_id: id,
                promised_stream_id: StreamId::from_masked(u32::from_be_bytes(*promised)),
                fragment,
                end_headers: header.has_flag(flags::END_HEADERS),
            }))
        }
        FrameType::PING => {
            if !id.is_zero() {
                return protocol("PING on a stream other than 0");
            }
            let Ok(data) = <[u8; 8]>::try_from(payload) else {
                return frame_size("PING payload is not 8 octets");
            };
            Ok(Frame::Ping(Ping {
                ack: header.has_flag(flags::ACK),
                payload: data,
            }))
        }
        FrameType::GOAWAY => {
            if !id.is_zero() {
                return protocol("GOAWAY on a stream other than 0");
            }
            let Some((fixed, debug_data)) = payload.split_first_chunk::<8>() else {
                return frame_size("GOAWAY shorter than 8 octets");
            };
            let last = u32::from_be_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
            let code = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
            Ok(Frame::GoAway(GoAway {
                last_stream_id: StreamId::from_masked(last),
                error_code: ErrorCode(code),
                debug_data,
            }))
        }
        FrameType::WINDOW_UPDATE => {
            let Ok(raw) = <[u8; 4]>::try_from(payload) else {
                return frame_size("WINDOW_UPDATE payload is not 4 octets");
            };
            let increment = u32::from_be_bytes(raw) & 0x7fff_ffff;
            if increment == 0 {
                let reason = "WINDOW_UPDATE with an increment of 0";
                return if id.is_zero() {
                    protocol(reason)
                } else {
                    Err(FrameError::Stream {
                        stream_id: id,
                        code: ErrorCode::PROTOCOL_ERROR,
                        reason,
                    })
                };
            }
            Ok(Frame::WindowUpdate(WindowUpdate {
                stream_id: id,
                increment,
            }))
        }
        FrameType::CONTINUATION => {
            if id.is_zero() {
                return protocol("CONTINUATION on stream 0");
            }
            Ok(Frame::Continuation(Continuation {
                stream_id: id,
                fragment: payload,
                end_headers: header.has_flag(flags::END_HEADERS),
            }))
        }
        _ => Ok(Frame::Unknown(Unknown { header, payload })),
    }
}

/// Removes the padding of a frame whose type defines `PADDED`.
fn strip_padding(header: FrameHeader, payload: &[u8]) -> Result<&[u8], FrameError> {
    if !header.has_flag(flags::PADDED) {
        return Ok(payload);
    }
    let Some((&pad_len, rest)) = payload.split_first() else {
        return frame_size("padded frame without a Pad Length field");
    };
    // RFC 9113 §6.1, §6.2 and §6.6: padding at least as long as the whole
    // payload (Pad Length field included) is a PROTOCOL_ERROR.
    match rest.len().checked_sub(usize::from(pad_len)) {
        Some(len) => Ok(&rest[..len]),
        None => protocol("padding longer than the frame payload"),
    }
}

fn parse_priority(fields: &[u8; 5]) -> Priority {
    let dep = u32::from_be_bytes([fields[0], fields[1], fields[2], fields[3]]);
    Priority {
        exclusive: dep & 0x8000_0000 != 0,
        dependency: StreamId::from_masked(dep),
        weight: fields[4],
    }
}

fn check_self_dependency(id: StreamId, priority: Option<Priority>) -> Result<(), FrameError> {
    match priority {
        Some(p) if p.dependency == id => Err(FrameError::Stream {
            stream_id: id,
            code: ErrorCode::PROTOCOL_ERROR,
            reason: "stream depends on itself",
        }),
        _ => Ok(()),
    }
}
