//! The HTTP/2 framing layer (RFC 9113 §4 and §6).
//!
//! [`decode_frame`] reads one frame from the front of a buffer and checks
//! everything RFC 9113 says about a frame on its own: its length against
//! `SETTINGS_MAX_FRAME_SIZE`, the stream identifier its type allows, fixed
//! payload sizes, padding and setting values. What depends on the state of
//! the connection or of a stream (which frames a stream may receive, header
//! block continuation, flow control) belongs to the connection layer.
//!
//! The decoded [`Frame`] borrows its payload from the input buffer. The
//! `encode_*` functions append frames to a `Vec<u8>`; they write no padding
//! and no priority information.

#[cfg(feature = "alt-svc")]
mod altsvc;
mod decode;
mod encode;
#[cfg(feature = "origin-frame")]
mod origin;
#[cfg(feature = "priority")]
mod priority_update;
mod settings;

#[cfg(test)]
mod tests;

use core::fmt;

#[cfg(feature = "alt-svc")]
pub use altsvc::{AltSvcFrame, encode_altsvc};
pub use decode::{
    Continuation, Data, Frame, GoAway, Headers, Ping, Priority, PriorityFrame, PushPromise,
    RstStream, Unknown, WindowUpdate, decode_frame,
};
pub use encode::{
    EncodeError, encode_continuation, encode_data, encode_goaway, encode_headers, encode_ping,
    encode_push_promise, encode_rst_stream, encode_settings, encode_settings_ack,
    encode_window_update,
};
#[cfg(feature = "origin-frame")]
pub use origin::{OriginEntries, OriginFrame, encode_origin};
#[cfg(feature = "priority")]
pub use priority_update::{PriorityUpdate, encode_priority_update};
pub use settings::{Setting, SettingId, SettingsFrame, SettingsIter};

/// The client connection preface (RFC 9113 §3.4), which a client sends
/// before its first SETTINGS frame.
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The length of the frame header that precedes every payload.
pub const FRAME_HEADER_LEN: usize = 9;

/// The initial and smallest value of `SETTINGS_MAX_FRAME_SIZE`.
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// The largest value `SETTINGS_MAX_FRAME_SIZE` may take (2^24 - 1).
pub const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;

/// The initial value of `SETTINGS_INITIAL_WINDOW_SIZE` and of the
/// connection flow-control window.
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;

/// The largest flow-control window (2^31 - 1).
pub const MAX_WINDOW_SIZE: u32 = 0x7fff_ffff;

/// The initial value of `SETTINGS_HEADER_TABLE_SIZE`.
pub const DEFAULT_HEADER_TABLE_SIZE: u32 = 4_096;

/// A stream identifier: an unsigned 31-bit integer (RFC 9113 §5.1.1).
///
/// Clients initiate odd-numbered streams and servers even-numbered ones;
/// stream 0 is the connection itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u32);

impl StreamId {
    /// Stream 0, which frames that apply to the whole connection use.
    pub const ZERO: Self = Self(0);

    /// The largest stream identifier (2^31 - 1).
    pub const MAX: Self = Self(0x7fff_ffff);

    /// Returns the identifier `value`, or `None` if it does not fit in 31
    /// bits.
    pub const fn new(value: u32) -> Option<Self> {
        if value > Self::MAX.0 {
            None
        } else {
            Some(Self(value))
        }
    }

    /// Returns the identifier of the 31 low bits of `value`, ignoring the
    /// reserved high bit as receivers must (RFC 9113 §4.1).
    pub const fn from_masked(value: u32) -> Self {
        Self(value & Self::MAX.0)
    }

    /// The identifier as an integer.
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Whether this is stream 0.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Whether a client initiates this stream (odd identifiers).
    pub const fn is_client_initiated(self) -> bool {
        !self.0.is_multiple_of(2)
    }

    /// Whether a server initiates this stream (even identifiers other than
    /// 0).
    pub const fn is_server_initiated(self) -> bool {
        self.0 != 0 && self.0.is_multiple_of(2)
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// A frame type (RFC 9113 §6 and §11.2). Types this crate does not know
/// are kept as their number and ignored by receivers (RFC 9113 §4.1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FrameType(pub u8);

impl FrameType {
    /// `DATA` (0x00).
    pub const DATA: Self = Self(0x0);
    /// `HEADERS` (0x01).
    pub const HEADERS: Self = Self(0x1);
    /// `PRIORITY` (0x02), deprecated by RFC 9113.
    pub const PRIORITY: Self = Self(0x2);
    /// `RST_STREAM` (0x03).
    pub const RST_STREAM: Self = Self(0x3);
    /// `SETTINGS` (0x04).
    pub const SETTINGS: Self = Self(0x4);
    /// `PUSH_PROMISE` (0x05).
    pub const PUSH_PROMISE: Self = Self(0x5);
    /// `PING` (0x06).
    pub const PING: Self = Self(0x6);
    /// `GOAWAY` (0x07).
    pub const GOAWAY: Self = Self(0x7);
    /// `WINDOW_UPDATE` (0x08).
    pub const WINDOW_UPDATE: Self = Self(0x8);
    /// `CONTINUATION` (0x09).
    pub const CONTINUATION: Self = Self(0x9);
    /// `ALTSVC` (0x0a, RFC 7838 §4), an extension frame that the decoder
    /// returns as unknown.
    pub const ALTSVC: Self = Self(0xa);
    /// `ORIGIN` (0x0c, RFC 8336 §2), an extension frame that the decoder
    /// returns as unknown.
    pub const ORIGIN: Self = Self(0xc);
    /// `PRIORITY_UPDATE` (0x10, RFC 9218 §7.1), an extension frame that
    /// the decoder returns as unknown.
    pub const PRIORITY_UPDATE: Self = Self(0x10);

    const fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0x0 => "DATA",
            0x1 => "HEADERS",
            0x2 => "PRIORITY",
            0x3 => "RST_STREAM",
            0x4 => "SETTINGS",
            0x5 => "PUSH_PROMISE",
            0x6 => "PING",
            0x7 => "GOAWAY",
            0x8 => "WINDOW_UPDATE",
            0x9 => "CONTINUATION",
            0xa => "ALTSVC",
            0xc => "ORIGIN",
            0x10 => "PRIORITY_UPDATE",
            _ => return None,
        })
    }
}

impl fmt::Debug for FrameType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "FrameType({:#04x})", self.0),
        }
    }
}

/// Frame flags (RFC 9113 §4.1). Each flag is defined for some frame types
/// only; a flag a frame type does not define is ignored.
pub mod flags {
    /// `END_STREAM` on `DATA` and `HEADERS`.
    pub const END_STREAM: u8 = 0x1;
    /// `ACK` on `SETTINGS` and `PING`.
    pub const ACK: u8 = 0x1;
    /// `END_HEADERS` on `HEADERS`, `PUSH_PROMISE` and `CONTINUATION`.
    pub const END_HEADERS: u8 = 0x4;
    /// `PADDED` on `DATA`, `HEADERS` and `PUSH_PROMISE`.
    pub const PADDED: u8 = 0x8;
    /// `PRIORITY` on `HEADERS`.
    pub const PRIORITY: u8 = 0x20;
}

/// The 9-octet header of a frame (RFC 9113 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// The payload length, at most 2^24 - 1.
    pub length: u32,
    /// The frame type.
    pub frame_type: FrameType,
    /// The flags.
    pub flags: u8,
    /// The stream identifier, with the reserved bit cleared.
    pub stream_id: StreamId,
}

impl FrameHeader {
    /// Parses a frame header. The reserved bit of the stream identifier is
    /// ignored.
    pub const fn parse(bytes: &[u8; FRAME_HEADER_LEN]) -> Self {
        let length = (bytes[0] as u32) << 16 | (bytes[1] as u32) << 8 | bytes[2] as u32;
        let id = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        Self {
            length,
            frame_type: FrameType(bytes[3]),
            flags: bytes[4],
            stream_id: StreamId::from_masked(id),
        }
    }

    /// Encodes the header, with the reserved bit unset. Only the 24 low bits
    /// of `length` are written.
    pub const fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let len = self.length.to_be_bytes();
        let id = self.stream_id.0.to_be_bytes();
        [
            len[1],
            len[2],
            len[3],
            self.frame_type.0,
            self.flags,
            id[0],
            id[1],
            id[2],
            id[3],
        ]
    }

    /// Whether the flag `flag` is set.
    pub const fn has_flag(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// An error code of `RST_STREAM` and `GOAWAY` (RFC 9113 §7). Codes this
/// crate does not know are kept as their number; RFC 9113 says to treat
/// them as `INTERNAL_ERROR` where it matters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    /// Graceful shutdown or no error.
    pub const NO_ERROR: Self = Self(0x0);
    /// An unspecific protocol error.
    pub const PROTOCOL_ERROR: Self = Self(0x1);
    /// An unexpected internal error.
    pub const INTERNAL_ERROR: Self = Self(0x2);
    /// The peer violated flow control.
    pub const FLOW_CONTROL_ERROR: Self = Self(0x3);
    /// A SETTINGS frame was not acknowledged in time.
    pub const SETTINGS_TIMEOUT: Self = Self(0x4);
    /// A frame arrived after the stream was half-closed.
    pub const STREAM_CLOSED: Self = Self(0x5);
    /// A frame had an invalid size.
    pub const FRAME_SIZE_ERROR: Self = Self(0x6);
    /// The stream was refused before any processing.
    pub const REFUSED_STREAM: Self = Self(0x7);
    /// The stream is no longer needed.
    pub const CANCEL: Self = Self(0x8);
    /// The field section compression context could not be maintained.
    pub const COMPRESSION_ERROR: Self = Self(0x9);
    /// The connection of a CONNECT request was reset or closed.
    pub const CONNECT_ERROR: Self = Self(0xa);
    /// The peer generates excessive load.
    pub const ENHANCE_YOUR_CALM: Self = Self(0xb);
    /// The transport does not meet minimum security requirements.
    pub const INADEQUATE_SECURITY: Self = Self(0xc);
    /// HTTP/1.1 must be used instead of HTTP/2.
    pub const HTTP_1_1_REQUIRED: Self = Self(0xd);

    const fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0x0 => "NO_ERROR",
            0x1 => "PROTOCOL_ERROR",
            0x2 => "INTERNAL_ERROR",
            0x3 => "FLOW_CONTROL_ERROR",
            0x4 => "SETTINGS_TIMEOUT",
            0x5 => "STREAM_CLOSED",
            0x6 => "FRAME_SIZE_ERROR",
            0x7 => "REFUSED_STREAM",
            0x8 => "CANCEL",
            0x9 => "COMPRESSION_ERROR",
            0xa => "CONNECT_ERROR",
            0xb => "ENHANCE_YOUR_CALM",
            0xc => "INADEQUATE_SECURITY",
            0xd => "HTTP_1_1_REQUIRED",
            _ => return None,
        })
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "ErrorCode({:#x})", self.0),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A frame that RFC 9113 says is invalid on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// A connection error (RFC 9113 §5.4.1): the connection must be closed
    /// with `GOAWAY` and this code.
    Connection {
        /// The error code for `GOAWAY`.
        code: ErrorCode,
        /// What was wrong.
        reason: &'static str,
    },
    /// A stream error (RFC 9113 §5.4.2) with this code. The frame was
    /// consumed and the connection can go on. The connection layer decides
    /// the response from the state of the stream: a stream that is still
    /// idle cannot be reset (RFC 9113 §6.4), and a `WINDOW_UPDATE` on an
    /// idle stream is a connection error (§5.1).
    Stream {
        /// The stream of the frame.
        stream_id: StreamId,
        /// The error code for `RST_STREAM`.
        code: ErrorCode,
        /// What was wrong.
        reason: &'static str,
    },
}

impl FrameError {
    pub(crate) const fn connection(code: ErrorCode, reason: &'static str) -> Self {
        Self::Connection { code, reason }
    }

    /// The error code to send to the peer.
    pub const fn code(&self) -> ErrorCode {
        match *self {
            Self::Connection { code, .. } | Self::Stream { code, .. } => code,
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection { code, reason } => {
                write!(f, "HTTP/2 connection error {code}: {reason}")
            }
            Self::Stream {
                stream_id,
                code,
                reason,
            } => write!(f, "HTTP/2 stream {stream_id} error {code}: {reason}"),
        }
    }
}

impl core::error::Error for FrameError {}
