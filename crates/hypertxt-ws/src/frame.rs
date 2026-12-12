//! The base framing protocol (RFC 6455 §5.2): frame headers, masking and
//! close frame payloads.
//!
//! These functions check the syntax of a frame only. The rules that depend
//! on the connection (which end masks, reserved bits and opcodes, control
//! frames that are short and not fragmented, the order of fragments) are
//! the connection's part.

use alloc::vec::Vec;
use core::fmt;

/// The opcode of a frame (§5.2): what its payload data is.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpCode(u8);

impl OpCode {
    /// A continuation frame (0x0): a later fragment of a message.
    pub const CONTINUATION: Self = Self(0x0);
    /// A text frame (0x1): UTF-8 text.
    pub const TEXT: Self = Self(0x1);
    /// A binary frame (0x2).
    pub const BINARY: Self = Self(0x2);
    /// A connection close frame (0x8, §5.5.1).
    pub const CLOSE: Self = Self(0x8);
    /// A ping frame (0x9, §5.5.2).
    pub const PING: Self = Self(0x9);
    /// A pong frame (0xA, §5.5.3).
    pub const PONG: Self = Self(0xa);

    /// The opcode `value`, or `None` above 0xF: an opcode has 4 bits.
    pub const fn new(value: u8) -> Option<Self> {
        if value > 0x0f {
            None
        } else {
            Some(Self(value))
        }
    }

    /// The 4-bit value.
    pub const fn value(self) -> u8 {
        self.0
    }

    /// Whether this is a control frame (0x8 to 0xF, §5.5).
    pub const fn is_control(self) -> bool {
        self.0 & 0x8 != 0
    }

    /// Whether RFC 6455 reserves this opcode for further frames (0x3 to
    /// 0x7 and 0xB to 0xF).
    pub const fn is_reserved(self) -> bool {
        matches!(self.0, 0x3..=0x7 | 0xb..=0xf)
    }
}

impl fmt::Debug for OpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0x0 => "CONTINUATION",
            0x1 => "TEXT",
            0x2 => "BINARY",
            0x8 => "CLOSE",
            0x9 => "PING",
            0xa => "PONG",
            other => return write!(f, "OpCode({other:#x})"),
        };
        f.write_str(name)
    }
}

/// The most payload data a control frame carries (§5.5).
pub const MAX_CONTROL_PAYLOAD: usize = 125;

/// The longest frame header: 2 octets, a 64-bit length and a masking key.
pub const MAX_HEADER_LEN: usize = 14;

/// The header of a frame (§5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// `FIN`: the last fragment of a message.
    pub fin: bool,
    /// `RSV1`, `RSV2` and `RSV3`, as the three low bits (RSV1 is 0x4).
    /// They are 0 unless an extension defines them.
    pub rsv: u8,
    /// The opcode.
    pub opcode: OpCode,
    /// The masking key, which every frame from a client has (§5.3).
    pub mask: Option<[u8; 4]>,
    /// The length of the payload data.
    pub payload_len: u64,
}

/// A frame header that no endpoint may send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHeader;

impl fmt::Display for InvalidHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid WebSocket frame header")
    }
}

impl core::error::Error for InvalidHeader {}

impl FrameHeader {
    /// Reads the header at the start of `bytes`: `Ok(None)` while it is
    /// incomplete, otherwise the header and its length in octets. A 64-bit
    /// length with its most significant bit set is invalid (§5.2). A
    /// length encoded in more octets than needed is accepted: the minimal
    /// encoding binds senders only.
    pub fn decode(bytes: &[u8]) -> Result<Option<(Self, usize)>, InvalidHeader> {
        let [first, second, rest @ ..] = bytes else {
            return Ok(None);
        };
        let (payload_len, mut at) = match second & 0x7f {
            126 => match rest.first_chunk::<2>() {
                Some(len) => (u64::from(u16::from_be_bytes(*len)), 4),
                None => return Ok(None),
            },
            127 => match rest.first_chunk::<8>() {
                Some(len) => {
                    let len = u64::from_be_bytes(*len);
                    if len >> 63 != 0 {
                        return Err(InvalidHeader);
                    }
                    (len, 10)
                }
                None => return Ok(None),
            },
            len => (u64::from(len), 2),
        };
        let mask = if second & 0x80 != 0 {
            match bytes.get(at..at + 4) {
                Some(key) => {
                    at += 4;
                    Some([key[0], key[1], key[2], key[3]])
                }
                None => return Ok(None),
            }
        } else {
            None
        };
        let header = Self {
            fin: first & 0x80 != 0,
            rsv: (first >> 4) & 0x7,
            opcode: OpCode(first & 0x0f),
            mask,
            payload_len,
        };
        Ok(Some((header, at)))
    }

    /// The length of the encoded header, in octets.
    pub fn encoded_len(&self) -> usize {
        let len = match self.payload_len {
            0..=125 => 2,
            126..=0xffff => 4,
            _ => 10,
        };
        len + if self.mask.is_some() { 4 } else { 0 }
    }

    /// Appends the header, with its length in the fewest octets (§5.2).
    /// Fails for a length of 2^63 or more and RSV bits beyond three.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), InvalidHeader> {
        if self.payload_len >> 63 != 0 || self.rsv > 0x7 {
            return Err(InvalidHeader);
        }
        out.push(u8::from(self.fin) << 7 | self.rsv << 4 | self.opcode.value());
        let mask_bit = if self.mask.is_some() { 0x80 } else { 0 };
        match self.payload_len {
            // The ranges make the conversions exact.
            len @ 0..=125 => out.push(mask_bit | len as u8),
            len @ 126..=0xffff => {
                out.push(mask_bit | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                out.push(mask_bit | 127);
                out.extend_from_slice(&len.to_be_bytes());
            }
        }
        if let Some(key) = self.mask {
            out.extend_from_slice(&key);
        }
        Ok(())
    }
}

/// Masks or unmasks `data` with `key` (§5.3), as the part of a payload
/// that starts `offset` octets into it, so that a payload can be handled
/// in pieces.
pub fn apply_mask(data: &mut [u8], key: [u8; 4], offset: u64) {
    // `offset % 4` fits any integer type.
    let start = (offset % 4) as usize;
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[(start + i) % 4];
    }
}

/// A close frame's status code (§7.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CloseCode(u16);

impl CloseCode {
    /// 1000: normal closure.
    pub const NORMAL: Self = Self(1000);
    /// 1001: the endpoint is going away (a server shutting down, a
    /// browser leaving a page).
    pub const GOING_AWAY: Self = Self(1001);
    /// 1002: a protocol error.
    pub const PROTOCOL_ERROR: Self = Self(1002);
    /// 1003: a type of data the endpoint cannot accept.
    pub const UNSUPPORTED_DATA: Self = Self(1003);
    /// 1005: no status code was present. Never sent (§7.4.1).
    pub const NO_STATUS: Self = Self(1005);
    /// 1006: the connection closed without a close frame. Never sent.
    pub const ABNORMAL: Self = Self(1006);
    /// 1007: data inconsistent with the message type, such as text that
    /// is not UTF-8.
    pub const INVALID_DATA: Self = Self(1007);
    /// 1008: a message that violates the endpoint's policy.
    pub const POLICY_VIOLATION: Self = Self(1008);
    /// 1009: a message too big to process.
    pub const MESSAGE_TOO_BIG: Self = Self(1009);
    /// 1010: the client expected an extension the server did not
    /// negotiate.
    pub const MANDATORY_EXTENSION: Self = Self(1010);
    /// 1011: the server met an unexpected condition.
    pub const INTERNAL_ERROR: Self = Self(1011);
    /// 1012: the service is restarting (registered with IANA).
    pub const SERVICE_RESTART: Self = Self(1012);
    /// 1013: try again later (registered with IANA).
    pub const TRY_AGAIN_LATER: Self = Self(1013);
    /// 1014: a gateway or proxy received an invalid response (registered
    /// with IANA).
    pub const BAD_GATEWAY: Self = Self(1014);

    /// The code `value`, whatever it is.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Whether an endpoint may send this code in a close frame, and so
    /// accept it in one received: 1000 to 1003, 1007 to 1014 (1012 to
    /// 1014 registered with IANA after RFC 6455), and 3000 to 4999 for
    /// libraries, frameworks and applications (§7.4.2). The others are
    /// reserved or must not appear in a frame (1004 to 1006, 1015).
    pub const fn is_sendable(self) -> bool {
        matches!(self.0, 1000..=1003 | 1007..=1014 | 3000..=4999)
    }
}

impl fmt::Debug for CloseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CloseCode({})", self.0)
    }
}

impl fmt::Display for CloseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A close payload that no endpoint may send: a status code that may not
/// appear in a frame, or a payload longer than a control frame carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidClose;

impl fmt::Display for InvalidClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid WebSocket close payload")
    }
}

impl core::error::Error for InvalidClose {}

/// The payload of a close frame (§5.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosePayload<'a> {
    /// An empty payload: no status code ([`CloseCode::NO_STATUS`] to the
    /// application).
    Empty,
    /// A status code and a UTF-8 reason, possibly empty.
    Status(CloseCode, &'a str),
}

impl<'a> ClosePayload<'a> {
    /// Reads a close frame's payload: empty, or a sendable status code and
    /// a UTF-8 reason. Otherwise fails with the code to fail the
    /// connection with (§7.1.7): [`CloseCode::PROTOCOL_ERROR`] for one
    /// octet or a code that may not be sent, and
    /// [`CloseCode::INVALID_DATA`] for a reason that is not UTF-8.
    pub fn decode(payload: &'a [u8]) -> Result<Self, CloseCode> {
        let Some((code, reason)) = payload.split_first_chunk::<2>() else {
            return if payload.is_empty() {
                Ok(Self::Empty)
            } else {
                Err(CloseCode::PROTOCOL_ERROR)
            };
        };
        let code = CloseCode(u16::from_be_bytes(*code));
        if !code.is_sendable() {
            return Err(CloseCode::PROTOCOL_ERROR);
        }
        let reason = core::str::from_utf8(reason).map_err(|_| CloseCode::INVALID_DATA)?;
        Ok(Self::Status(code, reason))
    }

    /// Appends the payload. Fails for a code that may not be sent or a
    /// payload longer than a control frame carries.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), InvalidClose> {
        if let Self::Status(code, reason) = *self {
            if !code.is_sendable() || 2 + reason.len() > MAX_CONTROL_PAYLOAD {
                return Err(InvalidClose);
            }
            out.extend_from_slice(&code.0.to_be_bytes());
            out.extend_from_slice(reason.as_bytes());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "frame_tests.rs"]
mod tests;
