//! `SETTINGS` parameters (RFC 9113 §6.5).

use core::fmt;

use super::{DEFAULT_MAX_FRAME_SIZE, ErrorCode, FrameError, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE};

/// The identifier of a setting (RFC 9113 §6.5.2 and §11.3). Settings this
/// crate does not know are kept as their number; receivers ignore them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingId(pub u16);

impl SettingId {
    /// `SETTINGS_HEADER_TABLE_SIZE` (0x01).
    pub const HEADER_TABLE_SIZE: Self = Self(0x1);
    /// `SETTINGS_ENABLE_PUSH` (0x02): 0 or 1.
    pub const ENABLE_PUSH: Self = Self(0x2);
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (0x03).
    pub const MAX_CONCURRENT_STREAMS: Self = Self(0x3);
    /// `SETTINGS_INITIAL_WINDOW_SIZE` (0x04): at most 2^31 - 1.
    pub const INITIAL_WINDOW_SIZE: Self = Self(0x4);
    /// `SETTINGS_MAX_FRAME_SIZE` (0x05): between 2^14 and 2^24 - 1.
    pub const MAX_FRAME_SIZE: Self = Self(0x5);
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` (0x06).
    pub const MAX_HEADER_LIST_SIZE: Self = Self(0x6);
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (0x08, RFC 8441): 0 or 1.
    pub const ENABLE_CONNECT_PROTOCOL: Self = Self(0x8);
    /// `SETTINGS_NO_RFC7540_PRIORITIES` (0x09, RFC 9218): 0 or 1.
    pub const NO_RFC7540_PRIORITIES: Self = Self(0x9);

    const fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0x1 => "HEADER_TABLE_SIZE",
            0x2 => "ENABLE_PUSH",
            0x3 => "MAX_CONCURRENT_STREAMS",
            0x4 => "INITIAL_WINDOW_SIZE",
            0x5 => "MAX_FRAME_SIZE",
            0x6 => "MAX_HEADER_LIST_SIZE",
            0x8 => "ENABLE_CONNECT_PROTOCOL",
            0x9 => "NO_RFC7540_PRIORITIES",
            _ => return None,
        })
    }
}

impl fmt::Debug for SettingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "SettingId({:#x})", self.0),
        }
    }
}

/// One parameter of a `SETTINGS` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setting {
    /// The identifier.
    pub id: SettingId,
    /// The value.
    pub value: u32,
}

impl Setting {
    /// The wire size of a parameter.
    pub const LEN: usize = 6;

    /// A parameter.
    pub const fn new(id: SettingId, value: u32) -> Self {
        Self { id, value }
    }

    /// Checks the value against the range RFC 9113 (and RFC 8441 and RFC
    /// 9218 for their settings) allows. Unknown settings are always valid.
    pub const fn validate(&self) -> Result<(), FrameError> {
        let v = self.value;
        match self.id {
            SettingId::ENABLE_PUSH
            | SettingId::ENABLE_CONNECT_PROTOCOL
            | SettingId::NO_RFC7540_PRIORITIES
                if v > 1 =>
            {
                Err(FrameError::connection(
                    ErrorCode::PROTOCOL_ERROR,
                    "boolean setting other than 0 or 1",
                ))
            }
            SettingId::INITIAL_WINDOW_SIZE if v > MAX_WINDOW_SIZE => Err(FrameError::connection(
                ErrorCode::FLOW_CONTROL_ERROR,
                "SETTINGS_INITIAL_WINDOW_SIZE above 2^31 - 1",
            )),
            SettingId::MAX_FRAME_SIZE if v < DEFAULT_MAX_FRAME_SIZE || v > MAX_MAX_FRAME_SIZE => {
                Err(FrameError::connection(
                    ErrorCode::PROTOCOL_ERROR,
                    "SETTINGS_MAX_FRAME_SIZE out of range",
                ))
            }
            _ => Ok(()),
        }
    }

    fn parse(bytes: &[u8; Self::LEN]) -> Self {
        Self {
            id: SettingId(u16::from_be_bytes([bytes[0], bytes[1]])),
            value: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
        }
    }

    pub(crate) fn encode(&self) -> [u8; Self::LEN] {
        let id = self.id.0.to_be_bytes();
        let v = self.value.to_be_bytes();
        [id[0], id[1], v[0], v[1], v[2], v[3]]
    }
}

/// A decoded `SETTINGS` frame whose parameters were all checked.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SettingsFrame<'a> {
    ack: bool,
    raw: &'a [u8],
}

impl<'a> SettingsFrame<'a> {
    pub(crate) const fn from_validated(ack: bool, raw: &'a [u8]) -> Self {
        Self { ack, raw }
    }

    /// Parses and checks a `SETTINGS` payload received outside a frame,
    /// such as the decoded `HTTP2-Settings` field of an HTTP/1.1 upgrade
    /// request (RFC 7540 §3.2.1). The result is not an acknowledgement.
    pub fn from_payload(payload: &'a [u8]) -> Result<Self, FrameError> {
        validate_settings(payload)?;
        Ok(Self::from_validated(false, payload))
    }

    /// Whether this acknowledges the peer's settings (`ACK` set, no
    /// parameters).
    pub const fn is_ack(&self) -> bool {
        self.ack
    }

    /// The parameters, in the order they must be processed (RFC 9113
    /// §6.5.3), unknown ones included.
    pub fn iter(&self) -> SettingsIter<'a> {
        SettingsIter {
            chunks: self.raw.as_chunks::<{ Setting::LEN }>().0.iter(),
        }
    }
}

impl fmt::Debug for SettingsFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Params<'a>(SettingsIter<'a>);
        impl fmt::Debug for Params<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list().entries(self.0.clone()).finish()
            }
        }
        f.debug_struct("SettingsFrame")
            .field("ack", &self.ack)
            .field("params", &Params(self.iter()))
            .finish()
    }
}

impl<'a> IntoIterator for SettingsFrame<'a> {
    type Item = Setting;
    type IntoIter = SettingsIter<'a>;

    fn into_iter(self) -> SettingsIter<'a> {
        self.iter()
    }
}

/// The parameters of a [`SettingsFrame`].
#[derive(Clone, Debug)]
pub struct SettingsIter<'a> {
    chunks: core::slice::Iter<'a, [u8; Setting::LEN]>,
}

impl Iterator for SettingsIter<'_> {
    type Item = Setting;

    fn next(&mut self) -> Option<Setting> {
        self.chunks.next().map(Setting::parse)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.chunks.size_hint()
    }
}

impl ExactSizeIterator for SettingsIter<'_> {}

/// Checks the length and every value of a `SETTINGS` payload.
pub(super) fn validate_settings(payload: &[u8]) -> Result<(), FrameError> {
    let (chunks, rest) = payload.as_chunks::<{ Setting::LEN }>();
    if !rest.is_empty() {
        return Err(FrameError::connection(
            ErrorCode::FRAME_SIZE_ERROR,
            "SETTINGS payload is not a multiple of 6 octets",
        ));
    }
    for chunk in chunks {
        Setting::parse(chunk).validate()?;
    }
    Ok(())
}
