//! The value types of RFC 8120 §3.2: extensive-tokens, strings (with the
//! RFC 8187 extended syntax of §3.1), integers, hex-fixed-numbers and
//! base64-fixed-numbers, and the session identifier.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::auth::{AuthData, AuthParam};
use whitetext_core::encoding::BASE64;
use whitetext_core::ext_value::{Charset, ExtValue};

use super::{Algorithm, Error, Limits};
use crate::crypto::CryptoProvider;

/// A session identifier (`sid`, RFC 8120 §4.3): a hex-fixed-number of the
/// length its server chose, compared as octets.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// The octets of a new session identifier: `len` random octets of the
    /// provider (RFC 8120 §4.3 asks for at least 80 bits of uniqueness).
    pub fn random(provider: &CryptoProvider, len: usize) -> Result<Self, Error> {
        if len == 0 {
            return Err(Error::Malformed);
        }
        let mut bytes = alloc::vec![0; len];
        provider.random.fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// A session identifier of the octets `bytes` (at least one).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self(bytes))
    }

    /// The octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Reads a `sid` value.
    pub(super) fn parse(value: &[u8], limits: &Limits) -> Result<Self, Error> {
        Ok(Self(hex_number(value, None, limits.max_sid_len)?))
    }
}

impl fmt::Display for Sid {
    /// The hex-fixed-number, in lowercase.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sid({self})")
    }
}

/// The parameters of a challenge or credentials, `None` for a `token68`
/// (never Mutual, RFC 8120 §3).
pub(super) fn params(data: &AuthData) -> Result<&[AuthParam], Error> {
    match data {
        AuthData::None => Ok(&[]),
        AuthData::Params(params) => Ok(params),
        AuthData::Token68(_) => Err(Error::Malformed),
    }
}

/// The parameters of a message, looked up by name.
pub(super) struct Params<'a> {
    list: &'a [AuthParam],
    limits: &'a Limits,
}

impl<'a> Params<'a> {
    pub(super) fn new(list: &'a [AuthParam], limits: &'a Limits) -> Self {
        Self { list, limits }
    }

    /// The value of `name`, in plain syntax only.
    pub(super) fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.list
            .iter()
            .find(|p| p.name() == name)
            .map(AuthParam::value)
    }

    pub(super) fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    fn required(&self, name: &str) -> Result<&'a [u8], Error> {
        let value = self.get(name).ok_or(Error::Malformed)?;
        if value.len() > self.limits.max_string_len {
            return Err(Error::TooLong);
        }
        Ok(value)
    }

    /// Checks `version`, which every message has and which must be `1`
    /// (RFC 8120 §4).
    pub(super) fn version(&self) -> Result<(), Error> {
        let version = self.token("version")?;
        if version != "1" {
            return Err(Error::UnsupportedVersion);
        }
        Ok(())
    }

    /// A mandatory extensive-token, in lowercase.
    pub(super) fn token(&self, name: &str) -> Result<String, Error> {
        extensive_token(self.required(name)?)
    }

    /// A mandatory integer.
    pub(super) fn integer(&self, name: &str) -> Result<u64, Error> {
        integer(self.required(name)?)
    }

    /// `realm`: a mandatory string, in plain syntax only (RFC 8120 §4.1);
    /// kept as octets, which §4.1 allows for non-ASCII values.
    pub(super) fn realm(&self) -> Result<Vec<u8>, Error> {
        if self.has("realm*") {
            return Err(Error::Malformed);
        }
        let realm = self.required("realm")?;
        if realm.starts_with(BOM) {
            return Err(Error::Malformed);
        }
        Ok(realm.to_vec())
    }

    /// A string parameter in plain or RFC 8187 syntax, but not both
    /// (RFC 8120 §3.1).
    pub(super) fn string(&self, name: &str) -> Result<Option<String>, Error> {
        let mut ext_name = String::from(name);
        ext_name.push('*');
        match (self.get(name), self.get(&ext_name)) {
            (Some(_), Some(_)) => Err(Error::Malformed),
            (None, None) => Ok(None),
            (Some(value), None) => {
                if value.len() > self.limits.max_string_len {
                    return Err(Error::TooLong);
                }
                let value = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
                checked_string(value).map(Some)
            }
            (None, Some(value)) => {
                if value.len() > self.limits.max_string_len {
                    return Err(Error::TooLong);
                }
                let ext = ExtValue::parse(value).map_err(|_| Error::Malformed)?;
                // UTF-8, and no language (§3.1).
                if ext.charset() != Charset::Utf8 || ext.language().is_some() {
                    return Err(Error::Malformed);
                }
                checked_string(ext.value()).map(Some)
            }
        }
    }

    /// A key share or verifier of `algorithm`: exactly `len` octets.
    pub(super) fn number(
        &self,
        name: &str,
        algorithm: Algorithm,
        len: usize,
    ) -> Result<Vec<u8>, Error> {
        let value = self.get(name).ok_or(Error::Malformed)?;
        if algorithm.hex_numbers() {
            hex_number(value, Some(len), len)
        } else {
            base64_number(value, len)
        }
    }
}

const BOM: &[u8] = "\u{feff}".as_bytes();

/// A string without a leading byte order mark (RFC 8120 §3.2.2).
pub(super) fn checked_string(value: &str) -> Result<String, Error> {
    if value.starts_with('\u{feff}') {
        return Err(Error::Malformed);
    }
    Ok(String::from(value))
}

/// `extensive-token = bare-token / extension-token` (RFC 8120 §3.2.1), in
/// lowercase.
pub(super) fn extensive_token(value: &[u8]) -> Result<String, Error> {
    let bare = |token: &[u8]| {
        token.first().is_some_and(u8::is_ascii_alphanumeric)
            && token
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let valid = match value.strip_prefix(b"-") {
        // extension-token = "-" bare-token 1*("." bare-token)
        Some(rest) => {
            let mut parts = rest.split(|&b| b == b'.');
            parts.next().is_some_and(bare) && rest.contains(&b'.') && parts.all(bare)
        }
        None => bare(value),
    };
    if !valid {
        return Err(Error::Malformed);
    }
    let token = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
    Ok(token.to_ascii_lowercase())
}

/// `integer = "0" / (%x31-39 *DIGIT)` (RFC 8120 §3.2.3); values past
/// `u64::MAX` read as `u64::MAX`, which §6 allows instead of truncation.
pub(super) fn integer(value: &[u8]) -> Result<u64, Error> {
    let valid = match value {
        [b'0'] => true,
        [first, rest @ ..] => (b'1'..=b'9').contains(first) && rest.iter().all(u8::is_ascii_digit),
        [] => false,
    };
    if !valid {
        return Err(Error::Malformed);
    }
    Ok(value.iter().fold(0u64, |n, &d| {
        n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
    }))
}

/// `hex-fixed-number = 1*(2(DIGIT / %x41-46 / %x61-66))`, of exactly
/// `exact` octets when given, and at most `max` octets.
pub(super) fn hex_number(value: &[u8], exact: Option<usize>, max: usize) -> Result<Vec<u8>, Error> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return Err(Error::Malformed);
    }
    let len = value.len() / 2;
    if exact.is_some_and(|exact| exact != len) {
        return Err(Error::Malformed);
    }
    if len > max {
        return Err(Error::TooLong);
    }
    value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| Ok((hex_digit(hi)? << 4) | hex_digit(lo)?))
        .collect()
}

fn hex_digit(b: u8) -> Result<u8, Error> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::Malformed),
    }
}

/// A base64-fixed-number of exactly `len` octets, decoded strictly:
/// padding as encoded and zero pad bits (RFC 8120 §3.2.3, RFC 4648
/// §3.1-§3.5).
pub(super) fn base64_number(value: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    if Some(value.len()) != BASE64.encoded_len(len) {
        return Err(Error::Malformed);
    }
    let bytes = BASE64.decode(value).map_err(|_| Error::Malformed)?;
    if bytes.len() != len {
        return Err(Error::Malformed);
    }
    Ok(bytes)
}

/// Writes a hex-fixed-number in lowercase.
pub(super) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(b & 0xf)]));
    }
    out
}

/// A key share or verifier as a parameter: unquoted hex for the curves,
/// quoted base64 for the MODP groups (the canonical forms of §3.2.3).
pub(super) fn number_param(
    name: &str,
    algorithm: Algorithm,
    bytes: &[u8],
) -> Result<AuthParam, Error> {
    if algorithm.hex_numbers() {
        token_param(name, hex(bytes))
    } else {
        AuthParam::quoted(name, BASE64.encode(bytes)).map_err(|_| Error::Malformed)
    }
}

/// A token, integer or hex value, unquoted.
pub(super) fn token_param(name: &str, value: impl Into<Vec<u8>>) -> Result<AuthParam, Error> {
    AuthParam::new(name, value).map_err(|_| Error::Malformed)
}

/// A string parameter: quoted when a quoted string can hold it (ASCII
/// without control characters but HTAB), in the RFC 8187 syntax otherwise
/// (RFC 8120 §3.1), so that every string a message read can be written:
/// the RFC 8187 syntax carries control characters too.
pub(super) fn string_param(name: &str, value: &str) -> Result<AuthParam, Error> {
    if value.is_ascii()
        && let Ok(param) = AuthParam::quoted(name, value)
    {
        return Ok(param);
    }
    let mut ext_name = String::from(name);
    ext_name.push('*');
    let encoded = ExtValue::new(String::from(value)).encode();
    token_param(&ext_name, encoded)
}

/// Whether `name` is `prefix` followed by a decimal number: the reserved
/// `kc#`, `ks#`, `vkc#` and `vks#` names (RFC 8120 §4, §15).
fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Checks the exclusions of RFC 8120 §4: a response holds at most one of
/// `reason`, `ks#` and `vks`, and no `kc#` or `vkc`; a request at most one
/// of `kc#` and `vkc`, and no `ks#` or `vks`.
pub(super) fn check_exclusions(list: &[AuthParam], response: bool) -> Result<(), Error> {
    let mut exclusive = 0;
    for param in list {
        let name = param.name();
        let name = name.strip_suffix('*').unwrap_or(name);
        let (own, other) = if response {
            (
                name == "reason" || numbered(name, "ks") || name == "vks",
                numbered(name, "kc") || name == "vkc",
            )
        } else {
            (
                numbered(name, "kc") || name == "vkc",
                numbered(name, "ks") || name == "vks",
            )
        };
        if other {
            return Err(Error::Malformed);
        }
        if own {
            exclusive += 1;
        }
    }
    if exclusive > 1 {
        return Err(Error::Malformed);
    }
    Ok(())
}
