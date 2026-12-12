//! Field values (RFC 9110 §5.5).

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

/// A field value (RFC 9110 §5.5).
///
/// A value holds any bytes except NUL, CR and LF, which no HTTP version can
/// carry in a field value. The protocol layers enforce their own stricter
/// rules: HTTP/1.1 parsers refuse other control characters, and HTTP/2
/// refuses leading or trailing whitespace (RFC 9113 §8.2.1).
///
/// A value can be marked sensitive, which asks the HTTP/2 and HTTP/3 field
/// compressors never to index it (RFC 7541 §7.1.3) and hides it from the
/// `Debug` output.
///
/// Equality, ordering and hashing compare the bytes only, not the mark.
#[derive(Clone)]
pub struct HeaderValue {
    bytes: Cow<'static, [u8]>,
    sensitive: bool,
}

impl HeaderValue {
    /// A value from a static string, for constants.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if `value` holds NUL, CR or
    /// LF.
    pub const fn from_static(value: &'static str) -> Self {
        let bytes = value.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            #[allow(clippy::manual_assert, clippy::panic)]
            if is_forbidden(bytes[i]) {
                panic!("header value holds NUL, CR or LF");
            }
            i += 1;
        }
        Self {
            bytes: Cow::Borrowed(bytes),
            sensitive: false,
        }
    }

    /// A value from bytes, which must not hold NUL, CR or LF.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidHeaderValue> {
        Self::from_vec(bytes.to_vec())
    }

    /// A value from owned bytes, which must not hold NUL, CR or LF.
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self, InvalidHeaderValue> {
        if bytes.iter().copied().any(is_forbidden) {
            return Err(InvalidHeaderValue);
        }
        Ok(Self {
            bytes: Cow::Owned(bytes),
            sensitive: false,
        })
    }

    /// The decimal representation of `n`, as in `content-length`.
    pub fn from_u64(n: u64) -> Self {
        Self {
            bytes: Cow::Owned(alloc::format!("{n}").into_bytes()),
            sensitive: false,
        }
    }

    /// The value's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The value as a string, if it is visible ASCII, spaces and tabs only.
    pub fn to_str(&self) -> Result<&str, ToStrError> {
        if !self
            .bytes
            .iter()
            .all(|&b| b == b'\t' || (b' '..=b'~').contains(&b))
        {
            return Err(ToStrError);
        }
        core::str::from_utf8(&self.bytes).map_err(|_| ToStrError)
    }

    /// Whether the value is marked sensitive.
    pub fn is_sensitive(&self) -> bool {
        self.sensitive
    }

    /// Marks the value sensitive or not.
    pub fn set_sensitive(&mut self, sensitive: bool) {
        self.sensitive = sensitive;
    }

    /// The value's bytes, without copying when it owns them.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes.into_owned()
    }
}

const fn is_forbidden(byte: u8) -> bool {
    matches!(byte, b'\0' | b'\r' | b'\n')
}

impl FromStr for HeaderValue {
    type Err = InvalidHeaderValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(s.as_bytes())
    }
}

impl TryFrom<&str> for HeaderValue {
    type Error = InvalidHeaderValue;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::from_bytes(s.as_bytes())
    }
}

impl TryFrom<String> for HeaderValue {
    type Error = InvalidHeaderValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::from_vec(s.into_bytes())
    }
}

impl TryFrom<Vec<u8>> for HeaderValue {
    type Error = InvalidHeaderValue;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::from_vec(bytes)
    }
}

impl From<u64> for HeaderValue {
    fn from(n: u64) -> Self {
        Self::from_u64(n)
    }
}

/// A field name as a value, as in `Vary` or `Connection`: a name is a
/// token, so it is always a valid value.
impl From<&super::HeaderName> for HeaderValue {
    fn from(name: &super::HeaderName) -> Self {
        Self {
            bytes: Cow::Owned(name.as_str().as_bytes().to_vec()),
            sensitive: false,
        }
    }
}

impl AsRef<[u8]> for HeaderValue {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl PartialEq for HeaderValue {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for HeaderValue {}

impl PartialOrd for HeaderValue {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeaderValue {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl core::hash::Hash for HeaderValue {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl PartialEq<str> for HeaderValue {
    fn eq(&self, other: &str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<&str> for HeaderValue {
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl fmt::Debug for HeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.sensitive {
            return f.write_str("Sensitive");
        }
        match self.to_str() {
            Ok(s) => fmt::Debug::fmt(s, f),
            Err(_) => {
                f.write_str("b\"")?;
                for &b in self.bytes.iter() {
                    write!(f, "{}", core::ascii::escape_default(b))?;
                }
                f.write_str("\"")
            }
        }
    }
}

/// The bytes hold NUL, CR or LF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHeaderValue;

impl fmt::Display for InvalidHeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP field value")
    }
}

impl core::error::Error for InvalidHeaderValue {}

/// The value is not visible ASCII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToStrError;

impl fmt::Display for ToStrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HTTP field value is not visible ASCII")
    }
}

impl core::error::Error for ToStrError {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn forbidden_bytes() {
        for bad in [&b"a\rb"[..], b"a\nb", b"\0"] {
            assert_eq!(HeaderValue::from_bytes(bad), Err(InvalidHeaderValue));
        }
        // Whitespace and other bytes are left to the protocol layers.
        let value = HeaderValue::from_bytes(b" a\tb \x01\xff").unwrap();
        assert_eq!(value.as_bytes(), b" a\tb \x01\xff");
        assert_eq!(value.to_str(), Err(ToStrError));
        assert_eq!(format!("{value:?}"), r#"b" a\tb \x01\xff""#);
    }

    #[test]
    fn strings_and_numbers() {
        assert_eq!(HeaderValue::from_u64(1234), "1234");
        assert_eq!(
            HeaderValue::from_static("text/plain").to_str(),
            Ok("text/plain")
        );
    }

    #[test]
    fn sensitive_values_are_hidden() {
        let mut value = HeaderValue::from_static("secret");
        value.set_sensitive(true);
        assert!(value.is_sensitive());
        assert_eq!(format!("{value:?}"), "Sensitive");
    }
}
