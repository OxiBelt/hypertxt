//! Percent-encoding (RFC 3986 §2.1).
//!
//! A URI carries bytes that its grammar does not allow in a component as
//! `%` followed by two hexadecimal digits. [`encode`] writes every byte of
//! an [`AsciiSet`] and every non-ASCII byte that way, and [`decode`] reads
//! the encodings back.
//!
//! The sets name the bytes that are encoded, so a set holds what a
//! component must not carry as it is. `%` is in every set, so that encoded
//! text decodes to the bytes it started from.
//!
//! ```
//! use whitetext_core::uri::percent::{self, PATH_SEGMENT};
//!
//! assert_eq!(percent::encode(b"a b/c", &PATH_SEGMENT), "a%20b%2Fc");
//! assert_eq!(percent::decode(b"a%20b%2Fc").unwrap(), b"a b/c");
//! assert!(percent::decode(b"100%").is_err());
//! ```

use alloc::string::String;
use alloc::vec::Vec;

use super::{InvalidUri, UriError, hex_value, is_sub_delim, is_unreserved};

/// A set of ASCII bytes to percent-encode. Bytes from 128 up are always
/// encoded.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AsciiSet(u128);

impl AsciiSet {
    /// Only `%` (with the non-ASCII bytes every set encodes): the start for
    /// building a set with [`add`](Self::add). `%` cannot be removed.
    pub const MINIMAL: Self = Self(1 << b'%');

    /// The set with `byte` added (ignored if it is not ASCII).
    pub const fn add(self, byte: u8) -> Self {
        if byte < 128 {
            Self(self.0 | 1 << byte)
        } else {
            self
        }
    }

    /// The set with `byte` removed. `%` cannot be removed.
    pub const fn remove(self, byte: u8) -> Self {
        if byte < 128 && byte != b'%' {
            Self(self.0 & !(1 << byte))
        } else {
            self
        }
    }

    /// The bytes of either set.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `byte` is encoded: in the set, or not ASCII.
    pub const fn contains(&self, byte: u8) -> bool {
        byte >= 128 || self.0 & 1 << byte != 0
    }
}

/// Everything but the unreserved characters (RFC 3986 §2.3): the safe
/// choice for data put into any component, such as one query parameter.
pub const NON_UNRESERVED: AsciiSet = {
    let mut set = AsciiSet::MINIMAL;
    let mut b = 0u8;
    while b < 128 {
        let unreserved =
            b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' || b == b'~';
        if !unreserved {
            set = set.add(b);
        }
        b += 1;
    }
    set
};

/// Controls, space and the bytes the URI grammar never allows (`"`, `<`,
/// `>`, `\`, `^`, `` ` ``, `{`, `|`, `}`), keeping all delimiters as they
/// are.
pub const CONTROLS_AND_SPACE: AsciiSet = {
    let mut set = AsciiSet::MINIMAL;
    let mut b = 0u8;
    while b < 0x21 {
        set = set.add(b);
        b += 1;
    }
    set.add(0x7f)
        .add(b'"')
        .add(b'<')
        .add(b'>')
        .add(b'\\')
        .add(b'^')
        .add(b'`')
        .add(b'{')
        .add(b'|')
        .add(b'}')
};

/// Bytes that a path segment (`segment`, §3.3) cannot hold: everything but
/// unreserved characters, sub-delimiters, `:` and `@`. `/` is encoded.
pub const PATH_SEGMENT: AsciiSet = NON_UNRESERVED
    .remove(b'!')
    .remove(b'$')
    .remove(b'&')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=')
    .remove(b':')
    .remove(b'@');

/// Bytes that a path (§3.3) cannot hold: [`PATH_SEGMENT`] without `/`.
pub const PATH: AsciiSet = PATH_SEGMENT.remove(b'/');

/// Bytes that a query (§3.4) or fragment (§3.5) cannot hold: [`PATH`]
/// without `?`.
pub const QUERY: AsciiSet = PATH.remove(b'?');

/// Bytes that user information (§3.2.1) cannot hold: [`PATH_SEGMENT`] with
/// `@`. `:` is kept, as it separates the user name from the (deprecated)
/// password: encode each of them with [`USERINFO_PART`].
pub const USERINFO: AsciiSet = PATH_SEGMENT.add(b'@');

/// Bytes that a user name or a password on its own cannot hold:
/// [`USERINFO`] with `:`.
pub const USERINFO_PART: AsciiSet = USERINFO.add(b':');

/// Percent-encodes the bytes of `bytes` that are in `set` (and every
/// non-ASCII byte), with uppercase hexadecimal digits (§2.1).
pub fn encode(bytes: &[u8], set: &AsciiSet) -> String {
    let mut out = String::with_capacity(bytes.len());
    encode_to(bytes, set, &mut out);
    out
}

/// Like [`encode`], appending to `out`.
pub fn encode_to(bytes: &[u8], set: &AsciiSet, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if set.contains(b) {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        } else {
            out.push(char::from(b));
        }
    }
}

/// Decodes the percent-encodings of `bytes`, leaving other bytes as they
/// are. A `%` not followed by two hexadecimal digits is an error.
pub fn decode(bytes: &[u8]) -> Result<Vec<u8>, InvalidUri> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            out.push(pct_at(bytes, i).ok_or(InvalidUri(UriError::Percent))?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// The byte encoded at `bytes[i..i + 3]`, which starts with `%`.
pub(super) fn pct_at(bytes: &[u8], i: usize) -> Option<u8> {
    match bytes.get(i..i + 3)? {
        [b'%', hi, lo] => Some(hex_value(*hi)? << 4 | hex_value(*lo)?),
        _ => None,
    }
}

/// Whether `bytes` holds only bytes for which `allowed` holds and valid
/// percent-encodings.
pub(crate) fn is_valid(bytes: &[u8], allowed: fn(u8) -> bool) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if pct_at(bytes, i).is_none() {
                return false;
            }
            i += 3;
        } else if allowed(bytes[i]) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Normalizes the percent-encodings of `text` (§6.2.2.1, §6.2.2.2):
/// encoded unreserved characters are decoded, other encodings get
/// uppercase digits. With `lower`, the other bytes are folded to lowercase
/// (for hosts). `text` must hold only valid encodings.
pub(super) fn normalize(text: &str, lower: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        match pct_at(bytes, i) {
            Some(b) if bytes[i] == b'%' => {
                if is_unreserved(b) {
                    out.push(char::from(if lower { b.to_ascii_lowercase() } else { b }));
                } else {
                    out.push('%');
                    out.push(char::from(HEX[usize::from(b >> 4)]));
                    out.push(char::from(HEX[usize::from(b & 0xf)]));
                }
                i += 3;
            }
            _ => {
                let b = bytes[i];
                out.push(char::from(if lower { b.to_ascii_lowercase() } else { b }));
                i += 1;
            }
        }
    }
    out
}

/// `pchar` without `pct-encoded` (§3.3).
pub(crate) fn is_pchar(b: u8) -> bool {
    is_unreserved(b) || is_sub_delim(b) || b == b':' || b == b'@'
}
