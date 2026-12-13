//! Extended parameter values (RFC 8187): non-ASCII text and language
//! information in header field parameters, as in `title*=UTF-8'en'%C2%A3`.
//!
//! A field definition opts in to this syntax for a parameter, usually one
//! whose name ends in `*` (RFC 8187 §3.2.1): RFC 6266 `filename*`,
//! RFC 8288 `title*` and the `username*` of Digest authentication use it.
//! When a parameter is sent in both forms, the extended one takes
//! precedence (§4.2).
//!
//! ```
//! use whitetext_core::ext_value::{Charset, ExtValue};
//!
//! let v = ExtValue::parse(b"utf-8'en'%C2%A3%20rates")?;
//! assert_eq!(v.value(), "\u{a3} rates");
//! assert_eq!(v.language(), Some("en"));
//! assert_eq!(v.charset(), Charset::Utf8);
//! assert_eq!(ExtValue::new("\u{20ac} rates").to_string(), "UTF-8''%E2%82%AC%20rates");
//! # Ok::<(), whitetext_core::ext_value::ParseError>(())
//! ```
//!
//! Recipients must support UTF-8 (§3.2); ISO-8859-1, which RFC 5987
//! required, is decoded too, as §3.2.2 encourages. Values are always
//! produced in UTF-8, as producers must (§3.2.1). A value whose
//! percent-encoding is malformed, whose octets do not decode in its
//! charset, or whose charset is another one is an error, which lets the
//! caller ignore the parameter (§3.2.1).
//!
//! The decoded text can hold any character, including controls and
//! look-alikes; applications that display it or use it as a file name must
//! sanitize it (RFC 8187 §5).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// The character encoding of an extended value (RFC 8187 §3.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Charset {
    /// UTF-8, the one producers must use.
    Utf8,
    /// ISO-8859-1, which RFC 5987 required recipients to support.
    Iso8859_1,
}

impl Charset {
    /// The registered name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "UTF-8",
            Self::Iso8859_1 => "ISO-8859-1",
        }
    }
}

/// A decoded extended parameter value (RFC 8187 §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtValue {
    charset: Charset,
    language: Option<String>,
    value: String,
}

impl ExtValue {
    /// A UTF-8 value without language information.
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            charset: Charset::Utf8,
            language: None,
            value: value.into(),
        }
    }

    /// Adds the language of the value, a language tag (RFC 5646). Tags are
    /// checked for the shape `1*8ALPHA *("-" 1*8alphanum)`, which every
    /// well-formed tag has, not against the registry.
    pub fn with_language(mut self, language: impl Into<String>) -> Result<Self, InvalidLanguage> {
        let language = language.into();
        if !is_language(language.as_bytes()) {
            return Err(InvalidLanguage);
        }
        self.language = Some(language);
        Ok(self)
    }

    /// Parses and decodes an `ext-value` (RFC 8187 §3.2.1): the charset,
    /// the optional language and the percent-encoded value, separated by
    /// single quotes.
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let mut parts = input.splitn(3, |&b| b == b'\'');
        let (Some(charset), Some(language), Some(value)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(ParseError("missing single quote"));
        };
        let charset = if charset.eq_ignore_ascii_case(b"UTF-8") {
            Charset::Utf8
        } else if charset.eq_ignore_ascii_case(b"ISO-8859-1") {
            Charset::Iso8859_1
        } else if !charset.is_empty() && charset.iter().all(|&b| is_mime_charset_char(b)) {
            return Err(ParseError("unsupported charset"));
        } else {
            return Err(ParseError("invalid charset"));
        };
        let language = match language {
            [] => None,
            tag if is_language(tag) => Some(ascii(tag)),
            _ => return Err(ParseError("invalid language tag")),
        };
        let octets = percent_decode(value)?;
        let value = match charset {
            Charset::Utf8 => {
                String::from_utf8(octets).map_err(|_| ParseError("value is not UTF-8"))?
            }
            Charset::Iso8859_1 => octets.into_iter().map(char::from).collect(),
        };
        Ok(Self {
            charset,
            language,
            value,
        })
    }

    /// The charset the value arrived in, [`Charset::Utf8`] for values made
    /// with [`ExtValue::new`].
    pub fn charset(&self) -> Charset {
        self.charset
    }

    /// The language tag, if any.
    pub fn language(&self) -> Option<&str> {
        self.language.as_deref()
    }

    /// The decoded text.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The decoded text, owned.
    pub fn into_value(self) -> String {
        self.value
    }

    /// Encodes the value as an `ext-value`, always in UTF-8 (§3.2.1):
    /// `attr-char`s as they are, every other octet percent-encoded with
    /// uppercase hexadecimal digits.
    pub fn encode(&self) -> String {
        let mut out = String::from("UTF-8'");
        if let Some(language) = &self.language {
            out.push_str(language);
        }
        out.push('\'');
        encode_value_chars(&mut out, &self.value);
        out
    }
}

impl fmt::Display for ExtValue {
    /// Formats the value as [`ExtValue::encode`] does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

/// Appends `value` as `value-chars` (RFC 8187 §3.2.1): its UTF-8 octets,
/// percent-encoded unless they are `attr-char`s.
pub fn encode_value_chars(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in value.bytes() {
        if is_attr_char(b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        }
    }
}

/// Whether `b` is an `attr-char` (RFC 8187 §3.2.1): a token character other
/// than `*`, `'` and `%`.
pub const fn is_attr_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Whether `b` is a `mime-charsetc`.
const fn is_mime_charset_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'+'
                | b'-'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'}'
                | b'~'
        )
}

/// Whether `tag` has the shape `1*8ALPHA *("-" 1*8alphanum)`.
fn is_language(tag: &[u8]) -> bool {
    let mut subtags = tag.split(|&b| b == b'-');
    let Some(primary) = subtags.next() else {
        return false;
    };
    (1..=8).contains(&primary.len())
        && primary.iter().all(u8::is_ascii_alphabetic)
        && subtags.all(|s| (1..=8).contains(&s.len()) && s.iter().all(u8::is_ascii_alphanumeric))
}

/// ASCII bytes as a string.
fn ascii(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// Decodes `value-chars`: `attr-char`s and `%` with two hexadecimal digits
/// of either case.
fn percent_decode(value: &[u8]) -> Result<Vec<u8>, ParseError> {
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while let Some(&b) = value.get(i) {
        if b == b'%' {
            let hex = value.get(i + 1..i + 3).and_then(|h| {
                let hi = char::from(h[0]).to_digit(16)?;
                let lo = char::from(h[1]).to_digit(16)?;
                u8::try_from(hi << 4 | lo).ok()
            });
            out.push(hex.ok_or(ParseError("invalid percent-encoding"))?);
            i += 3;
        } else if is_attr_char(b) {
            out.push(b);
            i += 1;
        } else {
            return Err(ParseError("character outside attr-char"));
        }
    }
    Ok(out)
}

/// A value that is not a decodable `ext-value` (RFC 8187 §3.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError(&'static str);

impl ParseError {
    /// What was wrong, in a few words.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid extended parameter value: {}", self.0)
    }
}

impl core::error::Error for ParseError {}

/// A language tag that does not have the shape of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLanguage;

impl fmt::Display for InvalidLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid language tag")
    }
}

impl core::error::Error for InvalidLanguage {}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn rfc_examples() {
        let v = ExtValue::parse(b"utf-8'en'%C2%A3%20rates").unwrap();
        assert_eq!((v.value(), v.language()), ("\u{a3} rates", Some("en")));
        let v = ExtValue::parse(b"UTF-8''%c2%a3%20and%20%e2%82%ac%20rates").unwrap();
        assert_eq!(
            (v.value(), v.language()),
            ("\u{a3} and \u{20ac} rates", None)
        );
        let v = ExtValue::parse(b"utf-8''%e2%82%ac%20exchange%20rates").unwrap();
        assert_eq!(v.value(), "\u{20ac} exchange rates");
    }

    #[test]
    fn iso_8859_1_is_decoded() {
        let v = ExtValue::parse(b"iso-8859-1'de'Gr%FC%DFe").unwrap();
        assert_eq!(v.charset(), Charset::Iso8859_1);
        assert_eq!(v.value(), "Gr\u{fc}\u{df}e");
        // Re-encoded in UTF-8.
        assert_eq!(v.to_string(), "UTF-8'de'Gr%C3%BC%C3%9Fe");
    }

    #[test]
    fn rejects_malformed_values() {
        for bad in [
            &b"utf-8"[..],
            b"utf-8'en",
            b"'en'abc",
            b"utf'8'en'x",
            b"windows-1252''abc",
            b"utf-8''%",
            b"utf-8''%4",
            b"utf-8''%zz",
            b"utf-8''a b",
            b"utf-8''a*b",
            b"utf-8''\"quoted\"",
            b"utf-8''%ff",
            b"utf-8''%C3",
            b"utf-8'en_US'x",
            b"utf-8'toolonglang'x",
            b"utf-8'-en'x",
            b"utf-8'en-'x",
            b"utf-8''\xc3\xa9",
        ] {
            assert!(ExtValue::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            ExtValue::parse(b"koi8-r''abc").unwrap_err().reason(),
            "unsupported charset"
        );
    }

    #[test]
    fn encodes_everything_outside_attr_char() {
        let v = ExtValue::new("a b*'%\"\u{e9}~|")
            .with_language("en-GB")
            .unwrap();
        let s = v.encode();
        assert_eq!(s, "UTF-8'en-GB'a%20b%2A%27%25%22%C3%A9~|");
        assert_eq!(ExtValue::parse(s.as_bytes()).unwrap(), v);
        assert_eq!(ExtValue::new("").to_string(), "UTF-8''");
        assert!(ExtValue::new("x").with_language("en GB").is_err());
        assert!(ExtValue::new("x").with_language("").is_err());
        assert!(ExtValue::new("x").with_language("x-private").is_ok());
    }

    #[test]
    fn round_trips_every_scalar_class() {
        let text: String = [
            '\0',
            '\u{7f}',
            '\u{80}',
            '\u{7ff}',
            '\u{ffff}',
            '\u{10ffff}',
        ]
        .iter()
        .collect();
        let encoded = ExtValue::new(text.clone()).to_string();
        assert_eq!(ExtValue::parse(encoded.as_bytes()).unwrap().value(), text);
    }
}
