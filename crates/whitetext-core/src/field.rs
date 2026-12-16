//! The common syntax of field values (RFC 9110 §5.6).
//!
//! Most fields are built from a few shared rules: lists of elements
//! separated by commas (§5.6.1), tokens (§5.6.2), optional whitespace
//! (§5.6.3), quoted strings (§5.6.4), comments (§5.6.5), parameters
//! (§5.6.6) and weights (§12.4.2). This module parses and writes them, so
//! that the parsers of individual fields only add their own grammar.
//!
//! Field values are bytes: they may hold `obs-text` (octets 0x80 to 0xFF),
//! which is not UTF-8 text. Tokens are ASCII and are returned as `&str`;
//! quoted strings and parameter values are returned as bytes.
//!
//! ```
//! use whitetext_core::field::{self, Cursor};
//!
//! let value = br#"text/html; charset="utf-8", text/plain;q=0.5"#;
//! let elements: Vec<&[u8]> = field::list(value).collect();
//! assert_eq!(elements, [&br#"text/html; charset="utf-8""#[..], b"text/plain;q=0.5"]);
//!
//! let mut cursor = Cursor::new(elements[0]);
//! assert_eq!(cursor.token(), Some("text"));
//! assert!(cursor.eat(b'/'));
//! assert_eq!(cursor.token(), Some("html"));
//! let params = cursor.parameters().unwrap();
//! assert_eq!(params.get("charset").unwrap().as_bytes(), b"utf-8");
//! assert!(cursor.is_empty());
//! ```

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use crate::token::{is_tchar, is_token};

/// Comments nest; deeper nesting than this is refused, so that a parser
/// never recurses or counts without bound on peer input.
const MAX_COMMENT_DEPTH: usize = 32;

/// Whether `byte` is optional whitespace: a space or a horizontal tab
/// (RFC 9110 §5.6.3).
pub const fn is_ows(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Whether `byte` is `obs-text` (RFC 9110 §5.5): an octet from 0x80 to
/// 0xFF.
pub const fn is_obs_text(byte: u8) -> bool {
    byte >= 0x80
}

/// Whether `byte` is `qdtext`, a byte that may appear unescaped in a
/// quoted string (RFC 9110 §5.6.4).
pub const fn is_qdtext(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e) || is_obs_text(byte)
}

/// Whether `byte` is `ctext`, a byte that may appear unescaped in a
/// comment (RFC 9110 §5.6.5).
pub const fn is_ctext(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | 0x21..=0x27 | 0x2a..=0x5b | 0x5d..=0x7e) || is_obs_text(byte)
}

/// Whether `byte` may follow a backslash in a quoted pair
/// (RFC 9110 §5.6.4): a tab, a space, a visible character or `obs-text`.
pub const fn is_quoted_pair_char(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | 0x21..=0x7e) || is_obs_text(byte)
}

/// `bytes` without leading and trailing optional whitespace.
pub fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !is_ows(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !is_ows(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// The elements of a comma-separated list (RFC 9110 §5.6.1), trimmed of
/// optional whitespace, with empty elements skipped as recipients must.
///
/// Commas inside quoted strings do not separate elements. Commas inside
/// parentheses do, since comments are allowed only in a few fields; use
/// [`list_with_comments`] for those (`Via`, `User-Agent`, `Server`). An
/// unterminated quoted string (or comment) runs to the end of the value,
/// and the element parser then refuses it.
///
/// Elements that hold commas outside quoted strings, such as the
/// `<URI-reference>` of `Link`, cannot be split this way: their parsers
/// walk the value with a [`Cursor`] and [`Cursor::list_separator`].
pub fn list(value: &[u8]) -> List<'_> {
    List {
        rest: value,
        comments: false,
    }
}

/// Like [`list`], but commas inside comments do not separate elements
/// either.
pub fn list_with_comments(value: &[u8]) -> List<'_> {
    List {
        rest: value,
        comments: true,
    }
}

/// The elements of a comma-separated list: see [`list`].
#[derive(Clone, Debug)]
pub struct List<'a> {
    rest: &'a [u8],
    comments: bool,
}

impl<'a> Iterator for List<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        while !self.rest.is_empty() {
            let end = element_end(self.rest, self.comments);
            let element = trim_ows(&self.rest[..end]);
            self.rest = self.rest.get(end + 1..).unwrap_or_default();
            if !element.is_empty() {
                return Some(element);
            }
        }
        None
    }
}

/// The offset of the comma that ends the first element of `bytes`, or its
/// length.
fn element_end(bytes: &[u8], comments: bool) -> usize {
    let mut quoted = false;
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if quoted || depth > 0 => i += 1,
            b'"' if depth == 0 => quoted = !quoted,
            b'(' if comments && !quoted => depth += 1,
            b')' if comments && !quoted && depth > 0 => depth -= 1,
            b',' if !quoted && depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// Appends `value` to `out` as a token if it is one, or else as a quoted
/// string, escaping `"` and `\` (RFC 9110 §5.6.4, §5.6.6).
///
/// Returns an error, and leaves `out` unchanged, if `value` holds a byte
/// that a quoted string cannot carry: a control character other than tab,
/// or DEL.
pub fn write_token_or_quoted(value: &[u8], out: &mut Vec<u8>) -> Result<(), InvalidField> {
    if is_token(value) {
        out.extend_from_slice(value);
        return Ok(());
    }
    write_quoted(value, out)
}

/// Appends `value` to `out` as a quoted string, escaping `"` and `\`.
///
/// Returns an error, and leaves `out` unchanged, if `value` holds a byte
/// that a quoted string cannot carry: a control character other than tab,
/// or DEL.
pub fn write_quoted(value: &[u8], out: &mut Vec<u8>) -> Result<(), InvalidField> {
    if !value.iter().all(|&b| is_quoted_pair_char(b)) {
        return Err(InvalidField);
    }
    out.reserve(value.len() + 2);
    out.push(b'"');
    for &b in value {
        if matches!(b, b'"' | b'\\') {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
    Ok(())
}

/// A parser over one field value or list element.
///
/// Each method consumes what it recognizes and leaves the cursor where it
/// was when it recognizes nothing, so that callers can try alternatives.
#[derive(Clone, Debug)]
pub struct Cursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// The bytes not consumed yet.
    pub fn rest(&self) -> &'a [u8] {
        &self.input[self.pos..]
    }

    /// The number of bytes consumed.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Whether every byte was consumed.
    pub fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }

    /// The next byte, without consuming it.
    pub fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    /// Consumes `byte` if it is next.
    pub fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.pos += 1;
        }
        found
    }

    /// Consumes optional whitespace.
    pub fn skip_ows(&mut self) {
        while self.peek().is_some_and(is_ows) {
            self.pos += 1;
        }
    }

    /// Consumes the separator between two list elements (RFC 9110 §5.6.1):
    /// optional whitespace and one or more commas, with the whitespace and
    /// empty elements around them. Returns whether a comma was found; if
    /// not, consumes nothing.
    pub fn list_separator(&mut self) -> bool {
        let start = self.pos;
        self.skip_ows();
        if !self.eat(b',') {
            self.pos = start;
            return false;
        }
        loop {
            self.skip_ows();
            if !self.eat(b',') {
                return true;
            }
        }
    }

    /// Consumes a token (RFC 9110 §5.6.2).
    pub fn token(&mut self) -> Option<&'a str> {
        let len = self.rest().iter().take_while(|&&b| is_tchar(b)).count();
        if len == 0 {
            return None;
        }
        let token = &self.input[self.pos..self.pos + len];
        self.pos += len;
        // Every tchar is ASCII.
        core::str::from_utf8(token).ok()
    }

    /// Consumes a run of ASCII digits, at least one, returning them.
    pub fn digits(&mut self) -> Option<&'a [u8]> {
        let len = self
            .rest()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if len == 0 {
            return None;
        }
        let digits = &self.input[self.pos..self.pos + len];
        self.pos += len;
        Some(digits)
    }

    /// Consumes a quoted string (RFC 9110 §5.6.4) and returns its content
    /// with quoted pairs unescaped. Without allocating if it holds none.
    ///
    /// Returns an error, consuming nothing, if the next byte opens a
    /// quoted string that is unterminated or holds a byte it may not.
    /// Returns `Ok(None)` if the next byte is not `"`.
    pub fn quoted_string(&mut self) -> Result<Option<Cow<'a, [u8]>>, InvalidField> {
        if self.peek() != Some(b'"') {
            return Ok(None);
        }
        let body = &self.input[self.pos + 1..];
        let mut escaped: Option<Vec<u8>> = None;
        let mut i = 0;
        while let Some(&b) = body.get(i) {
            match b {
                b'"' => {
                    self.pos += i + 2;
                    let value = match escaped {
                        Some(v) => Cow::Owned(v),
                        None => Cow::Borrowed(&body[..i]),
                    };
                    return Ok(Some(value));
                }
                b'\\' => {
                    let &next = body.get(i + 1).ok_or(InvalidField)?;
                    if !is_quoted_pair_char(next) {
                        return Err(InvalidField);
                    }
                    escaped.get_or_insert_with(|| body[..i].to_vec()).push(next);
                    i += 2;
                }
                b if is_qdtext(b) => {
                    if let Some(v) = &mut escaped {
                        v.push(b);
                    }
                    i += 1;
                }
                _ => return Err(InvalidField),
            }
        }
        Err(InvalidField)
    }

    /// Consumes a token or a quoted string, the value of a parameter
    /// (RFC 9110 §5.6.6).
    pub fn token_or_quoted(&mut self) -> Result<Option<Cow<'a, [u8]>>, InvalidField> {
        if let Some(token) = self.token() {
            return Ok(Some(Cow::Borrowed(token.as_bytes())));
        }
        self.quoted_string()
    }

    /// Consumes a comment (RFC 9110 §5.6.5), with nested comments, and
    /// returns it whole, parentheses included and quoted pairs still
    /// escaped.
    ///
    /// Returns an error, consuming nothing, if the next byte opens a
    /// comment that is unterminated, nested more than 32 deep or holds a
    /// byte it may not. Returns `Ok(None)` if the next byte is not `(`.
    pub fn comment(&mut self) -> Result<Option<&'a [u8]>, InvalidField> {
        if self.peek() != Some(b'(') {
            return Ok(None);
        }
        let rest = self.rest();
        let mut depth = 0usize;
        let mut i = 0;
        while let Some(&b) = rest.get(i) {
            match b {
                b'(' => {
                    depth += 1;
                    if depth > MAX_COMMENT_DEPTH {
                        return Err(InvalidField);
                    }
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        self.pos += i + 1;
                        return Ok(Some(&rest[..=i]));
                    }
                }
                b'\\' => {
                    let &next = rest.get(i + 1).ok_or(InvalidField)?;
                    if !is_quoted_pair_char(next) {
                        return Err(InvalidField);
                    }
                    i += 1;
                }
                b if is_ctext(b) => {}
                _ => return Err(InvalidField),
            }
            i += 1;
        }
        Err(InvalidField)
    }

    /// Consumes parameters (RFC 9110 §5.6.6):
    /// `*( OWS ";" OWS [ name "=" value ] )`.
    ///
    /// Empty parameters are skipped, whatever follows them: the caller
    /// checks that what is left belongs to its grammar (for example that
    /// [`is_empty`](Self::is_empty) holds). Names are folded to lowercase,
    /// since they are case-insensitive; values are tokens or quoted
    /// strings, which the caller compares as the field's definition says.
    /// Returns an error, consuming nothing, if a parameter is malformed.
    pub fn parameters(&mut self) -> Result<Parameters<'a>, InvalidField> {
        let start = self.pos;
        let result = self.parameters_inner();
        if result.is_err() {
            self.pos = start;
        }
        result
    }

    fn parameters_inner(&mut self) -> Result<Parameters<'a>, InvalidField> {
        let mut params = Parameters::default();
        loop {
            let before = self.pos;
            self.skip_ows();
            if !self.eat(b';') {
                // Whitespace that no parameter follows is left to the caller.
                self.pos = before;
                return Ok(params);
            }
            self.skip_ows();
            let Some(name) = self.token() else {
                // An empty parameter: whatever follows is the caller's.
                continue;
            };
            if !self.eat(b'=') {
                return Err(InvalidField);
            }
            let value = self.token_or_quoted()?.ok_or(InvalidField)?;
            params
                .0
                .push((name.to_ascii_lowercase(), ParamValue(value)));
        }
    }
}

/// Parameters (RFC 9110 §5.6.6), with names in lowercase, in the order
/// they appeared.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Parameters<'a>(Vec<(String, ParamValue<'a>)>);

impl<'a> Parameters<'a> {
    /// The value of the first parameter named `name`, compared without
    /// regard to case.
    pub fn get(&self, name: &str) -> Option<&ParamValue<'a>> {
        self.0
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// The parameters, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &ParamValue<'a>)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v))
    }

    /// Keeps the first `len` parameters.
    #[cfg(feature = "negotiation")]
    pub(crate) fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }

    /// The number of parameters.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no parameters.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Parameters that own their values.
    pub fn into_owned(self) -> Parameters<'static> {
        Parameters(
            self.0
                .into_iter()
                .map(|(n, v)| (n, v.into_owned()))
                .collect(),
        )
    }

    /// Appends the parameters to `out` as `;name=value`, quoting values
    /// that are not tokens.
    ///
    /// Returns an error, and leaves `out` unchanged, if a name is not a
    /// token or a value holds a byte that a quoted string cannot carry.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<(), InvalidField> {
        let start = out.len();
        let result = self.0.iter().try_for_each(|(name, value)| {
            if !is_token(name.as_bytes()) {
                return Err(InvalidField);
            }
            out.push(b';');
            out.extend_from_slice(name.as_bytes());
            out.push(b'=');
            write_token_or_quoted(value.as_bytes(), out)
        });
        if result.is_err() {
            out.truncate(start);
        }
        result
    }
}

impl<'a> FromIterator<(String, ParamValue<'a>)> for Parameters<'a> {
    fn from_iter<I: IntoIterator<Item = (String, ParamValue<'a>)>>(iter: I) -> Self {
        Self(
            iter.into_iter()
                .map(|(n, v)| (n.to_ascii_lowercase(), v))
                .collect(),
        )
    }
}

/// The value of a parameter: a token, or the unescaped content of a quoted
/// string.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParamValue<'a>(Cow<'a, [u8]>);

impl<'a> ParamValue<'a> {
    /// A value from bytes.
    pub fn new(value: impl Into<Cow<'a, [u8]>>) -> Self {
        Self(value.into())
    }

    /// The value.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The value as text, if it is UTF-8.
    pub fn to_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }

    /// Whether the value equals `other` without regard to ASCII case, as
    /// many parameters (such as `charset`) are compared.
    pub fn eq_ignore_ascii_case(&self, other: &str) -> bool {
        self.0.eq_ignore_ascii_case(other.as_bytes())
    }

    /// A value that owns its bytes.
    pub fn into_owned(self) -> ParamValue<'static> {
        ParamValue(Cow::Owned(self.0.into_owned()))
    }
}

impl fmt::Debug for ParamValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{}\"", self.0.escape_ascii())
    }
}

/// A weight, or quality value (RFC 9110 §12.4.2): a number from 0 to 1
/// with at most three decimals, kept in thousandths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Weight(u16);

impl Weight {
    /// The weight 1, the default when an element has none.
    pub const ONE: Self = Self(1000);
    /// The weight 0, "not acceptable".
    pub const ZERO: Self = Self(0);

    /// A weight from thousandths, if at most 1000.
    pub const fn from_thousandths(thousandths: u16) -> Option<Self> {
        if thousandths <= 1000 {
            Some(Self(thousandths))
        } else {
            None
        }
    }

    /// The weight in thousandths.
    pub const fn thousandths(self) -> u16 {
        self.0
    }

    /// Parses a `qvalue`: `0` or `1`, optionally followed by a dot and up to
    /// three digits, at most `1.000`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        let (first, rest) = bytes.split_first().ok_or(InvalidField)?;
        let decimals = match rest {
            [] => &[][..],
            [b'.', decimals @ ..] if decimals.len() <= 3 => decimals,
            _ => return Err(InvalidField),
        };
        if !decimals.iter().all(u8::is_ascii_digit) {
            return Err(InvalidField);
        }
        let mut fraction = 0u16;
        for i in 0..3 {
            let digit = decimals.get(i).map_or(0, |d| u16::from(d - b'0'));
            fraction = fraction * 10 + digit;
        }
        match first {
            b'0' => Ok(Self(fraction)),
            b'1' if fraction == 0 => Ok(Self::ONE),
            _ => Err(InvalidField),
        }
    }

    /// The weight of an element from its parameters: the `q` parameter, or
    /// 1 without one. A `q` parameter that is not a `qvalue` is an error.
    ///
    /// A quoted `q="0.5"` is accepted, as §5.6.6 makes quoted and unquoted
    /// parameter values equivalent, although the `weight` rule of §12.4.2
    /// writes it unquoted.
    pub fn from_parameters(params: &Parameters<'_>) -> Result<Self, InvalidField> {
        params
            .get("q")
            .map_or(Ok(Self::ONE), |q| Self::parse(q.as_bytes()))
    }
}

impl Default for Weight {
    fn default() -> Self {
        Self::ONE
    }
}

impl fmt::Display for Weight {
    /// Formats the weight as a `qvalue`, without trailing zeros.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            1000 => f.write_str("1"),
            0 => f.write_str("0"),
            mut n => {
                let mut width = 3;
                while n % 10 == 0 {
                    n /= 10;
                    width -= 1;
                }
                write!(f, "0.{n:0width$}")
            }
        }
    }
}

/// A field value that does not follow the grammar it was parsed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvalidField;

impl fmt::Display for InvalidField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid field value syntax")
    }
}

impl core::error::Error for InvalidField {}

#[cfg(test)]
#[path = "field_tests.rs"]
mod tests;
