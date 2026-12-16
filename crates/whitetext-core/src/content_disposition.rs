//! The `Content-Disposition` field in HTTP (RFC 6266).
//!
//! A response says with it whether its content is shown in place
//! (`inline`) or saved (`attachment`), and what to name the saved file:
//!
//! ```
//! use whitetext_core::content_disposition::ContentDisposition;
//!
//! let cd = ContentDisposition::parse(
//!     b"attachment; filename=\"EURO rates\"; filename*=utf-8''%e2%82%ac%20rates",
//! )?;
//! assert!(cd.is_attachment());
//! assert_eq!(cd.filename(), Some("\u{20ac} rates"));
//!
//! let header = ContentDisposition::attachment().with_filename("r\u{e9}sum\u{e9}.pdf");
//! assert_eq!(
//!     header.to_string(),
//!     "attachment; filename=\"r_sum_.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf",
//! );
//! # Ok::<(), whitetext_core::content_disposition::ParseError>(())
//! ```
//!
//! The file name is advisory and comes from the peer: RFC 6266 §4.3 asks
//! recipients never to write outside the location they are entitled to,
//! and to strip path segments, controls and special names.
//! [`ContentDisposition::safe_filename`] does the platform-independent part
//! of that; the application still chooses the directory, checks the
//! extension against the media type and handles names that are special on
//! its platform (such as Windows device names).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ext_value::ExtValue;
use crate::header::HeaderValue;
use crate::token::{is_tchar, is_token};

/// The disposition type (RFC 6266 §4.2), compared case-insensitively.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DispositionType {
    /// `inline`: process the content normally.
    Inline,
    /// `attachment`: offer to save the content.
    Attachment,
    /// Another type. Recipients should handle unknown types as `attachment`
    /// (§4.2).
    Other(ExtensionType),
}

/// A disposition type other than `inline` and `attachment`: a token, in
/// lowercase (`disp-ext-type`, RFC 6266 §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtensionType(String);

impl ExtensionType {
    /// The type, in lowercase.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl DispositionType {
    /// The type as sent, in lowercase.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Inline => "inline",
            Self::Attachment => "attachment",
            Self::Other(t) => &t.0,
        }
    }

    /// The type named `token`, compared case-insensitively: `inline`,
    /// `attachment` or another token.
    pub fn from_token(token: &str) -> Result<Self, InvalidParam> {
        if !is_token(token.as_bytes()) {
            return Err(InvalidParam);
        }
        let lower = token.to_ascii_lowercase();
        Ok(match lower.as_str() {
            "inline" => Self::Inline,
            "attachment" => Self::Attachment,
            _ => Self::Other(ExtensionType(lower)),
        })
    }
}

/// A parameter value: a `token` or `quoted-string` value, or the decoded
/// `ext-value` of a parameter whose name ends in `*` (RFC 8187).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ParamValue {
    /// A plain value, unquoted.
    Plain(String),
    /// An extended value.
    Ext(ExtValue),
}

impl ParamValue {
    /// The text of the value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Plain(s) => s,
            Self::Ext(v) => v.value(),
        }
    }
}

/// A `Content-Disposition` field value (RFC 6266 §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentDisposition {
    disposition: DispositionType,
    params: Vec<(String, ParamValue)>,
}

impl ContentDisposition {
    /// A disposition of `disposition` without parameters.
    pub fn new(disposition: DispositionType) -> Self {
        Self {
            disposition,
            params: Vec::new(),
        }
    }

    /// `attachment` without parameters.
    pub fn attachment() -> Self {
        Self::new(DispositionType::Attachment)
    }

    /// `inline` without parameters.
    pub fn inline() -> Self {
        Self::new(DispositionType::Inline)
    }

    /// Parses a field value (RFC 6266 §4.1). Optional whitespace is allowed
    /// around `;` and `=`, as the implied whitespace of RFC 2616 that
    /// RFC 6266 builds on allows. Parameter names are compared
    /// case-insensitively and stored in lowercase; a name that appears
    /// twice makes the value invalid (§4.1). An extended parameter whose
    /// value does not decode, or is quoted, is ignored (RFC 8187 §3.2.1,
    /// §3.2.2), so that a plain
    /// fallback such as `filename` still applies. A `quoted-string` is
    /// unescaped; its octets are read as UTF-8 when they are UTF-8 and as
    /// ISO-8859-1 otherwise.
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let mut p = Cursor { input, pos: 0 };
        p.skip_ows();
        let ty = p.token().ok_or(ParseError("expected a disposition type"))?;
        let disposition =
            DispositionType::from_token(&ty).map_err(|_| ParseError("invalid disposition type"))?;
        let mut names = BTreeSet::new();
        let mut params = Vec::new();
        loop {
            p.skip_ows();
            if p.at_end() {
                break;
            }
            if !p.eat(b';') {
                return Err(ParseError("expected a semicolon"));
            }
            p.skip_ows();
            let name = p.token().ok_or(ParseError("expected a parameter name"))?;
            let name = name.to_ascii_lowercase();
            p.skip_ows();
            if !p.eat(b'=') {
                return Err(ParseError("expected an equals sign"));
            }
            p.skip_ows();
            if names.contains(&name) {
                return Err(ParseError("duplicate parameter"));
            }
            if name.ends_with('*') {
                // RFC 8187 §3.2.2 forbids the quoted form; such a value is
                // skipped like one that does not decode.
                let raw = match p.peek() {
                    Some(b'"') => p.quoted_string().map(|_| None)?,
                    _ => Some(p.token().ok_or(ParseError("expected an extended value"))?),
                };
                if let Some(Ok(v)) = raw.map(|raw| ExtValue::parse(raw.as_bytes())) {
                    params.push((name.clone(), ParamValue::Ext(v)));
                }
            } else {
                let value = match p.peek() {
                    Some(b'"') => p.quoted_string()?,
                    _ => p.token().ok_or(ParseError("expected a parameter value"))?,
                };
                params.push((name.clone(), ParamValue::Plain(value)));
            }
            names.insert(name);
        }
        Ok(Self {
            disposition,
            params,
        })
    }

    /// The disposition type.
    pub fn disposition(&self) -> &DispositionType {
        &self.disposition
    }

    /// Whether the recipient should offer to save the content: `attachment`,
    /// and unknown types, which §4.2 says to handle the same way.
    pub fn is_attachment(&self) -> bool {
        self.disposition != DispositionType::Inline
    }

    /// The value of parameter `name`, compared case-insensitively.
    pub fn param(&self, name: &str) -> Option<&ParamValue> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// The parameters, with names in lowercase, in order.
    pub fn params(&self) -> impl ExactSizeIterator<Item = (&str, &ParamValue)> {
        self.params.iter().map(|(n, v)| (n.as_str(), v))
    }

    /// The file name as sent: `filename*` when it is present and decodes,
    /// `filename` otherwise (§4.3). It is unsanitized; see
    /// [`ContentDisposition::safe_filename`].
    pub fn filename(&self) -> Option<&str> {
        self.param("filename*")
            .or_else(|| self.param("filename"))
            .map(ParamValue::as_str)
    }

    /// The file name reduced as RFC 6266 §4.3 recommends, the same way on
    /// every platform:
    ///
    /// - only the last path segment, after the last `/` or `\`;
    /// - `:` (Windows drive prefixes and alternate data streams), `|` and
    ///   the Unicode look-alikes of `/` and `\` become `_`;
    /// - control characters and invisible format characters (bidirectional
    ///   controls, zero-width characters, byte order marks) are removed;
    /// - leading whitespace and trailing whitespace and dots (which Windows
    ///   drops) are removed;
    ///
    /// and `None` if nothing is left or the result is `~`.
    pub fn safe_filename(&self) -> Option<String> {
        let name = self.filename()?;
        let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
        let cleaned: String = last
            .chars()
            .filter(|&c| !c.is_control() && !is_invisible_format(c))
            .map(|c| match c {
                ':' | '|' | '\u{2215}' | '\u{2044}' | '\u{29f8}' | '\u{ff0f}' | '\u{29f5}'
                | '\u{29f9}' | '\u{ff3c}' | '\u{fe68}' => '_',
                c => c,
            })
            .collect();
        let trimmed = cleaned
            .trim_start()
            .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
        if trimmed.is_empty() || trimmed == "~" {
            return None;
        }
        Some(String::from(trimmed))
    }

    /// Sets the file name. A name of printable ASCII is sent as `filename`;
    /// any other name is sent as `filename*` in UTF-8, with a `filename`
    /// fallback for recipients without RFC 8187 support in which each
    /// character outside printable ASCII becomes `_` (§5).
    pub fn with_filename(mut self, name: &str) -> Self {
        self.remove("filename");
        self.remove("filename*");
        if name.bytes().all(|b| matches!(b, 0x20..=0x7e)) {
            self.params
                .push(("filename".into(), ParamValue::Plain(name.into())));
        } else {
            let fallback = name
                .chars()
                .map(|c| if matches!(c, ' '..='~') { c } else { '_' })
                .collect();
            self.params
                .push(("filename".into(), ParamValue::Plain(fallback)));
            self.params
                .push(("filename*".into(), ParamValue::Ext(ExtValue::new(name))));
        }
        self
    }

    /// Sets parameter `name`, a token, replacing any parameter of that name.
    /// A name ending in `*` takes an extended value, encoded in UTF-8;
    /// another name a plain value, which must be printable ASCII. Setting
    /// `filename` or `filename*` removes both first, as
    /// [`ContentDisposition::with_filename`] does, so that a stale
    /// `filename*` cannot take precedence.
    pub fn with_param(mut self, name: &str, value: &str) -> Result<Self, InvalidParam> {
        if !is_token(name.as_bytes()) {
            return Err(InvalidParam);
        }
        let value = if name.ends_with('*') {
            ParamValue::Ext(ExtValue::new(value))
        } else if value.bytes().all(|b| matches!(b, b'\t' | 0x20..=0x7e)) {
            ParamValue::Plain(value.into())
        } else {
            return Err(InvalidParam);
        };
        let name = name.to_ascii_lowercase();
        if name == "filename" || name == "filename*" {
            self.remove("filename");
            self.remove("filename*");
        } else {
            self.remove(&name);
        }
        self.params.push((name, value));
        Ok(self)
    }

    fn remove(&mut self, name: &str) {
        self.params.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    }

    /// The field value.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut out = String::new();
        self.write(&mut out);
        // The disposition type is a token, names are tokens, extended values
        // are percent-encoded, and plain values are either parsed (no NUL,
        // CR or LF) or built from printable ASCII and tabs, so this holds
        // no byte a field value forbids.
        HeaderValue::from_vec(out.into_bytes()).unwrap_or_else(|_| {
            debug_assert!(
                false,
                "content-disposition serialized to an invalid field value"
            );
            HeaderValue::from_static("")
        })
    }

    fn write(&self, out: &mut String) {
        out.push_str(self.disposition.as_str());
        for (name, value) in &self.params {
            out.push_str("; ");
            out.push_str(name);
            out.push('=');
            match value {
                ParamValue::Ext(v) => out.push_str(&v.encode()),
                ParamValue::Plain(s) => write_quoted(out, s),
            }
        }
    }
}

impl fmt::Display for ContentDisposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.write(&mut out);
        f.write_str(&out)
    }
}

/// Writes `s` as a `quoted-string`, escaping `"` and `\` (RFC 9110
/// §5.6.4). File names are always quoted, which every recipient reads.
fn write_quoted(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

/// A cursor over a field value.
struct Cursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn at_end(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn eat(&mut self, b: u8) -> bool {
        let found = self.peek() == Some(b);
        if found {
            self.pos += 1;
        }
        found
    }

    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    /// A non-empty token, if one starts here.
    fn token(&mut self) -> Option<String> {
        let start = self.pos;
        while matches!(self.peek(), Some(b) if is_tchar(b)) {
            self.pos += 1;
        }
        let token = &self.input[start..self.pos];
        (!token.is_empty()).then(|| token.iter().map(|&b| char::from(b)).collect())
    }

    /// A `quoted-string` (RFC 9110 §5.6.4), unescaped.
    fn quoted_string(&mut self) -> Result<String, ParseError> {
        self.pos += 1;
        let mut octets = Vec::new();
        loop {
            let b = self
                .peek()
                .ok_or(ParseError("unterminated quoted string"))?;
            self.pos += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let next = self
                        .peek()
                        .ok_or(ParseError("unterminated quoted string"))?;
                    if !is_qdtext(next) && next != b'"' && next != b'\\' {
                        return Err(ParseError("invalid quoted pair"));
                    }
                    octets.push(next);
                    self.pos += 1;
                }
                _ if is_qdtext(b) => octets.push(b),
                _ => return Err(ParseError("invalid character in quoted string")),
            }
        }
        Ok(match String::from_utf8(octets) {
            Ok(s) => s,
            Err(e) => e.into_bytes().into_iter().map(char::from).collect(),
        })
    }
}

/// Invisible format characters (Unicode category Cf) that can disguise a
/// file name: bidirectional controls, zero-width characters and joiners,
/// word joiners and invisible operators, and the byte order mark.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
    )
}

/// `qdtext`: HTAB, SP, `!`, `#`-`[`, `]`-`~` and `obs-text`.
const fn is_qdtext(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | b'!' | 0x23..=0x5b | 0x5d..=0x7e | 0x80..=0xff)
}

/// A value that is not a valid `Content-Disposition` (RFC 6266 §4.1).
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
        write!(f, "invalid content-disposition: {}", self.0)
    }
}

impl core::error::Error for ParseError {}

/// A parameter name that is not a token, or a plain value outside printable
/// ASCII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidParam;

impl fmt::Display for InvalidParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid content-disposition parameter")
    }
}

impl core::error::Error for InvalidParam {}

#[cfg(test)]
mod tests;
