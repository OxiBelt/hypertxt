//! The content lines that iCalendar (RFC 5545 §3.1) and vCard (RFC 6350
//! §3.3, RFC 2426 §4) share: unfolding, names, groups (vCard only),
//! parameters with RFC 6868 escapes, the writing of lines folded at 75
//! octets, and the escapes of text values.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// A parameter of a content line: its name, in upper case, and its
/// values, without quotes. The escapes of RFC 6868 (`^n`, `^^`, `^'`),
/// which update iCalendar (RFC 5545) and vCard 4.0 (RFC 6350), are
/// decoded in those; vCard 3.0 (RFC 2426) has none, so its values are
/// kept as written.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Parameter {
    /// The name, in upper case.
    pub name: String,
    /// The values, in order; a parsed parameter has at least one,
    /// possibly empty. No values are written as one empty value.
    pub values: Vec<String>,
}

impl Parameter {
    /// A parameter with one value. `name` is put in upper case.
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            values: alloc::vec![value.into()],
        }
    }

    /// The first value.
    pub fn value(&self) -> &str {
        self.values.first().map_or("", String::as_str)
    }
}

/// An unfolded content line, split into its parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) group: Option<String>,
    pub(crate) name: String,
    pub(crate) parameters: Vec<Parameter>,
    pub(crate) value: String,
}

/// Bounds on what a parsed iCalendar or vCard object may hold.
///
/// Parsing uses no recursion; the caller bounds the input length, which
/// bounds memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The most content lines.
    pub max_lines: usize,
    /// The deepest nesting of iCalendar components; the outermost is at
    /// depth 1. vCards do not nest, so vCard parsing does not use it.
    pub max_depth: usize,
    /// The most parameters on one line.
    pub max_parameters: usize,
    /// The most values of one parameter.
    pub max_parameter_values: usize,
}

impl Limits {
    /// 100 000 lines, 16 levels, 64 parameters per line and 256 values
    /// per parameter.
    pub const DEFAULT: Self = Self {
        max_lines: 100_000,
        max_depth: 16,
        max_parameters: 64,
        max_parameter_values: 256,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why an object was refused, and on which line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    kind: ParseErrorKind,
    line: usize,
}

impl ParseError {
    pub(crate) fn new(kind: ParseErrorKind, line: usize) -> Self {
        Self { kind, line }
    }

    /// What is wrong.
    pub fn kind(&self) -> ParseErrorKind {
        self.kind
    }

    /// The 1-based number of the content line (after unfolding) where it
    /// was found; 0 for the whole input.
    pub fn line(&self) -> usize {
        self.line
    }
}

/// What is wrong with an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// A content line is not UTF-8.
    Encoding,
    /// A content line does not follow the grammar.
    Syntax,
    /// A control character other than horizontal tab.
    InvalidChar,
    /// `END` does not close the innermost `BEGIN`, or one is missing.
    Unbalanced,
    /// The input holds no object, or something other than the object(s)
    /// expected.
    Structure,
    /// A [`Limits`] bound was exceeded.
    Limit,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ParseErrorKind::Encoding => "content line is not UTF-8",
            ParseErrorKind::Syntax => "malformed content line",
            ParseErrorKind::InvalidChar => "control character in content line",
            ParseErrorKind::Unbalanced => "unbalanced BEGIN and END",
            ParseErrorKind::Structure => "unexpected object structure",
            ParseErrorKind::Limit => "object exceeds a limit",
        };
        write!(f, "{what} (line {})", self.line)
    }
}

impl core::error::Error for ParseError {}

/// Splits `input` into unfolded logical lines (RFC 5545 §3.1): a line
/// break followed by a space or tab continues the line. Line breaks are
/// CRLF, or a bare LF, which many producers write. Empty lines are
/// skipped. Unfolding works on bytes, so a fold inside a UTF-8 sequence
/// is restored before the line is decoded. A leading UTF-8 byte order
/// mark, which some exports carry, is skipped.
pub(crate) fn unfold(input: &[u8], max_lines: usize) -> Result<Vec<Vec<u8>>, ParseError> {
    let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut flush = |current: &mut Vec<u8>| {
        if current.is_empty() {
            return Ok(());
        }
        if lines.len() == max_lines {
            return Err(ParseError::new(ParseErrorKind::Limit, lines.len() + 1));
        }
        lines.push(core::mem::take(current));
        Ok(())
    };
    for raw in input.split(|&b| b == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        match raw.split_first() {
            Some((b' ' | b'\t', rest)) if !current.is_empty() => current.extend_from_slice(rest),
            _ => {
                flush(&mut current)?;
                current.extend_from_slice(raw);
            }
        }
    }
    flush(&mut current)?;
    Ok(lines)
}

/// Whether `b` is a name character (`ALPHA / DIGIT / "-"`).
fn is_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

/// Whether `c` is a control character other than tab (`CONTROL`).
fn is_control(c: char) -> bool {
    (c < ' ' && c != '\t') || c == '\u{7f}'
}

/// Parses one unfolded line. With `groups`, a name may be preceded by a
/// group and a dot (vCard, RFC 6350 §3.3). With `carets`, the RFC 6868
/// escapes of parameter values are decoded ([`decode_caret`]).
pub(crate) fn parse_line(
    bytes: &[u8],
    number: usize,
    groups: bool,
    carets: bool,
    limits: &Limits,
) -> Result<Line, ParseError> {
    let err = |kind| ParseError::new(kind, number);
    let text = core::str::from_utf8(bytes).map_err(|_| err(ParseErrorKind::Encoding))?;
    if text.chars().any(is_control) {
        return Err(err(ParseErrorKind::InvalidChar));
    }
    let b = text.as_bytes();
    let mut at = b.iter().position(|&c| !is_name_char(c)).unwrap_or(b.len());
    let mut group = None;
    let mut name_start = 0;
    if groups && b.get(at) == Some(&b'.') && at > 0 {
        group = Some(String::from(&text[..at]));
        name_start = at + 1;
        at = name_start
            + b[name_start..]
                .iter()
                .position(|&c| !is_name_char(c))
                .unwrap_or(b.len() - name_start);
    }
    if at == name_start {
        return Err(err(ParseErrorKind::Syntax));
    }
    let name = text[name_start..at].to_ascii_uppercase();
    let mut parameters: Vec<Parameter> = Vec::new();
    loop {
        match b.get(at) {
            Some(b':') => break,
            Some(b';') => {}
            _ => return Err(err(ParseErrorKind::Syntax)),
        }
        at += 1;
        let start = at;
        while b.get(at).is_some_and(|&c| is_name_char(c)) {
            at += 1;
        }
        if at == start || b.get(at) != Some(&b'=') {
            return Err(err(ParseErrorKind::Syntax));
        }
        if parameters.len() == limits.max_parameters {
            return Err(err(ParseErrorKind::Limit));
        }
        let mut parameter = Parameter {
            name: text[start..at].to_ascii_uppercase(),
            values: Vec::new(),
        };
        at += 1;
        loop {
            if parameter.values.len() == limits.max_parameter_values {
                return Err(err(ParseErrorKind::Limit));
            }
            let value = if b.get(at) == Some(&b'"') {
                let close = b[at + 1..]
                    .iter()
                    .position(|&c| c == b'"')
                    .ok_or(err(ParseErrorKind::Syntax))?;
                let value = &text[at + 1..at + 1 + close];
                at += close + 2;
                value
            } else {
                let start = at;
                while b
                    .get(at)
                    .is_some_and(|&c| !matches!(c, b'"' | b';' | b':' | b','))
                {
                    at += 1;
                }
                if b.get(at) == Some(&b'"') {
                    return Err(err(ParseErrorKind::Syntax));
                }
                &text[start..at]
            };
            parameter.values.push(if carets {
                decode_caret(value)
            } else {
                String::from(value)
            });
            if b.get(at) == Some(&b',') {
                at += 1;
            } else {
                break;
            }
        }
        parameters.push(parameter);
    }
    Ok(Line {
        group,
        name,
        parameters,
        value: String::from(&text[at + 1..]),
    })
}

/// Decodes the escapes of RFC 6868 §3: `^n` is a line break, `^^` a
/// caret and `^'` a double quote; any other caret stays as it is.
pub(crate) fn decode_caret(value: &str) -> String {
    if !value.contains('^') {
        return String::from(value);
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '^' {
            match chars.peek() {
                Some('n') => {
                    out.push('\n');
                    chars.next();
                    continue;
                }
                Some('^') => {
                    out.push('^');
                    chars.next();
                    continue;
                }
                Some('\'') => {
                    out.push('"');
                    chars.next();
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

/// Writes a parameter value, quoted when it holds `;`, `:` or `,` (RFC
/// 5545 §3.1.1). With `carets`, carets, line breaks and double quotes are
/// written with the escapes of RFC 6868; without, carets are written as
/// they are, and line breaks and double quotes, which no parameter value
/// can then hold, are left out. Other control characters are always left
/// out, since no content line may hold them.
fn write_parameter_value(value: &str, carets: bool, out: &mut String) {
    let quote = value.contains([';', ':', ',']);
    if quote {
        out.push('"');
    }
    for c in value.chars() {
        match c {
            '^' if carets => out.push_str("^^"),
            '\n' if carets => out.push_str("^n"),
            '"' if carets => out.push_str("^'"),
            '\n' | '"' => {}
            '\r' => {}
            c if is_control(c) => {}
            c => out.push(c),
        }
    }
    if quote {
        out.push('"');
    }
}

/// Writes a content line, names in upper case, folded so that no
/// physical line exceeds 75 octets (RFC 5545 §3.1, RFC 6350 §3.2), never
/// inside a UTF-8 sequence, and ended with CRLF. Control characters of
/// the value other than tab are left out: values that need line breaks
/// carry them escaped. `carets` is for the parameter values, as
/// [`write_parameter_value`] says.
pub(crate) fn write_line(
    group: Option<&str>,
    name: &str,
    parameters: &[Parameter],
    value: &str,
    carets: bool,
    out: &mut String,
) {
    let mut line = String::new();
    if let Some(group) = group {
        line.push_str(group);
        line.push('.');
    }
    line.push_str(&name.to_ascii_uppercase());
    for parameter in parameters {
        line.push(';');
        line.push_str(&parameter.name.to_ascii_uppercase());
        line.push('=');
        for (i, value) in parameter.values.iter().enumerate() {
            if i > 0 {
                line.push(',');
            }
            write_parameter_value(value, carets, &mut line);
        }
    }
    line.push(':');
    line.extend(value.chars().filter(|&c| !is_control(c)));
    fold(&line, out);
}

/// Appends `line` folded at 75 octets, with CRLF after each part.
fn fold(line: &str, out: &mut String) {
    let mut width = 0;
    for c in line.chars() {
        let len = c.len_utf8();
        if width + len > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += len;
    }
    out.push_str("\r\n");
}

/// Whether `name` is a valid property, parameter or component name.
pub(crate) fn is_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_name_char)
}

/// Decodes a `TEXT` value (RFC 5545 §3.3.11, RFC 6350 §3.4): `\\`, `\;`,
/// `\,` and `\n` or `\N`. A backslash before anything else is kept, as is
/// a lone one at the end.
pub fn unescape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek() {
                Some('n' | 'N') => {
                    out.push('\n');
                    chars.next();
                    continue;
                }
                Some(&e @ ('\\' | ';' | ',')) => {
                    out.push(e);
                    chars.next();
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

/// Encodes a `TEXT` value (RFC 5545 §3.3.11, RFC 6350 §3.4): backslashes,
/// semicolons, commas and line breaks escaped; carriage returns before
/// line breaks dropped.
pub fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\r' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Splits a list value at the commas that are not escaped (RFC 5545
/// §3.1.1, RFC 6350 §3.4), without decoding the parts.
pub fn split_list(value: &str) -> Vec<&str> {
    split_unescaped(value, ',')
}

/// Splits `value` at the `separator`s that a backslash does not escape,
/// without decoding the parts.
pub(crate) fn split_unescaped(value: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in value.char_indices() {
        match c {
            '\\' if !escaped => escaped = true,
            c if c == separator && !escaped => {
                parts.push(&value[start..i]);
                start = i + c.len_utf8();
            }
            _ => escaped = false,
        }
    }
    parts.push(&value[start..]);
    parts
}
