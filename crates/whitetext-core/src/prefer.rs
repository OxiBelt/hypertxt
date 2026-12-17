//! Preferences of a request (RFC 7240): the `Prefer` and
//! `Preference-Applied` fields.
//!
//! A client states in `Prefer` how it would like a request handled, and a
//! server may ignore any preference (§2): unknown preferences are never
//! an error, so [`Prefer::parse`] skips the list elements that do not
//! parse instead of refusing the field. A preference named more than once
//! counts only the first time. Names compare without regard to case,
//! values with it; an empty value is no value (§2).
//!
//! A server that may apply a preference that changes the response must
//! list `Prefer` in `Vary` (§2), and can report what it applied in
//! `Preference-Applied` ([`applied_value`]).
//!
//! ```
//! use whitetext_core::prefer::{Prefer, Return};
//!
//! let prefer = Prefer::parse([&b"respond-async, wait=100"[..], b"return=minimal; foo"]);
//! assert!(prefer.respond_async());
//! assert_eq!(prefer.wait(), Some(100));
//! assert_eq!(prefer.return_(), Some(Return::Minimal));
//! assert_eq!(prefer.get("return").unwrap().parameters[0].0, "foo");
//! ```

use alloc::string::String;
use alloc::vec::Vec;

use crate::field::{self, Cursor, InvalidField};

/// `respond-async` (RFC 7240 §4.1).
pub const RESPOND_ASYNC: &str = "respond-async";
/// `return` (RFC 7240 §4.2), with the value `minimal` or `representation`.
pub const RETURN: &str = "return";
/// `wait` (RFC 7240 §4.3), with a number of seconds.
pub const WAIT: &str = "wait";
/// `handling` (RFC 7240 §4.4), with the value `strict` or `lenient`.
pub const HANDLING: &str = "handling";

/// The most preferences [`Prefer::parse`] keeps; later ones are ignored,
/// as a server may ignore any preference.
pub const MAX_PREFERENCES: usize = 64;

/// The most parameters [`Preference::parse`] accepts on one preference; a
/// preference with more does not parse, so [`Prefer::parse`] skips it.
pub const MAX_PARAMETERS: usize = 64;

/// A name in lowercase and an optional value, without quotes: a
/// preference parameter or an applied preference. An empty value is
/// `None`.
pub type NameValue = (String, Option<Vec<u8>>);

/// One preference: a name, an optional value and parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preference {
    /// The name, in lowercase.
    pub name: String,
    /// The value, without quotes; `None` when absent or empty.
    pub value: Option<Vec<u8>>,
    /// The parameters: names in lowercase, values as for `value`, in
    /// order.
    pub parameters: Vec<NameValue>,
}

impl Preference {
    /// A preference without a value or parameters.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_ascii_lowercase(),
            value: None,
            parameters: Vec::new(),
        }
    }

    /// A preference with a value.
    pub fn with_value(name: &str, value: impl Into<Vec<u8>>) -> Self {
        let value = value.into();
        Self {
            value: (!value.is_empty()).then_some(value),
            ..Self::new(name)
        }
    }

    /// Parses one element of a `Prefer` list:
    /// `token [ BWS "=" BWS word ] *( OWS ";" [ OWS parameter ] )`, with
    /// at most [`MAX_PARAMETERS`] parameters.
    pub fn parse(element: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(element);
        let (name, value) = name_value(&mut cursor)?;
        let mut parameters = Vec::new();
        loop {
            cursor.skip_ows();
            if cursor.is_empty() {
                break;
            }
            if !cursor.eat(b';') {
                return Err(InvalidField);
            }
            cursor.skip_ows();
            if cursor.is_empty() || cursor.peek() == Some(b';') {
                continue;
            }
            if parameters.len() == MAX_PARAMETERS {
                return Err(InvalidField);
            }
            parameters.push(name_value(&mut cursor)?);
        }
        Ok(Self {
            name,
            value,
            parameters,
        })
    }

    /// The value as text, if any and UTF-8.
    pub fn value_str(&self) -> Option<&str> {
        self.value
            .as_deref()
            .and_then(|v| core::str::from_utf8(v).ok())
    }

    /// The value of the first parameter named `name`, compared without
    /// regard to case: `Some(None)` for a parameter without a value.
    pub fn parameter(&self, name: &str) -> Option<Option<&[u8]>> {
        self.parameters
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_deref())
    }

    /// Appends the preference to `out` as `name[=value][; param[=value]]`,
    /// with names in lowercase. Fails, leaving `out` unchanged, on a name
    /// that is not a token or a value a quoted string cannot carry.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<(), InvalidField> {
        let start = out.len();
        let result = write_name_value(&self.name, self.value.as_deref(), out).and_then(|()| {
            self.parameters.iter().try_for_each(|(name, value)| {
                out.extend_from_slice(b"; ");
                write_name_value(name, value.as_deref(), out)
            })
        });
        if result.is_err() {
            out.truncate(start);
        }
        result
    }
}

/// The `return` preference (RFC 7240 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Return {
    /// `return=minimal`: a minimal response.
    Minimal,
    /// `return=representation`: the current representation of the
    /// resource in the response.
    Representation,
}

impl Return {
    /// The preference value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Representation => "representation",
        }
    }
}

/// The `handling` preference (RFC 7240 §4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handling {
    /// `handling=strict`: refuse requests with invalid or unsupported
    /// parts.
    Strict,
    /// `handling=lenient`: process what can be processed.
    Lenient,
}

/// The preferences of a request: the `Prefer` field (RFC 7240 §2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prefer(pub Vec<Preference>);

impl Prefer {
    /// Reads the `Prefer` field lines of a request, in order. List
    /// elements that do not parse are skipped, a preference named again
    /// is ignored (§2), and only the first [`MAX_PREFERENCES`] are kept.
    pub fn parse<'a>(lines: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut preferences: Vec<Preference> = Vec::new();
        for line in lines {
            for element in field::list(line) {
                if preferences.len() == MAX_PREFERENCES {
                    return Self(preferences);
                }
                let Ok(preference) = Preference::parse(element) else {
                    continue;
                };
                if !preferences.iter().any(|p| p.name == preference.name) {
                    preferences.push(preference);
                }
            }
        }
        Self(preferences)
    }

    /// The preference named `name`, compared without regard to case.
    pub fn get(&self, name: &str) -> Option<&Preference> {
        self.0.iter().find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// Whether the preference `name` is stated.
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// `return`, if stated with a known value.
    pub fn return_(&self) -> Option<Return> {
        match self.get(RETURN)?.value.as_deref()? {
            b"minimal" => Some(Return::Minimal),
            b"representation" => Some(Return::Representation),
            _ => None,
        }
    }

    /// Whether `respond-async` is stated.
    pub fn respond_async(&self) -> bool {
        self.has(RESPOND_ASYNC)
    }

    /// `wait`, in seconds, if stated with a valid number; a number too
    /// large for `u64` is `u64::MAX`.
    pub fn wait(&self) -> Option<u64> {
        let value = self.get(WAIT)?.value.as_deref()?;
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(value.iter().fold(0u64, |n, d| {
            n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
        }))
    }

    /// `handling`, if stated with a known value.
    pub fn handling(&self) -> Option<Handling> {
        match self.get(HANDLING)?.value.as_deref()? {
            b"strict" => Some(Handling::Strict),
            b"lenient" => Some(Handling::Lenient),
            _ => None,
        }
    }

    /// The field value, preferences separated by commas. Fails on an
    /// empty list, which the field cannot carry (`1#preference`).
    pub fn to_value(&self) -> Result<Vec<u8>, InvalidField> {
        if self.0.is_empty() {
            return Err(InvalidField);
        }
        let mut out = Vec::new();
        for (i, preference) in self.0.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            preference.write_to(&mut out)?;
        }
        Ok(out)
    }
}

/// Parses `Preference-Applied` field lines (RFC 7240 §3): preferences
/// without parameters, as `(name, value)`. Fails on an element that does
/// not parse or has parameters.
pub fn parse_applied<'a>(
    lines: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<NameValue>, InvalidField> {
    let mut applied = Vec::new();
    for line in lines {
        for element in field::list(line) {
            let mut cursor = Cursor::new(element);
            applied.push(name_value(&mut cursor)?);
            cursor.skip_ows();
            if !cursor.is_empty() {
                return Err(InvalidField);
            }
        }
    }
    Ok(applied)
}

/// The `Preference-Applied` value for `applied`, such as
/// `return=minimal` from `[("return", Some("minimal"))]`. Fails on an
/// empty list, which the field cannot carry (`1#applied-pref`).
pub fn applied_value(applied: &[(&str, Option<&str>)]) -> Result<Vec<u8>, InvalidField> {
    if applied.is_empty() {
        return Err(InvalidField);
    }
    let mut out = Vec::new();
    for (i, (name, value)) in applied.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        write_name_value(name, value.map(str::as_bytes), &mut out)?;
    }
    Ok(out)
}

/// `token [ BWS "=" BWS word ]`, with the name in lowercase and an empty
/// value as none.
fn name_value(cursor: &mut Cursor<'_>) -> Result<NameValue, InvalidField> {
    let name = cursor.token().ok_or(InvalidField)?.to_ascii_lowercase();
    // Whitespace without `=` after it is consumed too: every caller
    // skips whitespace next.
    cursor.skip_ows();
    if !cursor.eat(b'=') {
        return Ok((name, None));
    }
    cursor.skip_ows();
    let value = cursor.token_or_quoted()?.ok_or(InvalidField)?;
    let value = (!value.is_empty()).then(|| value.into_owned());
    Ok((name, value))
}

fn write_name_value(
    name: &str,
    value: Option<&[u8]>,
    out: &mut Vec<u8>,
) -> Result<(), InvalidField> {
    if !crate::token::is_token(name.as_bytes()) {
        return Err(InvalidField);
    }
    let start = out.len();
    // Names compare without regard to case; lowercase keeps a round
    // trip through `Preference::parse` equal.
    out.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        out.push(b'=');
        if let Err(error) = field::write_token_or_quoted(value, out) {
            out.truncate(start);
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
