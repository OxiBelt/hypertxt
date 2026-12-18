//! The vCard data format (RFC 6350 for vCard 4.0, RFC 2426 for vCard
//! 3.0), without I/O.
//!
//! This module (feature `vcard`) reads and writes vCards as lists of
//! [`Property`]s, as CardDAV (RFC 6352) stores and filters them. Both
//! versions share the content line syntax of iCalendar, with a group
//! before the name (`item1.EMAIL`, RFC 6350 §3.3, RFC 2426 §4), so parsing
//! checks that syntax, unfolds lines (also folds inside UTF-8 sequences,
//! and bare LF line breaks that many producers write), decodes parameter
//! values (with the `^` escapes of RFC 6868 in vCard 4.0 only: RFC 6868
//! updates RFC 6350, not RFC 2426, so the parameter values of other
//! versions are kept as written) and matches `BEGIN:VCARD` with
//! `END:VCARD`. It keeps property values as written; the accessors
//! of [`Property`] decode them on demand: [`text`](Property::text),
//! [`list`](Property::list) and [`structured`](Property::structured) for
//! the compound values of `N` and `ADR` (RFC 6350 §3.4). Names of
//! properties and parameters are case-insensitive and kept in upper case;
//! groups are kept as written and compared without regard to case.
//!
//! A vCard must hold exactly one `VERSION` property without a group,
//! with a value; a grouped property such as `item1.VERSION` is not it.
//! Parsing accepts any value, but only versions 3.0 and 4.0 are
//! interpreted ([`Version`]): the parameter values of another version
//! are kept as written, its grammar is not otherwise followed, and
//! CardDAV refuses to store it (`carddav::validate_object`, feature
//! `carddav`). Parsing does not check which other properties a
//! vCard must or may have, nor that `VERSION` comes first as vCard 4.0
//! asks. Writing produces CRLF line breaks and folds lines at 75 octets,
//! never inside a UTF-8 sequence ([`VCard::write`]).
//!
//! vCards do not nest. vCard 3.0 carries the vCard of an `AGENT` as an
//! escaped text value (RFC 2426 §2.4.2, §3.5.4), which stays the value of
//! its property; a `BEGIN:VCARD` inside a vCard, as vCard 2.1 wrote
//! agents, is refused ([`ParseErrorKind::Structure`]), as is any other
//! `BEGIN`. vCard 2.1, whose grammar differs (parameters without names,
//! quoted-printable values), is not interpreted: such a vCard parses only
//! where its lines follow the content line syntax of vCard 3.0, and its
//! values are kept as written.
//!
//! The parser treats its input as untrusted: it does not recurse, and
//! [`Limits`] bound the lines and the parameters (vCard parsing does not
//! use [`Limits::max_depth`]). The caller bounds the input length.
//! [`Limits`] count lines, parameters and values, not bytes: a line may
//! hold up to [`Limits::max_parameters`] times
//! [`Limits::max_parameter_values`] values, and a value of a few bytes
//! of input, even an empty one, takes tens of bytes once parsed. A
//! server bounds the body it parses, as the `CARDDAV:max-resource-size`
//! of an address book does (RFC 6352 §6.2.3).

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use crate::content_line::{
    Limits, Parameter, ParseError, ParseErrorKind, escape_text, split_list, unescape_text,
};
use crate::content_line::{decode_caret, is_name, parse_line, split_unescaped, unfold, write_line};

/// The media type of vCards (RFC 6350 §10.1), for both vCard 3.0 and 4.0.
pub const MEDIA_TYPE: &str = "text/vcard";

/// A version of vCard, the value of the `VERSION` property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Version {
    /// vCard 3.0 (RFC 2426), `3.0`.
    V3,
    /// vCard 4.0 (RFC 6350), `4.0`.
    V4,
}

impl Version {
    /// The version a `VERSION` value names, without the whitespace around
    /// it; `None` for another one, such as `2.1`.
    pub fn from_value(value: &str) -> Option<Self> {
        match value.trim_matches([' ', '\t']) {
            "3.0" => Some(Self::V3),
            "4.0" => Some(Self::V4),
            _ => None,
        }
    }

    /// The value of the `VERSION` property, such as `4.0`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V3 => "3.0",
            Self::V4 => "4.0",
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A property: a group, a name, parameters and a value as written (RFC
/// 6350 §3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Property {
    /// The group, as written, such as `item1` in `item1.EMAIL`.
    pub group: Option<String>,
    /// The name, in upper case.
    pub name: String,
    /// The parameters, in order.
    pub parameters: Vec<Parameter>,
    /// The value, as written: escapes of text values are not decoded. A
    /// parsed value holds no control character other than tab; writing
    /// escapes line breaks and leaves out other control characters
    /// ([`VCard::write`]).
    pub value: String,
}

impl Property {
    /// A property without group or parameters. `name` is put in upper
    /// case.
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            group: None,
            name: name.to_ascii_uppercase(),
            parameters: Vec::new(),
            value: value.into(),
        }
    }

    /// A text property holding `text`, escaped.
    pub fn text_property(name: &str, text: &str) -> Self {
        Self::new(name, escape_text(text))
    }

    /// Puts the property in `group`.
    pub fn with_group(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }

    /// Adds a parameter.
    pub fn with_parameter(mut self, parameter: Parameter) -> Self {
        self.parameters.push(parameter);
        self
    }

    /// Whether the property is named `name`, compared without regard to
    /// case, as CardDAV matches names (RFC 6352 §10.4.2, §10.5.1): a name
    /// without a group, such as `TEL`, matches the property in any group
    /// or none; a name with one, such as `X-ABC.TEL`, matches only the
    /// property of that group.
    pub fn is_named(&self, name: &str) -> bool {
        match name.split_once('.') {
            Some((group, name)) => self.is_named_in(Some(group), name),
            None => self.is_named_in(None, name),
        }
    }

    /// Whether the property is named `name` in `group`, or with any group
    /// or none when `group` is `None`, as [`is_named`](Self::is_named)
    /// compares names.
    pub(crate) fn is_named_in(&self, group: Option<&str>, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
            && group.is_none_or(|group| {
                self.group
                    .as_deref()
                    .is_some_and(|g| g.eq_ignore_ascii_case(group))
            })
    }

    /// The first parameter named `name` (compared without regard to case).
    pub fn parameter(&self, name: &str) -> Option<&Parameter> {
        self.parameters
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The first value of the parameter named `name`.
    pub fn parameter_value(&self, name: &str) -> Option<&str> {
        self.parameter(name).map(Parameter::value)
    }

    /// Whether a `TYPE` parameter lists `kind`, such as `work` or `PREF`,
    /// compared without regard to ASCII case. Values are also split at
    /// commas, for the quoted lists of RFC 6350 (`TYPE="work,voice"`),
    /// and every `TYPE` parameter counts, as vCard 3.0 may repeat it.
    pub fn has_type(&self, kind: &str) -> bool {
        self.parameters
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case("TYPE"))
            .flat_map(|p| &p.values)
            .flat_map(|v| v.split(','))
            .any(|v| v.trim_matches([' ', '\t']).eq_ignore_ascii_case(kind))
    }

    /// The value as text, unescaped.
    pub fn text(&self) -> String {
        unescape_text(&self.value)
    }

    /// The value as a list of texts separated by commas, such as
    /// `NICKNAME` and `CATEGORIES` hold, each unescaped.
    pub fn list(&self) -> Vec<String> {
        split_list(&self.value)
            .into_iter()
            .map(unescape_text)
            .collect()
    }

    /// The value as a compound value (RFC 6350 §3.4), such as `N` and
    /// `ADR` hold: its fields, separated by semicolons, each a list of
    /// texts separated by commas, unescaped. A field is never an empty
    /// list: an empty field holds one empty text.
    pub fn structured(&self) -> Vec<Vec<String>> {
        split_structured(&self.value)
            .into_iter()
            .map(|field| split_list(field).into_iter().map(unescape_text).collect())
            .collect()
    }
}

/// Splits a compound value at the semicolons that are not escaped (RFC
/// 6350 §3.4), without decoding the fields.
pub fn split_structured(value: &str) -> Vec<&str> {
    split_unescaped(value, ';')
}

/// Writes a compound value (RFC 6350 §3.4): the fields separated by
/// semicolons, the texts of a field by commas, each text escaped. It reads
/// back with [`Property::structured`].
pub fn structured_value(fields: &[&[&str]]) -> String {
    let mut out = String::new();
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            out.push(';');
        }
        for (j, text) in field.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str(&escape_text(text));
        }
    }
    out
}

/// A vCard: its properties, in order, `VERSION` among them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VCard {
    /// The properties, in order.
    pub properties: Vec<Property>,
}

impl VCard {
    /// A vCard holding only the `VERSION` property of `version`.
    pub fn new(version: Version) -> Self {
        Self {
            properties: alloc::vec![Property::new("VERSION", version.as_str())],
        }
    }

    /// Parses a stream that holds exactly one vCard, as an address object
    /// resource of CardDAV does (RFC 6352 §5.1).
    pub fn parse(input: &[u8], limits: &Limits) -> Result<Self, ParseError> {
        let mut all = Self::parse_all(input, limits)?;
        if all.len() != 1 {
            return Err(ParseError::new(ParseErrorKind::Structure, 0));
        }
        Ok(all.remove(0))
    }

    /// Parses a stream of one vCard or more and nothing outside them (the
    /// `vcard-entity` of RFC 6350 §3.3). Each must hold one `VERSION`
    /// property without a group, with a value. A group before `BEGIN` or
    /// `END`, which RFC 2426 allows, is ignored. The RFC 6868 escapes of
    /// parameter values are decoded in vCard 4.0 only, once the whole
    /// vCard is read, since vCard 3.0 does not require `VERSION` to come
    /// first.
    pub fn parse_all(input: &[u8], limits: &Limits) -> Result<Vec<Self>, ParseError> {
        let lines = unfold(input, limits.max_lines)?;
        let mut done: Vec<Self> = Vec::new();
        let mut current: Option<Self> = None;
        for (index, bytes) in lines.iter().enumerate() {
            let number = index + 1;
            let line = parse_line(bytes, number, true, false, limits)?;
            let err = |kind| ParseError::new(kind, number);
            match line.name.as_str() {
                "BEGIN" | "END" => {
                    if !line.parameters.is_empty() || !is_name(&line.value) {
                        return Err(err(ParseErrorKind::Syntax));
                    }
                    let is_vcard = line.value.eq_ignore_ascii_case("VCARD");
                    if line.name == "BEGIN" {
                        // vCards do not nest, and hold no other object.
                        if current.is_some() || !is_vcard {
                            return Err(err(ParseErrorKind::Structure));
                        }
                        current = Some(Self::default());
                        continue;
                    }
                    let card = current.take().ok_or(err(ParseErrorKind::Unbalanced))?;
                    if !is_vcard {
                        return Err(err(ParseErrorKind::Unbalanced));
                    }
                    if !has_one_version(&card) {
                        return Err(err(ParseErrorKind::Structure));
                    }
                    let mut card = card;
                    if card.version() == Some(Version::V4) {
                        decode_carets(&mut card);
                    }
                    done.push(card);
                }
                _ => {
                    let card = current.as_mut().ok_or(err(ParseErrorKind::Structure))?;
                    card.properties.push(Property {
                        group: line.group,
                        name: line.name,
                        parameters: line.parameters,
                        value: line.value,
                    });
                }
            }
        }
        if current.is_some() {
            return Err(ParseError::new(ParseErrorKind::Unbalanced, lines.len()));
        }
        if done.is_empty() {
            return Err(ParseError::new(ParseErrorKind::Structure, 0));
        }
        Ok(done)
    }

    /// Writes the vCard, names in upper case. Fails on a group, a property
    /// name or a parameter name that is not a name of RFC 6350 (`ALPHA`,
    /// `DIGIT` and `-`), or a property named `BEGIN` or `END`; those of a
    /// parsed vCard never are. It does not check that the vCard has a
    /// `VERSION`.
    ///
    /// No content line can hold a line break or another control character
    /// but tab, so values that hold them are changed, never written as
    /// they are: a line break of a value (CRLF, LF or CR) is written as
    /// the text escape `\n` (RFC 6350 §3.4, RFC 2426 §4), which is what
    /// it means in a text value and which a value of another type cannot
    /// carry anyway, and other control characters are left out. Parameter
    /// values of vCard 4.0 are written with the escapes of RFC 6868 for
    /// carets, line breaks and double quotes; vCard 3.0 and the other
    /// versions have none, so carets are written as they are and line
    /// breaks and double quotes are left out. Other control characters of
    /// parameter values are left out. A parsed vCard holds none of these,
    /// so it is written back without change.
    pub fn to_text(&self) -> Result<String, InvalidName> {
        let mut out = String::new();
        self.write(&mut out)?;
        Ok(out)
    }

    /// Appends the vCard to `out`, as [`to_text`](Self::to_text). On
    /// failure, `out` holds the lines written before the invalid name.
    pub fn write(&self, out: &mut String) -> Result<(), InvalidName> {
        let carets = self.version() == Some(Version::V4);
        write_line(None, "BEGIN", &[], "VCARD", carets, out);
        for property in &self.properties {
            let named = |name: &str| is_name(name).then_some(()).ok_or(InvalidName);
            named(&property.name)?;
            if let Some(group) = &property.group {
                named(group)?;
            }
            if property.name.eq_ignore_ascii_case("BEGIN")
                || property.name.eq_ignore_ascii_case("END")
            {
                return Err(InvalidName);
            }
            for parameter in &property.parameters {
                named(&parameter.name)?;
            }
            write_line(
                property.group.as_deref(),
                &property.name,
                &property.parameters,
                &escape_breaks(&property.value),
                carets,
                out,
            );
        }
        write_line(None, "END", &[], "VCARD", carets, out);
        Ok(())
    }

    /// The value of the first `VERSION` property without a group, if any.
    pub fn version_value(&self) -> Option<&str> {
        self.versions().next().map(|p| p.value.as_str())
    }

    /// The `VERSION` properties without a group; a parsed vCard has one.
    fn versions(&self) -> impl Iterator<Item = &Property> {
        self.properties
            .iter()
            .filter(|p| p.group.is_none() && p.name.eq_ignore_ascii_case("VERSION"))
    }

    /// The version of vCard of the first `VERSION` property without a
    /// group, if it names one that this module knows.
    pub fn version(&self) -> Option<Version> {
        self.version_value().and_then(Version::from_value)
    }

    /// The first property named `name`, as [`Property::is_named`]
    /// matches it.
    pub fn property(&self, name: &str) -> Option<&Property> {
        self.properties.iter().find(|p| p.is_named(name))
    }

    /// The properties named `name`, as [`Property::is_named`] matches
    /// them.
    pub fn properties_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Property> {
        self.properties.iter().filter(move |p| p.is_named(name))
    }

    /// Adds a property.
    pub fn with_property(mut self, property: Property) -> Self {
        self.properties.push(property);
        self
    }
}

/// Whether `card` has exactly one `VERSION` property without a group,
/// with a value.
fn has_one_version(card: &VCard) -> bool {
    let mut versions = card.versions();
    match (versions.next(), versions.next()) {
        (Some(version), None) => !version.value.is_empty(),
        _ => false,
    }
}

/// Decodes the RFC 6868 escapes of the parameter values of `card`.
fn decode_carets(card: &mut VCard) {
    for property in &mut card.properties {
        for parameter in &mut property.parameters {
            for value in &mut parameter.values {
                if value.contains('^') {
                    *value = decode_caret(value);
                }
            }
        }
    }
}

/// `value` with its line breaks (CRLF, LF or CR) written as `\n`.
fn escape_breaks(value: &str) -> Cow<'_, str> {
    if !value.contains(['\r', '\n']) {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len() + 1);
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' if chars.peek() == Some(&'\n') => {}
            '\r' | '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// A name that cannot be written: empty, with characters other than
/// letters, digits and `-`, or a property named `BEGIN` or `END`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidName;

impl fmt::Display for InvalidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid vCard name")
    }
}

impl core::error::Error for InvalidName {}

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod tests;
