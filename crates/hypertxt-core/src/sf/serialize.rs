//! Serializing Structured Fields (RFC 9651 §4.1).

use alloc::string::String;
use core::fmt::{self, Write};

use super::{
    BareItem, Decimal, Dictionary, InnerList, Item, List, ListEntry, MAX_INTEGER, Parameters,
};
use crate::encoding::BASE64;
use crate::header::HeaderValue;

/// A structure that RFC 9651 §4.1 cannot serialize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerializeError(&'static str);

impl SerializeError {
    /// What was wrong, in a few words.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for SerializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot serialize structured field: {}", self.0)
    }
}

impl core::error::Error for SerializeError {}

/// The field value of a serialized structure. The serializers emit printable
/// ASCII only, which is always a valid field value.
fn header_value(s: String) -> Result<HeaderValue, SerializeError> {
    HeaderValue::from_vec(s.into_bytes()).map_err(|_| SerializeError("not a field value"))
}

impl Item {
    /// Serializes the Item (RFC 9651 §4.1.3).
    pub fn serialize(&self) -> Result<String, SerializeError> {
        let mut out = String::new();
        item(&mut out, self)?;
        Ok(out)
    }

    /// Serializes the Item as a field value.
    pub fn to_header_value(&self) -> Result<HeaderValue, SerializeError> {
        header_value(self.serialize()?)
    }
}

impl List {
    /// Serializes the List (RFC 9651 §4.1.1). An empty List serializes to
    /// an empty string, which stands for an omitted field.
    pub fn serialize(&self) -> Result<String, SerializeError> {
        let mut out = String::new();
        for (i, member) in self.0.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            entry(&mut out, member)?;
        }
        Ok(out)
    }

    /// Serializes the List as a field value. An empty List fails: RFC 9651
    /// §4.1 omits the field instead.
    pub fn to_header_value(&self) -> Result<HeaderValue, SerializeError> {
        if self.is_empty() {
            return Err(SerializeError("empty list: omit the field"));
        }
        header_value(self.serialize()?)
    }
}

impl Dictionary {
    /// Serializes the Dictionary (RFC 9651 §4.1.2). An empty Dictionary
    /// serializes to an empty string, which stands for an omitted field.
    pub fn serialize(&self) -> Result<String, SerializeError> {
        let mut out = String::new();
        for (i, (key, member)) in self.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(key.as_str());
            match member {
                ListEntry::Item(Item {
                    bare_item: BareItem::Boolean(true),
                    params,
                }) => parameters(&mut out, params)?,
                _ => {
                    out.push('=');
                    entry(&mut out, member)?;
                }
            }
        }
        Ok(out)
    }

    /// Serializes the Dictionary as a field value. An empty Dictionary
    /// fails: RFC 9651 §4.1 omits the field instead.
    pub fn to_header_value(&self) -> Result<HeaderValue, SerializeError> {
        if self.is_empty() {
            return Err(SerializeError("empty dictionary: omit the field"));
        }
        header_value(self.serialize()?)
    }
}

/// Serializing an Item or an Inner List.
pub(super) fn entry(out: &mut String, member: &ListEntry) -> Result<(), SerializeError> {
    match member {
        ListEntry::Item(i) => item(out, i),
        ListEntry::InnerList(list) => inner_list(out, list),
    }
}

/// Serializing an Inner List (§4.1.1.1).
pub(super) fn inner_list(out: &mut String, list: &InnerList) -> Result<(), SerializeError> {
    out.push('(');
    for (i, member) in list.items.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        item(out, member)?;
    }
    out.push(')');
    parameters(out, &list.params)
}

/// Serializing Parameters (§4.1.1.2); keys are valid by construction.
pub(super) fn parameters(out: &mut String, params: &Parameters) -> Result<(), SerializeError> {
    for (key, value) in params.iter() {
        out.push(';');
        out.push_str(key.as_str());
        if *value != BareItem::Boolean(true) {
            out.push('=');
            bare_item(out, value)?;
        }
    }
    Ok(())
}

/// Serializing an Item (§4.1.3).
fn item(out: &mut String, item: &Item) -> Result<(), SerializeError> {
    bare_item(out, &item.bare_item)?;
    parameters(out, &item.params)
}

/// Serializing a Bare Item (§4.1.3.1).
pub(super) fn bare_item(out: &mut String, item: &BareItem) -> Result<(), SerializeError> {
    match item {
        BareItem::Integer(n) => integer(out, *n)?,
        BareItem::Decimal(d) => decimal(out, *d),
        BareItem::String(s) => string(out, s)?,
        BareItem::Token(t) => out.push_str(t.as_str()),
        BareItem::ByteSequence(b) => {
            out.push(':');
            BASE64.encode_to(b, out);
            out.push(':');
        }
        BareItem::Boolean(b) => out.push_str(if *b { "?1" } else { "?0" }),
        BareItem::Date(d) => {
            out.push('@');
            integer(out, *d)?;
        }
        BareItem::DisplayString(s) => display_string(out, s),
    }
    Ok(())
}

/// Serializing an Integer (§4.1.4).
fn integer(out: &mut String, n: i64) -> Result<(), SerializeError> {
    if n.unsigned_abs() > MAX_INTEGER as u64 {
        return Err(SerializeError("integer out of range"));
    }
    // Writing to a String cannot fail.
    let _ = write!(out, "{n}");
    Ok(())
}

/// Serializing a Decimal (§4.1.5); a `Decimal` is in range and has three
/// fractional digits at most by construction.
pub(super) fn decimal(out: &mut String, d: Decimal) {
    let t = d.thousandths();
    if t < 0 {
        out.push('-');
    }
    let magnitude = t.unsigned_abs();
    let _ = write!(out, "{}.", magnitude / 1000);
    let mut fraction = magnitude % 1000;
    if fraction == 0 {
        out.push('0');
        return;
    }
    let mut digits = 3;
    while fraction.is_multiple_of(10) {
        fraction /= 10;
        digits -= 1;
    }
    let _ = write!(out, "{fraction:0digits$}");
}

/// Serializing a String (§4.1.6).
fn string(out: &mut String, s: &str) -> Result<(), SerializeError> {
    if !s.bytes().all(|b| matches!(b, 0x20..=0x7e)) {
        return Err(SerializeError(
            "string holds a character outside VCHAR and SP",
        ));
    }
    out.push('"');
    for c in s.chars() {
        if matches!(c, '\\' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(())
}

/// Serializing a Display String (§4.1.11).
fn display_string(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("%\"");
    for b in s.bytes() {
        if matches!(b, b'%' | b'"' | 0x00..=0x1f | 0x7f..=0xff) {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        } else {
            out.push(char::from(b));
        }
    }
    out.push('"');
}
