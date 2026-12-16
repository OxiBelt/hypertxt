//! JSON (RFC 8259) for the JSON-based formats of the header-field modules:
//! problem details (RFC 9457) and link sets (RFC 9264).
//!
//! ```
//! use whitetext_core::json::Value;
//!
//! let v = Value::parse(br#"{"status": 404, "title": "Not Found"}"#)?;
//! let obj = v.as_object().unwrap();
//! assert_eq!(obj.get("status").and_then(Value::as_u64), Some(404));
//! assert_eq!(obj.get("title").and_then(Value::as_str), Some("Not Found"));
//! assert_eq!(v.to_json(), r#"{"status":404,"title":"Not Found"}"#);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! Parsing is strict RFC 8259 with the I-JSON rules of RFC 7493 §2.1 and
//! §2.3: the text must be UTF-8 (a leading byte order mark is ignored,
//! RFC 8259 §8.1), strings and names must not contain surrogates or
//! noncharacters, written or escaped, and names in an object must be
//! unique. Nesting is limited to [`MAX_DEPTH`] levels, so the parser's
//! stack use is bounded. Time is O(n log n) in the number of object
//! members. The parsed value takes at most about 40 times the input's size
//! in memory (many tiny objects or numbers are the worst case), so the
//! caller's body size limit bounds the cost (RFC 8259 §9) and should allow
//! for that factor.
//!
//! Numbers keep their text ([`Number`]), so no precision is lost; they are
//! converted when read. Serialization is compact and keeps member order.
//! A value built in code may nest deeper than [`MAX_DEPTH`]; serializing,
//! comparing or dropping it recurses, so very deep values (tens of
//! thousands of levels) can overflow the stack, and their text does not
//! parse back.

mod parse;
mod write;

#[cfg(test)]
mod tests;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use parse::ParseError;
#[cfg_attr(not(feature = "linkset"), allow(unused_imports))]
pub(crate) use parse::is_noncharacter;

/// The deepest nesting of arrays and objects that [`Value::parse`]
/// accepts.
pub const MAX_DEPTH: usize = 128;

/// A JSON value (RFC 8259 §3).
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object.
    Object(Object),
}

impl Value {
    /// Parses a JSON text (RFC 8259 §2), as described in the
    /// [module docs](self).
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        parse::parse(input)
    }

    /// The compact JSON text of the value.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        write::value(&mut out, self);
        out
    }

    /// The value if it is a boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The value if it is a number.
    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }

    /// The value if it is a number that is an integer in the `i64` range.
    pub fn as_i64(&self) -> Option<i64> {
        self.as_number().and_then(Number::as_i64)
    }

    /// The value if it is a number that is an integer in the `u64` range.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_number().and_then(Number::as_u64)
    }

    /// The value if it is a number, as the nearest `f64`.
    pub fn as_f64(&self) -> Option<f64> {
        self.as_number().map(Number::as_f64)
    }

    /// The value if it is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// The value if it is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The value if it is an object.
    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Whether the value is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_json())
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<Number> for Value {
    fn from(n: Number) -> Self {
        Self::Number(n)
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Self::Number(Number::from(n))
    }
}

impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Self::Number(Number::from(n))
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::String(s.into())
    }
}

impl From<Vec<Value>> for Value {
    fn from(a: Vec<Value>) -> Self {
        Self::Array(a)
    }
}

impl From<Object> for Value {
    fn from(o: Object) -> Self {
        Self::Object(o)
    }
}

/// A JSON number, kept as its text (RFC 8259 §6).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Number(Box<str>);

impl Number {
    /// The number closest to `f`, written with the fewest digits that
    /// read back as `f`, or `None` for an infinity or NaN, which JSON
    /// cannot represent (§6). As in JavaScript, magnitudes below 1e-7 or
    /// from 1e21 use an exponent; `-0` is written `0`.
    pub fn from_f64(f: f64) -> Option<Self> {
        if !f.is_finite() {
            return None;
        }
        if f == 0.0 {
            return Some(Self("0".into()));
        }
        let magnitude = f.abs();
        let s = if (1e-7..1e21).contains(&magnitude) {
            alloc::format!("{f}")
        } else {
            alloc::format!("{f:e}")
        };
        Some(Self(s.into()))
    }

    /// The number's text, such as `1.5e3`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The number if it is written as an integer in the `i64` range.
    pub fn as_i64(&self) -> Option<i64> {
        self.0.parse().ok()
    }

    /// The number if it is written as an integer in the `u64` range.
    pub fn as_u64(&self) -> Option<u64> {
        self.0.parse().ok()
    }

    /// The nearest `f64`; large magnitudes become infinities.
    pub fn as_f64(&self) -> f64 {
        self.0.parse().unwrap_or(f64::NAN)
    }
}

impl From<i64> for Number {
    fn from(n: i64) -> Self {
        Self(alloc::format!("{n}").into())
    }
}

impl From<u64> for Number {
    fn from(n: u64) -> Self {
        Self(alloc::format!("{n}").into())
    }
}

impl From<u32> for Number {
    fn from(n: u32) -> Self {
        Self(alloc::format!("{n}").into())
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A JSON object: members in order, with unique names (RFC 7493 §2.3).
/// Lookups take O(log n); small objects are searched linearly.
#[derive(Clone, Debug, Default)]
pub struct Object {
    members: Vec<(String, Value)>,
    /// Positions by name, built once the object reaches [`INDEX_FROM`]
    /// members, so that small objects allocate no tree. Boxed to keep
    /// [`Value`] at 32 bytes, which bounds memory use on many small values.
    #[allow(clippy::box_collection)]
    index: Option<Box<BTreeMap<String, usize>>>,
}

/// The member count from which an [`Object`] keeps an index.
const INDEX_FROM: usize = 8;

impl Object {
    /// An empty object.
    pub const fn new() -> Self {
        Self {
            members: Vec::new(),
            index: None,
        }
    }

    /// The number of members.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether the object has no members.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    fn position(&self, name: &str) -> Option<usize> {
        match &self.index {
            Some(index) => index.get(name).copied(),
            None => self.members.iter().position(|(k, _)| k == name),
        }
    }

    /// The value of the member `name`.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.position(name).map(|i| &self.members[i].1)
    }

    /// The value of the member `name`, to change it.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Value> {
        self.position(name).map(|i| &mut self.members[i].1)
    }

    /// Whether the object has a member `name`.
    pub fn contains_key(&self, name: &str) -> bool {
        self.position(name).is_some()
    }

    /// Appends a member whose name is known to be new.
    fn push_new(&mut self, name: String, value: Value) {
        if self.index.is_none() && self.members.len() >= INDEX_FROM {
            let index = self.members.iter().enumerate();
            self.index = Some(Box::new(index.map(|(i, (k, _))| (k.clone(), i)).collect()));
        }
        if let Some(index) = &mut self.index {
            index.insert(name.clone(), self.members.len());
        }
        self.members.push((name, value));
    }

    /// Sets the member `name`, in place if it exists (returning its old
    /// value) or last otherwise.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<Value>) -> Option<Value> {
        let name = name.into();
        let value = value.into();
        if let Some(i) = self.position(&name) {
            return Some(core::mem::replace(&mut self.members[i].1, value));
        }
        self.push_new(name, value);
        None
    }

    /// Adds a member the caller knows is new; returns `false` if the name
    /// exists, leaving the object unchanged.
    pub(crate) fn try_push(&mut self, name: String, value: Value) -> bool {
        if self.position(&name).is_some() {
            return false;
        }
        self.push_new(name, value);
        true
    }

    /// Removes the member `name` and returns its value. This takes O(n).
    pub fn remove(&mut self, name: &str) -> Option<Value> {
        let i = self.position(name)?;
        let (_, value) = self.members.remove(i);
        if let Some(index) = &mut self.index {
            index.remove(name);
            for slot in index.values_mut() {
                if *slot > i {
                    *slot -= 1;
                }
            }
        }
        Some(value)
    }

    /// The members, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &Value)> {
        self.members.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// Objects are equal when they have the same members in the same order.
impl PartialEq for Object {
    fn eq(&self, other: &Self) -> bool {
        self.members == other.members
    }
}

impl<K: Into<String>, V: Into<Value>> FromIterator<(K, V)> for Object {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut o = Self::new();
        for (k, v) in iter {
            o.insert(k, v);
        }
        o
    }
}
