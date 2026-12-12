//! Structured Field Values for HTTP (RFC 9651).
//!
//! A Structured Field is a field whose value is a [`List`], a
//! [`Dictionary`] or an [`Item`], made of a few typed bare items
//! ([`BareItem`]): Integers, Decimals, Strings, Tokens, Byte Sequences,
//! Booleans, Dates and Display Strings, each with [`Parameters`]. The
//! specification of each field says which of the three top-level types it
//! uses and what its members mean; this module parses and serializes the
//! generic syntax only.
//!
//! Parsing follows RFC 9651 §4.2 exactly: a value that does not parse is an
//! error, and §4.2 requires the caller to ignore the whole field (or treat
//! the message as malformed) then. A field sent as several field lines is
//! parsed as their comma-separated combination (RFC 9110 §5.3), which
//! [`List::parse_lines`] and [`Dictionary::parse_lines`] build:
//!
//! ```
//! use hypertxt_core::sf::{BareItem, Dictionary};
//!
//! let lines: [&[u8]; 2] = [b"u=2", b"i"];
//! let priority = Dictionary::parse_lines(lines)?;
//! assert_eq!(priority.get("u").and_then(|m| m.as_item()).map(|i| &i.bare_item),
//!            Some(&BareItem::Integer(2)));
//! assert_eq!(priority.serialize()?, "u=2, i");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! Serialization follows RFC 9651 §4.1 and is canonical: the same
//! structure always gives the same text, which is what RFC 9421 HTTP
//! Message Signatures relies on. A List or Dictionary without members
//! serializes to an empty string; RFC 9651 says the field is then omitted,
//! and [`List::to_header_value`] refuses it.
//!
//! The parsers do not recurse, allocate in proportion to their input and
//! take O(n log n) time in the number of Dictionary or parameter keys, so
//! the field size limits of the protocol layers bound their cost (RFC 9651
//! §6). They support at least the sizes RFC 9651 §3 requires. The map
//! methods of [`Parameters`] and [`Dictionary`] search linearly, which
//! suits the few members that fields have.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

mod base64;
mod parse;
mod serialize;
#[cfg(test)]
mod tests;

pub use parse::ParseError;
pub use serialize::SerializeError;

/// The largest magnitude of an Integer or Date (RFC 9651 §3.3.1): fifteen
/// decimal digits.
pub const MAX_INTEGER: i64 = 999_999_999_999_999;

/// The largest magnitude of a Decimal in thousandths (RFC 9651 §3.3.2):
/// twelve integer digits and three fractional digits.
pub const MAX_DECIMAL_THOUSANDTHS: i64 = 999_999_999_999_999;

/// A bare item (RFC 9651 §3.3): the value of an [`Item`] or of a
/// parameter, without parameters of its own.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BareItem {
    /// An Integer (§3.3.1), at most [`MAX_INTEGER`] in magnitude to be
    /// serialized.
    Integer(i64),
    /// A Decimal (§3.3.2).
    Decimal(Decimal),
    /// A String (§3.3.3) of printable ASCII characters and spaces.
    String(String),
    /// A Token (§3.3.4).
    Token(Token),
    /// A Byte Sequence (§3.3.5).
    ByteSequence(Vec<u8>),
    /// A Boolean (§3.3.6).
    Boolean(bool),
    /// A Date (§3.3.7): seconds since the Unix epoch, ignoring leap
    /// seconds, at most [`MAX_INTEGER`] in magnitude to be serialized.
    Date(i64),
    /// A Display String (§3.3.8): any Unicode text. RFC 9651 §6 asks
    /// applications to filter or escape it before displaying it.
    DisplayString(String),
}

impl BareItem {
    /// The Integer, if this is one.
    pub fn as_integer(&self) -> Option<i64> {
        match *self {
            Self::Integer(n) => Some(n),
            _ => None,
        }
    }

    /// The Decimal, if this is one.
    pub fn as_decimal(&self) -> Option<Decimal> {
        match *self {
            Self::Decimal(d) => Some(d),
            _ => None,
        }
    }

    /// The String, if this is one.
    pub fn as_string(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// The Token, if this is one.
    pub fn as_token(&self) -> Option<&Token> {
        match self {
            Self::Token(t) => Some(t),
            _ => None,
        }
    }

    /// The Byte Sequence, if this is one.
    pub fn as_byte_sequence(&self) -> Option<&[u8]> {
        match self {
            Self::ByteSequence(b) => Some(b),
            _ => None,
        }
    }

    /// The Boolean, if this is one.
    pub fn as_boolean(&self) -> Option<bool> {
        match *self {
            Self::Boolean(b) => Some(b),
            _ => None,
        }
    }

    /// The Date, if this is one.
    pub fn as_date(&self) -> Option<i64> {
        match *self {
            Self::Date(d) => Some(d),
            _ => None,
        }
    }

    /// The Display String, if this is one.
    pub fn as_display_string(&self) -> Option<&str> {
        match self {
            Self::DisplayString(s) => Some(s),
            _ => None,
        }
    }

    /// Serializes the bare item (RFC 9651 §4.1.3.1).
    pub fn serialize(&self) -> Result<String, SerializeError> {
        let mut out = String::new();
        serialize::bare_item(&mut out, self)?;
        Ok(out)
    }
}

impl From<i64> for BareItem {
    fn from(n: i64) -> Self {
        Self::Integer(n)
    }
}

impl From<bool> for BareItem {
    fn from(b: bool) -> Self {
        Self::Boolean(b)
    }
}

impl From<Decimal> for BareItem {
    fn from(d: Decimal) -> Self {
        Self::Decimal(d)
    }
}

impl From<Token> for BareItem {
    fn from(t: Token) -> Self {
        Self::Token(t)
    }
}

impl From<Vec<u8>> for BareItem {
    fn from(b: Vec<u8>) -> Self {
        Self::ByteSequence(b)
    }
}

/// A Decimal (RFC 9651 §3.3.2): a number with at most twelve integer and
/// three fractional digits, held exactly in thousandths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Decimal(i64);

impl Decimal {
    /// The Decimal `thousandths / 1000`, if it is in range
    /// ([`MAX_DECIMAL_THOUSANDTHS`]).
    pub const fn from_thousandths(thousandths: i64) -> Option<Self> {
        if thousandths.unsigned_abs() <= MAX_DECIMAL_THOUSANDTHS as u64 {
            Some(Self(thousandths))
        } else {
            None
        }
    }

    /// The Decimal `n`, if it is in range.
    pub const fn from_integer(n: i64) -> Option<Self> {
        match n.checked_mul(1000) {
            Some(t) => Self::from_thousandths(t),
            None => None,
        }
    }

    /// The value in thousandths.
    pub const fn thousandths(self) -> i64 {
        self.0
    }
}

impl fmt::Display for Decimal {
    /// Formats the Decimal as RFC 9651 §4.1.5 serializes it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        serialize::decimal(&mut out, *self);
        f.write_str(&out)
    }
}

/// Whether `b` may start a Token (RFC 9651 §3.3.4).
const fn is_token_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'*'
}

/// Whether `b` may continue a Token: `tchar`, `:` or `/`.
const fn is_token_char(b: u8) -> bool {
    crate::token::is_tchar(b) || b == b':' || b == b'/'
}

/// Whether `b` may start a Key (RFC 9651 §3.1.2).
const fn is_key_start(b: u8) -> bool {
    b.is_ascii_lowercase() || b == b'*'
}

/// Whether `b` may continue a Key.
const fn is_key_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*')
}

/// A Token (RFC 9651 §3.3.4): an `ALPHA` or `*`, then `tchar`, `:` or `/`.
/// Tokens are case-sensitive.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token(String);

impl Token {
    /// The Token `s`, if it has Token syntax.
    pub fn new(s: impl Into<String>) -> Result<Self, InvalidName> {
        let s = s.into();
        match s.as_bytes().split_first() {
            Some((&first, rest))
                if is_token_start(first) && rest.iter().all(|&b| is_token_char(b)) =>
            {
                Ok(Self(s))
            }
            _ => Err(InvalidName("token")),
        }
    }

    /// The Token as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Token {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for Token {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Token {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A Dictionary or parameter key (RFC 9651 §3.1.2): a lowercase letter or
/// `*`, then lowercase letters, digits, `_`, `-`, `.` or `*`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(String);

impl Key {
    /// The Key `s`, if it has Key syntax.
    pub fn new(s: impl Into<String>) -> Result<Self, InvalidName> {
        let s = s.into();
        match s.as_bytes().split_first() {
            Some((&first, rest)) if is_key_start(first) && rest.iter().all(|&b| is_key_char(b)) => {
                Ok(Self(s))
            }
            _ => Err(InvalidName("key")),
        }
    }

    /// The Key as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Key {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for Key {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Key {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The error of [`Token::new`] and [`Key::new`]: the text does not have
/// the syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidName(&'static str);

impl fmt::Display for InvalidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid structured field {}", self.0)
    }
}

impl core::error::Error for InvalidName {}

/// An ordered map of keys to values in which keys are unique, the shape of
/// [`Parameters`] and [`Dictionary`] (RFC 9651 §3.1.2, §3.2).
macro_rules! ordered_map {
    ($(#[$doc:meta])* $name:ident, $value:ty) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
        pub struct $name(Vec<(Key, $value)>);

        impl $name {
            /// An empty map.
            pub const fn new() -> Self {
                Self(Vec::new())
            }

            /// The number of members.
            pub fn len(&self) -> usize {
                self.0.len()
            }

            /// Whether there are no members.
            pub fn is_empty(&self) -> bool {
                self.0.is_empty()
            }

            /// The value of `key`.
            pub fn get(&self, key: &str) -> Option<&$value> {
                self.0.iter().find(|(k, _)| k.0 == key).map(|(_, v)| v)
            }

            /// The value of `key`, to modify.
            pub fn get_mut(&mut self, key: &str) -> Option<&mut $value> {
                self.0.iter_mut().find(|(k, _)| k.0 == key).map(|(_, v)| v)
            }

            /// The member at `index`, in order.
            pub fn get_index(&self, index: usize) -> Option<(&Key, &$value)> {
                self.0.get(index).map(|(k, v)| (k, v))
            }

            /// Whether `key` is present.
            pub fn contains_key(&self, key: &str) -> bool {
                self.get(key).is_some()
            }

            /// Sets `key` to `value`. An existing member keeps its position
            /// and its previous value is returned; a new one is appended
            /// (RFC 9651 §4.2.2, §4.2.3.2).
            pub fn insert(&mut self, key: Key, value: impl Into<$value>) -> Option<$value> {
                let value = value.into();
                match self.0.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, v)) => Some(core::mem::replace(v, value)),
                    None => {
                        self.0.push((key, value));
                        None
                    }
                }
            }

            /// Removes `key`, returning its value.
            pub fn remove(&mut self, key: &str) -> Option<$value> {
                let index = self.0.iter().position(|(k, _)| k.0 == key)?;
                Some(self.0.remove(index).1)
            }

            /// The members, in order.
            pub fn iter(&self) -> impl ExactSizeIterator<Item = (&Key, &$value)> {
                self.0.iter().map(|(k, v)| (k, v))
            }

            /// The keys, in order.
            pub fn keys(&self) -> impl ExactSizeIterator<Item = &Key> {
                self.0.iter().map(|(k, _)| k)
            }
        }

        impl IntoIterator for $name {
            type Item = (Key, $value);
            type IntoIter = alloc::vec::IntoIter<(Key, $value)>;

            fn into_iter(self) -> Self::IntoIter {
                self.0.into_iter()
            }
        }

        impl<V: Into<$value>> FromIterator<(Key, V)> for $name {
            /// Collects members; a later duplicate key overwrites the value
            /// of the first one in place.
            fn from_iter<I: IntoIterator<Item = (Key, V)>>(iter: I) -> Self {
                let mut map = Self::new();
                for (k, v) in iter {
                    map.insert(k, v);
                }
                map
            }
        }
    };
}

ordered_map! {
    /// Parameters (RFC 9651 §3.1.2): an ordered map of keys to bare items,
    /// attached to an Item or an Inner List.
    Parameters, BareItem
}

ordered_map! {
    /// A Dictionary (RFC 9651 §3.2): an ordered map of keys to Items or
    /// Inner Lists.
    Dictionary, ListEntry
}

impl Parameters {
    /// Serializes the parameters (RFC 9651 §4.1.1.2), each with its leading
    /// `;`.
    pub fn serialize(&self) -> Result<String, SerializeError> {
        let mut out = String::new();
        serialize::parameters(&mut out, self)?;
        Ok(out)
    }
}

/// An Item (RFC 9651 §3.3): a bare item with parameters.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Item {
    /// The value.
    pub bare_item: BareItem,
    /// The parameters.
    pub params: Parameters,
}

impl Item {
    /// An Item without parameters.
    pub fn new(bare_item: impl Into<BareItem>) -> Self {
        Self {
            bare_item: bare_item.into(),
            params: Parameters::new(),
        }
    }

    /// Adds a parameter, as [`Parameters::insert`] does.
    pub fn with_param(mut self, key: Key, value: impl Into<BareItem>) -> Self {
        self.params.insert(key, value);
        self
    }
}

impl From<BareItem> for Item {
    fn from(bare_item: BareItem) -> Self {
        Self::new(bare_item)
    }
}

/// An Inner List (RFC 9651 §3.1.1): Items in parentheses, with parameters
/// of its own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InnerList {
    /// The Items.
    pub items: Vec<Item>,
    /// The parameters of the Inner List.
    pub params: Parameters,
}

impl InnerList {
    /// An Inner List of `items` without parameters.
    pub fn new(items: Vec<Item>) -> Self {
        Self {
            items,
            params: Parameters::new(),
        }
    }

    /// Serializes the Inner List with its parameters (RFC 9651 §4.1.1.1).
    pub fn serialize(&self) -> Result<String, SerializeError> {
        let mut out = String::new();
        serialize::inner_list(&mut out, self)?;
        Ok(out)
    }
}

/// A member of a [`List`] or a value of a [`Dictionary`]: an Item or an
/// Inner List.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ListEntry {
    /// An Item.
    Item(Item),
    /// An Inner List.
    InnerList(InnerList),
}

impl ListEntry {
    /// The Item, if this is one.
    pub fn as_item(&self) -> Option<&Item> {
        match self {
            Self::Item(item) => Some(item),
            Self::InnerList(_) => None,
        }
    }

    /// The Inner List, if this is one.
    pub fn as_inner_list(&self) -> Option<&InnerList> {
        match self {
            Self::InnerList(list) => Some(list),
            Self::Item(_) => None,
        }
    }

    /// The parameters of the Item or Inner List.
    pub fn params(&self) -> &Parameters {
        match self {
            Self::Item(item) => &item.params,
            Self::InnerList(list) => &list.params,
        }
    }

    /// Serializes the member (RFC 9651 §4.1.1.1, §4.1.3).
    pub fn serialize(&self) -> Result<String, SerializeError> {
        let mut out = String::new();
        serialize::entry(&mut out, self)?;
        Ok(out)
    }
}

impl From<Item> for ListEntry {
    fn from(item: Item) -> Self {
        Self::Item(item)
    }
}

impl From<BareItem> for ListEntry {
    fn from(bare_item: BareItem) -> Self {
        Self::Item(Item::new(bare_item))
    }
}

impl From<InnerList> for ListEntry {
    fn from(list: InnerList) -> Self {
        Self::InnerList(list)
    }
}

/// A List (RFC 9651 §3.1): Items and Inner Lists, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct List(pub Vec<ListEntry>);

impl List {
    /// An empty List.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// The members.
    pub fn iter(&self) -> core::slice::Iter<'_, ListEntry> {
        self.0.iter()
    }

    /// The number of members.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no members.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a List {
    type Item = &'a ListEntry;
    type IntoIter = core::slice::Iter<'a, ListEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl IntoIterator for List {
    type Item = ListEntry;
    type IntoIter = alloc::vec::IntoIter<ListEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<E: Into<ListEntry>> FromIterator<E> for List {
    fn from_iter<I: IntoIterator<Item = E>>(iter: I) -> Self {
        Self(iter.into_iter().map(Into::into).collect())
    }
}
