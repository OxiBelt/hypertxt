//! The `Cache-Status` field (RFC 9211), without I/O.
//!
//! `Cache-Status` tells how the caches on a response's way handled it: a
//! Structured Field List with one member for each cache, the one closest
//! to the origin first (§2). A member names its cache (a String or a
//! Token) and carries parameters: whether the cache answered (`hit`), why
//! the request went forward (`fwd`, with the status the next hop gave in
//! `fwd-status`), the remaining freshness (`ttl`), whether it stored the
//! response (`stored`), whether the request was collapsed with others
//! (`collapsed`), the cache key (`key`) and free-form `detail`.
//!
//! [`CacheStatus`] reads the field: a member whose cache is neither a
//! String nor a Token is skipped, a parameter of the wrong type is
//! ignored, and parameters that this module does not know are kept. A
//! cache adds its own member as a new field line ([`Entry::append_to`]),
//! which keeps the members of the caches before it (§2).
//!
//! ```
//! use whitetext_core::cache_status::{CacheStatus, Entry, Forward};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! let mut headers = HeaderMap::new();
//! headers.append(
//!     HeaderName::CACHE_STATUS,
//!     HeaderValue::from_static("OriginCache; hit; ttl=1100"),
//! );
//! let mut mine = Entry::new("Example CDN").unwrap();
//! mine.forward = Some(Forward::Stale);
//! mine.forward_status = Some(304);
//! mine.append_to(&mut headers).unwrap();
//!
//! let status = CacheStatus::from_headers(&headers).unwrap();
//! let [origin, cdn] = status.entries() else { panic!() };
//! assert!(origin.hit && origin.ttl == Some(1100));
//! assert_eq!(cdn.cache(), "Example CDN");
//! assert_eq!(cdn.forward, Some(Forward::Stale));
//! assert_eq!(
//!     cdn.to_header_value().unwrap().as_bytes(),
//!     b"\"Example CDN\";fwd=stale;fwd-status=304",
//! );
//! ```

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::sf::{BareItem, Item, Key, List, ListEntry, MAX_INTEGER, Parameters, Token};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// A `Cache-Status` value, or a part of one, that is not valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCacheStatus;

impl fmt::Display for InvalidCacheStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Cache-Status field")
    }
}

impl core::error::Error for InvalidCacheStatus {}

/// Why a request went forward (the `fwd` parameter, §2.2), from the most
/// specific reason to the least.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Forward {
    /// `bypass`: the cache was configured not to handle the request.
    Bypass,
    /// `method`: the method's semantics require forwarding it.
    Method,
    /// `uri-miss`: no response was stored for the URI.
    UriMiss,
    /// `vary-miss`: responses were stored for the URI, but `Vary` did not
    /// select one.
    VaryMiss,
    /// `miss`: no stored response could serve the request.
    Miss,
    /// `request`: a fresh response was selected, but the request's
    /// directives did not allow its use.
    Request,
    /// `stale`: the selected response was stale.
    Stale,
    /// `partial`: the selected response did not hold every range asked
    /// for.
    Partial,
    /// A value this module does not know.
    Other(Token),
}

impl Forward {
    /// The parameter value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Bypass => "bypass",
            Self::Method => "method",
            Self::UriMiss => "uri-miss",
            Self::VaryMiss => "vary-miss",
            Self::Miss => "miss",
            Self::Request => "request",
            Self::Stale => "stale",
            Self::Partial => "partial",
            Self::Other(token) => token.as_str(),
        }
    }

    fn from_token(token: &Token) -> Self {
        match token.as_str() {
            "bypass" => Self::Bypass,
            "method" => Self::Method,
            "uri-miss" => Self::UriMiss,
            "vary-miss" => Self::VaryMiss,
            "miss" => Self::Miss,
            "request" => Self::Request,
            "stale" => Self::Stale,
            "partial" => Self::Partial,
            _ => Self::Other(token.clone()),
        }
    }

    fn to_token(&self) -> Result<Token, InvalidCacheStatus> {
        match self {
            Self::Other(token) => Ok(token.clone()),
            known => Token::new(known.as_str()).map_err(|_| InvalidCacheStatus),
        }
    }
}

/// The `detail` parameter (§2.8): a String or a Token.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Detail {
    /// A String.
    String(String),
    /// A Token.
    Token(Token),
}

/// The name of a cache: a Token when it is one, a String otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Name {
    Token(Token),
    String(String),
}

/// One cache's member of `Cache-Status` (§2): the cache that added it and
/// how it handled the request. `hit` and `forward` exclude each other
/// (§2.1); `forward_status`, `stored` and `collapsed` mean something only
/// with `forward`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    name: Name,
    /// `hit` (§2.1): the cache answered without going forward.
    pub hit: bool,
    /// `fwd` (§2.2): the request went forward, and why.
    pub forward: Option<Forward>,
    /// `fwd-status` (§2.3): the status code the next hop answered with
    /// (100 to 999), when it is not the response's.
    pub forward_status: Option<u16>,
    /// `ttl` (§2.4): the remaining freshness lifetime in seconds,
    /// negative for a stale response.
    pub ttl: Option<i64>,
    /// `stored` (§2.5): whether the cache stored the response.
    pub stored: Option<bool>,
    /// `collapsed` (§2.6): whether the request was collapsed with others.
    pub collapsed: Option<bool>,
    /// `key` (§2.7): the cache key.
    pub key: Option<String>,
    /// `detail` (§2.8): implementation-specific information.
    pub detail: Option<Detail>,
    /// Parameters this module does not know, in order.
    pub extensions: Parameters,
}

impl Entry {
    /// A member for the cache named `cache`, with no parameters: written
    /// as a Token if it is one, else as a String, which holds printable
    /// ASCII only.
    pub fn new(cache: &str) -> Result<Self, InvalidCacheStatus> {
        let name = match Token::new(cache) {
            Ok(token) => Name::Token(token),
            Err(_) if cache.bytes().all(|b| (0x20..0x7f).contains(&b)) => {
                Name::String(cache.to_owned())
            }
            Err(_) => return Err(InvalidCacheStatus),
        };
        Ok(Self::named(name))
    }

    fn named(name: Name) -> Self {
        Self {
            name,
            hit: false,
            forward: None,
            forward_status: None,
            ttl: None,
            stored: None,
            collapsed: None,
            key: None,
            detail: None,
            extensions: Parameters::new(),
        }
    }

    /// The name of the cache.
    pub fn cache(&self) -> &str {
        match &self.name {
            Name::Token(token) => token.as_str(),
            Name::String(string) => string,
        }
    }

    /// The member as a Structured Field Item. A `ttl` beyond what an
    /// Integer holds is clamped; a `key` or String `detail` that is not
    /// printable ASCII, or a `forward_status` outside 100 to 999, makes
    /// it fail.
    pub fn to_item(&self) -> Result<Item, InvalidCacheStatus> {
        let mut item = Item::new(match &self.name {
            Name::Token(token) => BareItem::Token(token.clone()),
            Name::String(string) => BareItem::String(string.clone()),
        });
        let mut set = |key: &'static str, value: BareItem| {
            if let Ok(key) = Key::new(key) {
                item.params.insert(key, value);
            }
        };
        if self.hit {
            set("hit", BareItem::Boolean(true));
        }
        if let Some(forward) = &self.forward {
            set("fwd", BareItem::Token(forward.to_token()?));
        }
        if let Some(status) = self.forward_status {
            if !(100..=999).contains(&status) {
                return Err(InvalidCacheStatus);
            }
            set("fwd-status", BareItem::Integer(i64::from(status)));
        }
        if let Some(ttl) = self.ttl {
            set(
                "ttl",
                BareItem::Integer(ttl.clamp(-MAX_INTEGER, MAX_INTEGER)),
            );
        }
        if let Some(stored) = self.stored {
            set("stored", BareItem::Boolean(stored));
        }
        if let Some(collapsed) = self.collapsed {
            set("collapsed", BareItem::Boolean(collapsed));
        }
        if let Some(key) = &self.key {
            set("key", BareItem::String(key.clone()));
        }
        match &self.detail {
            Some(Detail::String(string)) => set("detail", BareItem::String(string.clone())),
            Some(Detail::Token(token)) => set("detail", BareItem::Token(token.clone())),
            None => {}
        }
        for (key, value) in self.extensions.iter() {
            if !KNOWN.contains(&key.as_str()) && !item.params.contains_key(key.as_str()) {
                item.params.insert(key.clone(), value.clone());
            }
        }
        // Check that the Strings serialize.
        item.serialize().map_err(|_| InvalidCacheStatus)?;
        Ok(item)
    }

    /// The member as a field value of its own.
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidCacheStatus> {
        self.to_item()?
            .to_header_value()
            .map_err(|_| InvalidCacheStatus)
    }

    /// Adds the member to `headers` as a new `Cache-Status` field line,
    /// after the members of the caches before (§2).
    pub fn append_to(&self, headers: &mut HeaderMap) -> Result<(), InvalidCacheStatus> {
        headers.append(HeaderName::CACHE_STATUS, self.to_header_value()?);
        Ok(())
    }

    /// The member that `entry` holds, or `None` if its cache is neither
    /// a String nor a Token.
    fn from_list_entry(entry: &ListEntry) -> Option<Self> {
        let item = entry.as_item()?;
        let name = match &item.bare_item {
            BareItem::Token(token) => Name::Token(token.clone()),
            BareItem::String(string) => Name::String(string.clone()),
            _ => return None,
        };
        let mut out = Self::named(name);
        for (key, value) in item.params.iter() {
            match (key.as_str(), value) {
                ("hit", BareItem::Boolean(hit)) => out.hit = *hit,
                ("fwd", BareItem::Token(token)) => out.forward = Some(Forward::from_token(token)),
                ("fwd-status", BareItem::Integer(status)) => {
                    out.forward_status = u16::try_from(*status)
                        .ok()
                        .filter(|status| (100..=999).contains(status));
                }
                ("ttl", BareItem::Integer(ttl)) => out.ttl = Some(*ttl),
                ("stored", BareItem::Boolean(stored)) => out.stored = Some(*stored),
                ("collapsed", BareItem::Boolean(collapsed)) => out.collapsed = Some(*collapsed),
                ("key", BareItem::String(key)) => out.key = Some(key.clone()),
                ("detail", BareItem::String(detail)) => {
                    out.detail = Some(Detail::String(detail.clone()));
                }
                ("detail", BareItem::Token(detail)) => {
                    out.detail = Some(Detail::Token(detail.clone()));
                }
                // A known parameter of the wrong type is ignored.
                (name, _) if KNOWN.contains(&name) => {}
                _ => {
                    out.extensions.insert(key.clone(), value.clone());
                }
            }
        }
        Some(out)
    }
}

/// The parameters of §2.
const KNOWN: [&str; 8] = [
    "hit",
    "fwd",
    "fwd-status",
    "ttl",
    "stored",
    "collapsed",
    "key",
    "detail",
];

/// A `Cache-Status` field (§2): its members, the cache closest to the
/// origin first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheStatus(Vec<Entry>);

impl CacheStatus {
    /// Parses a field value. Members that do not name a cache with a
    /// String or a Token are skipped.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidCacheStatus> {
        Self::parse_lines([value])
    }

    /// Parses the field lines of `Cache-Status` as one List.
    pub fn parse_lines<'a>(
        lines: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, InvalidCacheStatus> {
        let list = List::parse_lines(lines).map_err(|_| InvalidCacheStatus)?;
        Ok(Self(
            list.iter().filter_map(Entry::from_list_entry).collect(),
        ))
    }

    /// The `Cache-Status` of `headers`: empty without the field, an error
    /// if it does not parse.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, InvalidCacheStatus> {
        Self::parse_lines(
            headers
                .get_all(HeaderName::CACHE_STATUS)
                .map(HeaderValue::as_bytes),
        )
    }

    /// The members, the cache closest to the origin first.
    pub fn entries(&self) -> &[Entry] {
        &self.0
    }

    /// Adds a member after the others.
    pub fn push(&mut self, entry: Entry) {
        self.0.push(entry);
    }

    /// The field value; an error if a member does not serialize, or if
    /// there are none.
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidCacheStatus> {
        let entries: Result<Vec<ListEntry>, _> = self
            .0
            .iter()
            .map(|entry| entry.to_item().map(ListEntry::from))
            .collect();
        List(entries?)
            .to_header_value()
            .map_err(|_| InvalidCacheStatus)
    }
}

#[cfg(test)]
#[path = "cache_status_tests.rs"]
mod tests;
