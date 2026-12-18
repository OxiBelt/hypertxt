//! The `No-Vary-Search` response field (draft-ietf-httpbis-no-vary-search-11),
//! without I/O: which parts of a URI's query a stored response does not
//! vary on, so that a cache can reuse it for URIs that differ only there.
//!
//! The field is a Structured Field Dictionary (§3) with `key-order` (a
//! Boolean), and either `params` or `except` (Inner Lists of Strings).
//! [`VariationConfig::from_headers`] obtains the *URL variation config* of
//! a response (§4, §5.2); anything unexpected yields the default config,
//! which makes a cache match only identical queries. Two URIs are
//! *equivalent modulo the config* ([`VariationConfig::equivalent`], §6)
//! when their scheme, host, port and path are equal and their queries,
//! parsed as `application/x-www-form-urlencoded` (WHATWG URL), have the
//! same significant parameters:
//!
//! ```
//! use whitetext_core::no_vary_search::VariationConfig;
//! use whitetext_core::uri::Reference;
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! let mut headers = HeaderMap::new();
//! headers.insert(
//!     HeaderName::NO_VARY_SEARCH,
//!     HeaderValue::from_static(r#"key-order, params=("utm_source" "utm_medium")"#),
//! );
//! let config = VariationConfig::from_headers(&headers);
//! let stored = Reference::parse(b"https://example.com/shop?id=7&color=red")?;
//! let presented = Reference::parse(b"https://example.com/shop?color=red&utm_source=ad&id=7")?;
//! assert!(config.equivalent(&stored, &presented));
//! let other = Reference::parse(b"https://example.com/shop?id=8&color=red")?;
//! assert!(!config.equivalent(&stored, &other));
//! # Ok::<(), whitetext_core::uri::InvalidUri>(())
//! ```
//!
//! An origin builds the field with [`VariationConfig::ignoring`],
//! [`VariationConfig::only`] and [`VariationConfig::ignoring_key_order`],
//! then [`VariationConfig::to_header_value`]. It must not declare a
//! parameter as not varying if the response depends on it for
//! authorization, user identification, signatures or any other
//! security-sensitive processing (§8): a shared cache would serve one
//! user's response to another. Intermediaries must not change the field
//! unless they act as the origin (§3).
//!
//! Query parsing replaces invalid percent-encoded UTF-8 with U+FFFD, so
//! `?a=%f6` and `?a=%ef%bf%bd` are equivalent under any non-default config
//! (§8); no Unicode normalization is done (§6.1).
//!
//! Beyond §6 step 1, which compares scheme, host, port and path, this
//! module also requires equal user information, which HTTP URIs should
//! not have anyway: a cache is never required to reuse a response, so
//! matching fewer URIs is always allowed.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use crate::sf::{BareItem, Dictionary, InnerList, Item, Key, ListEntry, SerializeError};
use crate::uri::Reference;
use crate::{HeaderMap, HeaderName, HeaderValue};

#[cfg(test)]
mod tests;
mod urlencoded;

/// Query parameter names, or every parameter (§4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Params {
    /// Every parameter (*wildcard*).
    Wildcard,
    /// The parameters with these names, decoded ("parse a key", §5.3).
    List(Vec<String>),
}

impl Params {
    /// Whether the parameter `name` is among these.
    pub fn contains(&self, name: &str) -> bool {
        match self {
            Self::Wildcard => true,
            Self::List(names) => names.iter().any(|n| n == name),
        }
    }
}

/// A URL variation config (§4): which query parameters a response varies
/// on, and whether it varies on their order.
///
/// Exactly one of [`no_vary_params`](Self::no_vary_params) and
/// [`vary_params`](Self::vary_params) is [`Params::Wildcard`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VariationConfig {
    no_vary: Params,
    vary: Params,
    vary_on_key_order: bool,
}

impl Default for VariationConfig {
    /// The default config: the response varies on every parameter and on
    /// their order, so only identical queries match (§4).
    fn default() -> Self {
        Self {
            no_vary: Params::List(Vec::new()),
            vary: Params::Wildcard,
            vary_on_key_order: true,
        }
    }
}

impl VariationConfig {
    /// The config of a response that does not vary on the parameters
    /// `names` (`params`), with the default order sensitivity.
    pub fn ignoring<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            no_vary: Params::List(names.into_iter().map(Into::into).collect()),
            vary: Params::Wildcard,
            vary_on_key_order: true,
        }
    }

    /// The config of a response that varies only on the parameters `names`
    /// (`except`), with the default order sensitivity. Without names, the
    /// response varies on no parameter at all.
    pub fn only<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            no_vary: Params::Wildcard,
            vary: Params::List(names.into_iter().map(Into::into).collect()),
            vary_on_key_order: true,
        }
    }

    /// This config, not varying on the order of parameters (`key-order`).
    pub fn ignoring_key_order(mut self) -> Self {
        self.vary_on_key_order = false;
        self
    }

    /// Parses a URL variation config from the Dictionary of the field, or
    /// `None` when the field was absent or did not parse (§5.1). A member
    /// with a wrong type, or both `params` and `except`, yield the default
    /// config; members with other keys and parameters are ignored.
    pub fn from_dictionary(value: Option<&Dictionary>) -> Self {
        let Some(value) = value else {
            return Self::default();
        };
        let mut result = Self::default();
        if let Some(entry) = value.get("key-order") {
            match entry.as_item().and_then(|item| item.bare_item.as_boolean()) {
                Some(key_order) => result.vary_on_key_order = !key_order,
                None => return Self::default(),
            }
        }
        match (value.get("params"), value.get("except")) {
            (Some(_), Some(_)) => Self::default(),
            (Some(params), None) => match keys(params) {
                Some(names) => Self {
                    no_vary: Params::List(names),
                    vary: Params::Wildcard,
                    ..result
                },
                None => Self::default(),
            },
            (None, Some(except)) => match keys(except) {
                Some(names) => Self {
                    no_vary: Params::Wildcard,
                    vary: Params::List(names),
                    ..result
                },
                None => Self::default(),
            },
            (None, None) => result,
        }
    }

    /// Obtains the config of a response with `headers` (§5.2): its
    /// `No-Vary-Search` field parsed as a Dictionary from all its lines;
    /// the default config when the field is absent or does not parse.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let mut lines = headers.get_all(HeaderName::NO_VARY_SEARCH).peekable();
        if lines.peek().is_none() {
            return Self::default();
        }
        Self::from_dictionary(Dictionary::parse_lines(lines).ok().as_ref())
    }

    /// The parameters the response does not vary on.
    pub fn no_vary_params(&self) -> &Params {
        &self.no_vary
    }

    /// The parameters the response varies on.
    pub fn vary_params(&self) -> &Params {
        &self.vary
    }

    /// Whether the response varies on the order of the parameters.
    pub fn varies_on_key_order(&self) -> bool {
        self.vary_on_key_order
    }

    /// Whether this is the default config, which only identical queries
    /// match.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The field's Dictionary in its conventional form (§5.2.1, Table 3),
    /// or `None` for the default config, for which the field is omitted.
    pub fn to_dictionary(&self) -> Option<Dictionary> {
        if self.is_default() {
            return None;
        }
        let mut dict = Dictionary::new();
        let key = |name: &str| Key::new(name).ok();
        if !self.vary_on_key_order {
            dict.insert(
                key("key-order")?,
                ListEntry::Item(Item::new(BareItem::Boolean(true))),
            );
        }
        match (&self.no_vary, &self.vary) {
            (Params::List(names), _) if !names.is_empty() => {
                dict.insert(key("params")?, inner_list(names));
            }
            (Params::Wildcard, Params::List(names)) => {
                dict.insert(key("except")?, inner_list(names));
            }
            _ => {}
        }
        Some(dict)
    }

    /// The field value, or `None` for the default config. Parameter names
    /// are percent-encoded where the field's Strings cannot hold them
    /// (non-ASCII and control characters) and where "parse a key" would
    /// change them (`%`, `+`).
    pub fn to_header_value(&self) -> Option<Result<HeaderValue, SerializeError>> {
        self.to_dictionary().map(|dict| dict.to_header_value())
    }

    /// Whether `a` and `b` are equivalent modulo this config (§6). The
    /// references are compared normalized (RFC 3986 §6.2.2), with
    /// fragments ignored.
    pub fn equivalent(&self, a: &Reference, b: &Reference) -> bool {
        self.equivalent_normalized(&a.normalized(), &b.normalized())
    }

    /// [`equivalent`](Self::equivalent) for references that are already
    /// normalized, as cache keys are: no copies are made.
    pub fn equivalent_normalized(&self, a: &Reference, b: &Reference) -> bool {
        if a.scheme() != b.scheme()
            || a.userinfo() != b.userinfo()
            || a.host() != b.host()
            || a.port() != b.port()
            || a.path() != b.path()
        {
            return false;
        }
        if self.is_default() {
            return a.query() == b.query();
        }
        self.significant(a.query()) == self.significant(b.query())
    }

    /// The query of `query` with only its significant parameters, in
    /// order if the order does not matter, serialized as
    /// `application/x-www-form-urlencoded`: two queries are equivalent
    /// modulo a non-default config exactly when their simplified queries
    /// are equal, so a cache can index responses by it (§7). The default
    /// config keeps the query as it is.
    pub fn simplified_query(&self, query: Option<&str>) -> Option<String> {
        if self.is_default() {
            return query.map(String::from);
        }
        Some(urlencoded::serialize(&self.significant(query)))
    }

    /// The significant parameters of `query` (§6 steps 3 to 8).
    fn significant(&self, query: Option<&str>) -> Vec<(String, String)> {
        let mut params = query.map_or_else(Vec::new, |q| urlencoded::parse(q.as_bytes()));
        match (&self.no_vary, &self.vary) {
            (Params::List(names), _) => {
                let names = name_set(names);
                params.retain(|(name, _)| !names.contains(name.as_str()));
            }
            (Params::Wildcard, Params::List(names)) => {
                let names = name_set(names);
                params.retain(|(name, _)| names.contains(name.as_str()));
            }
            (Params::Wildcard, Params::Wildcard) => {}
        }
        if !self.vary_on_key_order {
            // A stable sort, as WHATWG Infra's sort is.
            params.sort_by(|a, b| urlencoded::cmp_code_units(&a.0, &b.0));
        }
        params
    }
}

/// `names` as a set, for lookups in O(log n).
fn name_set(names: &[String]) -> BTreeSet<&str> {
    names.iter().map(String::as_str).collect()
}

/// The decoded names of an Inner List of Strings, or `None` when the
/// member is not one (§5.1 steps 7 and 8). Parameters are ignored.
fn keys(entry: &ListEntry) -> Option<Vec<String>> {
    let list = entry.as_inner_list()?;
    if list.items.len() > MAX_PARAMS {
        return None;
    }
    list.items
        .iter()
        .map(|item| item.bare_item.as_string().map(parse_key))
        .collect()
}

/// The most parameter names a field's `params` or `except` may list; with
/// more, the field yields the default config, which only identical queries
/// match, so a response is never served for a URI it was not meant for.
/// The bound keeps the work of each cache lookup small.
pub const MAX_PARAMS: usize = 128;

/// "Parse a key" (§5.3): `+` as a space, percent-decoded, UTF-8 decoded.
pub fn parse_key(key: &str) -> String {
    urlencoded::decode_component(key.as_bytes())
}

/// The String of a parameter name that "parse a key" gives back as
/// `name`.
fn encode_key(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        match c {
            '%' | '+' => urlencoded::encode_into(&mut out, c.encode_utf8(&mut [0; 4]), false),
            ' '..='~' => out.push(c),
            _ => urlencoded::encode_into(&mut out, c.encode_utf8(&mut [0; 4]), false),
        }
    }
    out
}

fn inner_list(names: &[String]) -> ListEntry {
    ListEntry::InnerList(InnerList::new(
        names
            .iter()
            .map(|name| Item::new(BareItem::String(encode_key(name))))
            .collect(),
    ))
}
