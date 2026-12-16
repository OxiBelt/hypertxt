//! Content negotiation (RFC 9110 §12).
//!
//! The preferences a request states in `Accept` ([`Accept`]),
//! `Accept-Charset` ([`AcceptCharset`]), `Accept-Encoding`
//! ([`AcceptEncoding`]) and `Accept-Language` ([`AcceptLanguage`]) give
//! each available alternative a quality ([`Weight`]); `best` picks the
//! alternative with the highest non-zero quality, the server's own order
//! breaking ties (proactive negotiation, §12.1). A response chosen this
//! way names the fields it depended on in `Vary` ([`add_vary`], §12.5.5).
//!
//! A request without one of these fields accepts anything for that
//! dimension; callers skip the check then. An empty `Accept`,
//! `Accept-Charset` or `Accept-Language` states no preference either,
//! while an empty `Accept-Encoding` asks for no content coding (§12.5.3).
//! The parsers report a field that does not parse, so that callers choose
//! what to do with it ([`choose_media_type`] of the `whitetext` crate
//! disregards it); when a field accepts none of the alternatives, the
//! server may also disregard it rather than answer `406 Not Acceptable`
//! (§12.4.1).
//!
//! [`choose_media_type`]: https://docs.rs/whitetext/latest/whitetext/server/fn.choose_media_type.html
//!
//! ```
//! use whitetext_core::media_type::MediaType;
//! use whitetext_core::negotiation::Accept;
//!
//! let accept = Accept::parse(b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, */*;q=0.5")
//!     .unwrap();
//! let html = MediaType::parse(b"text/html").unwrap();
//! let json = MediaType::parse(b"application/json").unwrap();
//! assert_eq!(accept.quality(&html).thousandths(), 700);
//! assert_eq!(accept.quality(&json).thousandths(), 500);
//! assert_eq!(accept.best(&[json.clone(), html.clone()]), Some(1));
//! ```

use alloc::string::String;
use alloc::vec::Vec;

use crate::field::{self, Cursor, InvalidField, Parameters, Weight};
use crate::media_type::MediaType;
use crate::{HeaderMap, HeaderName, HeaderValue};

/// A media range of `Accept` (RFC 9110 §12.5.1): `*/*`, `type/*` or
/// `type/subtype`, with parameters and a weight.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MediaRange {
    range: MediaType,
    weight: Weight,
}

impl MediaRange {
    /// Parses a media range at the cursor, with its parameters and weight
    /// (the `q` parameter, which ends the media range's own parameters).
    /// `*/subtype` and a parameter named twice before `q` are refused.
    pub fn parse_prefix(cursor: &mut Cursor<'_>) -> Result<Self, InvalidField> {
        let start = cursor.clone();
        let result = (|| {
            let mut range = MediaType::parse_prefix(cursor)?;
            if range.type_() == "*" && range.subtype() != "*" {
                return Err(InvalidField);
            }
            // Parameters from `q` on are not part of the media range.
            let q = range.params().iter().position(|(name, _)| name == "q");
            let weight = match q {
                Some(i) => {
                    let (_, value) = range.params().iter().nth(i).ok_or(InvalidField)?;
                    Weight::parse(value.as_bytes())?
                }
                None => Weight::ONE,
            };
            let kept = q.unwrap_or(range.params().len());
            // A parameter named twice (RFC 6838 §4.3 calls it an error)
            // would make the range match nothing. Sorting keeps the check
            // `O(n log n)` for a peer that sends thousands.
            let mut names: Vec<&str> = range.params().iter().take(kept).map(|(n, _)| n).collect();
            names.sort_unstable();
            if names.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(InvalidField);
            }
            range.truncate_params(kept);
            Ok(Self { range, weight })
        })();
        if result.is_err() {
            *cursor = start;
        }
        result
    }

    /// The type, in lowercase (`*` for any).
    pub fn type_(&self) -> &str {
        self.range.type_()
    }

    /// The subtype, in lowercase (`*` for any).
    pub fn subtype(&self) -> &str {
        self.range.subtype()
    }

    /// The parameters of the range, without the weight.
    pub fn params(&self) -> &Parameters<'static> {
        self.range.params()
    }

    /// The weight.
    pub fn weight(&self) -> Weight {
        self.weight
    }

    /// Whether the range matches `media`: the type and subtype are equal
    /// or `*`, and `media` has every parameter of the range with an equal
    /// value (compared without regard to case).
    pub fn matches(&self, media: &MediaType) -> bool {
        self.specificity(media).is_some()
    }

    /// How specifically the range matches `media`, if it does: a concrete
    /// type beats `*/*`, a concrete subtype beats `type/*`, and only then
    /// do more parameters beat fewer (§12.5.1).
    fn specificity(&self, media: &MediaType) -> Option<(u8, usize)> {
        let type_ok = self.type_() == "*" || self.type_() == media.type_();
        let subtype_ok = self.subtype() == "*" || self.subtype() == media.subtype();
        if !type_ok || !subtype_ok {
            return None;
        }
        let params_ok = self.params().iter().all(|(name, value)| {
            media
                .param(name)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(value.as_bytes()))
        });
        if !params_ok {
            return None;
        }
        let level = match (self.type_(), self.subtype()) {
            ("*", _) => 0,
            (_, "*") => 1,
            _ => 2,
        };
        Some((level, self.params().len()))
    }
}

/// The highest-quality alternative, the earliest breaking ties; `None` if
/// none has a quality above zero.
fn best_of<T>(available: &[T], quality: impl Fn(&T) -> Weight) -> Option<usize> {
    let mut best: Option<(usize, Weight)> = None;
    for (i, item) in available.iter().enumerate() {
        let q = quality(item);
        if q > Weight::ZERO && best.is_none_or(|(_, b)| q > b) {
            best = Some((i, q));
        }
    }
    best.map(|(i, _)| i)
}

/// Joins the field lines of a list field into one list.
fn elements<'a, T>(
    lines: impl IntoIterator<Item = &'a [u8]>,
    mut parse: impl FnMut(&mut Cursor<'a>) -> Result<T, InvalidField>,
) -> Result<Vec<T>, InvalidField> {
    let mut items = Vec::new();
    for line in lines {
        let mut cursor = Cursor::new(field::trim_ows(line));
        loop {
            while cursor.list_separator() {}
            if cursor.is_empty() {
                break;
            }
            items.push(parse(&mut cursor)?);
            cursor.skip_ows();
            if !cursor.is_empty() && cursor.peek() != Some(b',') {
                return Err(InvalidField);
            }
        }
    }
    Ok(items)
}

/// The `Accept` of a request (RFC 9110 §12.5.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Accept(Vec<MediaRange>);

impl Accept {
    /// Parses an `Accept` value.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        Self::parse_lines([bytes])
    }

    /// Parses the field lines of an `Accept` as one list.
    pub fn parse_lines<'a>(
        lines: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, InvalidField> {
        elements(lines, MediaRange::parse_prefix).map(Self)
    }

    /// The `Accept` of `headers`: `None` without the field.
    pub fn from_headers(headers: &HeaderMap) -> Option<Result<Self, InvalidField>> {
        let mut lines = headers.get_all(HeaderName::ACCEPT).peekable();
        lines.peek()?;
        Some(Self::parse_lines(lines.map(HeaderValue::as_bytes)))
    }

    /// The media ranges, in order.
    pub fn ranges(&self) -> &[MediaRange] {
        &self.0
    }

    /// The quality of `media`: the weight of the most specific range that
    /// matches it (the first of equally specific ones), or 0. An empty
    /// `Accept` states no preference, like a missing one: every media type
    /// has quality 1.
    pub fn quality(&self, media: &MediaType) -> Weight {
        if self.0.is_empty() {
            return Weight::ONE;
        }
        let mut best: Option<((u8, usize), Weight)> = None;
        for range in &self.0 {
            if let Some(specificity) = range.specificity(media)
                && best.is_none_or(|(s, _)| specificity > s)
            {
                best = Some((specificity, range.weight));
            }
        }
        best.map_or(Weight::ZERO, |(_, weight)| weight)
    }

    /// The index of the best of `available` (in the server's order of
    /// preference), if any is acceptable.
    pub fn best(&self, available: &[MediaType]) -> Option<usize> {
        best_of(available, |media| self.quality(media))
    }
}

/// A token or language range with its weight.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Preference {
    value: String,
    weight: Weight,
}

impl Preference {
    /// The token or language range, in lowercase (`*` for any).
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The weight.
    pub fn weight(&self) -> Weight {
        self.weight
    }

    fn parse(cursor: &mut Cursor<'_>, valid: fn(&str) -> bool) -> Result<Self, InvalidField> {
        let value = cursor.token().ok_or(InvalidField)?;
        if !valid(value) {
            return Err(InvalidField);
        }
        let params = cursor.parameters()?;
        // Only a weight may follow (`weight`, §12.4.2).
        if params.iter().any(|(name, _)| name != "q") || params.len() > 1 {
            return Err(InvalidField);
        }
        Ok(Self {
            value: value.to_ascii_lowercase(),
            weight: Weight::from_parameters(&params)?,
        })
    }
}

/// Whether `range` is a `language-range` of RFC 4647 §2.1: `*`, or one to
/// eight letters followed by `-` and one to eight letters or digits, any
/// number of times.
fn is_language_range(range: &str) -> bool {
    if range == "*" {
        return true;
    }
    let mut parts = range.split('-');
    let first_ok = parts
        .next()
        .is_some_and(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphabetic()));
    first_ok
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

macro_rules! preferences {
    ($(#[$doc:meta])* $ty:ident, $name:ident, $valid:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
        pub struct $ty(Vec<Preference>);

        impl $ty {
            /// Parses a value of the field.
            pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
                Self::parse_lines([bytes])
            }

            /// Parses the field lines of the field as one list.
            pub fn parse_lines<'a>(
                lines: impl IntoIterator<Item = &'a [u8]>,
            ) -> Result<Self, InvalidField> {
                elements(lines, |cursor| Preference::parse(cursor, $valid)).map(Self)
            }

            /// The field in `headers`: `None` without it.
            pub fn from_headers(headers: &HeaderMap) -> Option<Result<Self, InvalidField>> {
                let mut lines = headers.get_all(HeaderName::$name).peekable();
                lines.peek()?;
                Some(Self::parse_lines(lines.map(HeaderValue::as_bytes)))
            }

            /// The preferences, in order.
            pub fn preferences(&self) -> &[Preference] {
                &self.0
            }

            /// The index of the best of `available` (in the server's order
            /// of preference), if any is acceptable.
            pub fn best<S: AsRef<str>>(&self, available: &[S]) -> Option<usize> {
                best_of(available, |value| self.quality(value.as_ref()))
            }
        }
    };
}

/// The weight of the first element `same` as `value`, else of `*`, else
/// `None`.
fn token_weight(
    preferences: &[Preference],
    value: &str,
    same: fn(&str, &str) -> bool,
) -> Option<Weight> {
    preferences
        .iter()
        .find(|p| p.value != "*" && same(&p.value, value))
        .or_else(|| preferences.iter().find(|p| p.value == "*"))
        .map(|p| p.weight)
}

preferences! {
    /// The `Accept-Charset` of a request (RFC 9110 §12.5.2): charsets with
    /// weights. Most user agents no longer send it.
    AcceptCharset, ACCEPT_CHARSET, |_| true
}

impl AcceptCharset {
    /// The quality of `charset`: its weight, else that of `*`, else 0; 1
    /// for any charset if the field is empty.
    pub fn quality(&self, charset: &str) -> Weight {
        if self.0.is_empty() {
            return Weight::ONE;
        }
        token_weight(&self.0, charset, str::eq_ignore_ascii_case).unwrap_or(Weight::ZERO)
    }
}

preferences! {
    /// The `Accept-Encoding` of a request (RFC 9110 §12.5.3): content
    /// codings with weights.
    AcceptEncoding, ACCEPT_ENCODING, |_| true
}

impl AcceptEncoding {
    /// The quality of the content coding `coding` (`identity` for none):
    /// its weight, else that of `*`, else 0; but `identity` is acceptable
    /// (weight 1) unless the field excludes it with `identity;q=0` or
    /// `*;q=0`. `x-gzip` and `x-compress` are the same codings as `gzip`
    /// and `compress` (§8.4.1).
    pub fn quality(&self, coding: &str) -> Weight {
        match token_weight(&self.0, coding, same_coding) {
            Some(weight) => weight,
            None if coding.eq_ignore_ascii_case("identity") => Weight::ONE,
            None => Weight::ZERO,
        }
    }
}

/// Whether two content codings are the same, `x-gzip` and `x-compress`
/// being `gzip` and `compress` (RFC 9110 §8.4.1.1, §8.4.1.3).
pub fn same_coding(a: &str, b: &str) -> bool {
    fn canonical(coding: &str) -> &str {
        match coding.len() {
            6 if coding.eq_ignore_ascii_case("x-gzip") => "gzip",
            10 if coding.eq_ignore_ascii_case("x-compress") => "compress",
            _ => coding,
        }
    }
    canonical(a).eq_ignore_ascii_case(canonical(b))
}

preferences! {
    /// The `Accept-Language` of a request (RFC 9110 §12.5.4): language
    /// ranges (RFC 4647) with weights.
    AcceptLanguage, ACCEPT_LANGUAGE, is_language_range
}

impl AcceptLanguage {
    /// The quality of the language tag `tag` by basic filtering (RFC 4647
    /// §3.3.1): the weight of the longest range that equals the tag or a
    /// prefix of it ending before a `-` (without regard to case), else of
    /// `*`, else 0; 1 for any tag if the field is empty.
    pub fn quality(&self, tag: &str) -> Weight {
        if self.0.is_empty() {
            return Weight::ONE;
        }
        let mut best: Option<(usize, Weight)> = None;
        for preference in &self.0 {
            let range = preference.value.as_str();
            let matches = range == "*"
                || (tag.len() >= range.len()
                    && tag.as_bytes()[..range.len()].eq_ignore_ascii_case(range.as_bytes())
                    && matches!(tag.as_bytes().get(range.len()), None | Some(b'-')));
            // `*` counts as the least specific range.
            let length = if range == "*" { 0 } else { range.len() };
            if matches && best.is_none_or(|(l, _)| length > l) {
                best = Some((length, preference.weight));
            }
        }
        best.map_or(Weight::ZERO, |(_, weight)| weight)
    }
}

/// Adds `name` to the `Vary` of a response's `headers` (RFC 9110
/// §12.5.5), unless `Vary` already names it or is `*`.
pub fn add_vary(headers: &mut HeaderMap, name: &HeaderName) {
    let present = headers.get_all(HeaderName::VARY).any(|value| {
        field::list(value.as_bytes()).any(|element| {
            element == b"*" || element.eq_ignore_ascii_case(name.as_str().as_bytes())
        })
    });
    if !present {
        headers.append(HeaderName::VARY, HeaderValue::from(name));
    }
}

#[cfg(test)]
#[path = "negotiation_tests.rs"]
mod tests;
