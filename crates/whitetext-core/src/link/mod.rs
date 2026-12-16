//! Web Linking: the `Link` header field (RFC 8288, which obsoletes
//! RFC 5988).
//!
//! A link says that the context (by default the resource the message is
//! about) has a relation, such as `next` or `describedby`, to a target URI,
//! with optional target attributes such as `title` and `type`:
//!
//! ```
//! use whitetext_core::link::Link;
//!
//! let links = Link::parse(
//!     b"</TheBook/chapter2>; rel=\"previous\"; title*=UTF-8'de'letztes%20Kapitel, \
//!       </TheBook/chapter4>; rel=\"next\"; title*=UTF-8'de'n%c3%a4chstes%20Kapitel",
//! );
//! assert_eq!(links.len(), 2);
//! assert!(links[1].has_rel("next"));
//! assert_eq!(links[1].target(), "/TheBook/chapter4");
//! assert_eq!(links[1].title(), Some("n\u{e4}chstes Kapitel"));
//!
//! let link = Link::new("/terms")?.with_rel("copyright")?.with_title("Terms")?;
//! assert_eq!(link.to_string(), "</terms>; rel=\"copyright\"; title=\"Terms\"");
//! # Ok::<(), whitetext_core::link::InvalidLink>(())
//! ```
//!
//! Parsing follows the permissive algorithms of RFC 8288 Appendix B: it
//! returns the links up to the first one that does not parse, keeps only
//! the first `rel`, `anchor`, `media`, `title`, `title*` and `type` of a
//! link (§3.3, §3.4.1), lowercases relation types and parameter names, and
//! lets an `xxx*` parameter (RFC 8187) replace `xxx` when it decodes
//! (§3.4.2). Targets and anchors are kept as sent: a relative reference
//! must be resolved against the request URI (§3.1, §3.2), not against a
//! base URI in the content. A link whose `anchor` the application does not
//! support must be ignored as a whole, never processed without it (§3.2).
//! A link-value without `rel` is kept, with no relation types, for the
//! application to ignore or use. `rel*` and `anchor*` are ignored, and NUL,
//! CR and LF end the input, so a parsed link always serializes to a valid
//! field value.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ext_value::ExtValue;
use crate::header::HeaderValue;
use crate::token::is_token;

mod parse;
pub mod rel;
#[cfg(test)]
mod tests;

/// One link-value of a `Link` field (RFC 8288 §3): a target, its relation
/// types, an optional anchor and target attributes. A link-value with
/// several relation types stands for one link per type (§3.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Link {
    target: String,
    rel: Vec<String>,
    anchor: Option<String>,
    attributes: Vec<TargetAttribute>,
}

/// A target attribute (RFC 8288 §2.2, §3.4): a parameter other than `rel`
/// and `anchor`, with its name in lowercase. An attribute sent as `name*`
/// (RFC 8187) appears under `name`, decoded, with its language.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TargetAttribute {
    name: String,
    value: String,
    language: Option<String>,
}

impl TargetAttribute {
    /// The name, in lowercase, without a trailing `*`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value, unquoted or decoded.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The language of a value sent as an RFC 8187 extended value, if it
    /// named one.
    pub fn language(&self) -> Option<&str> {
        self.language.as_deref()
    }
}

impl Link {
    /// A link to `target`, a URI reference, without relation types or
    /// attributes. The target must hold only the characters a URI
    /// reference can (RFC 3986 §2): convert an IRI to a URI first
    /// (RFC 3987 §3.1).
    pub fn new(target: impl Into<String>) -> Result<Self, InvalidLink> {
        let target = target.into();
        if !is_uri_reference_chars(&target) {
            return Err(InvalidLink("target is not a URI reference"));
        }
        Ok(Self {
            target,
            ..Self::default()
        })
    }

    /// Parses a `Link` field value (RFC 8288 Appendix B.2).
    pub fn parse(input: &[u8]) -> Vec<Self> {
        let mut links = Vec::new();
        parse::field_value(input, &mut links);
        links
    }

    /// Parses every line of a `Link` field (Appendix B.1), for example the
    /// values of `HeaderMap::get_all("link")`.
    pub fn parse_lines<I>(lines: I) -> Vec<Self>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut links = Vec::new();
        for line in lines {
            parse::field_value(line.as_ref(), &mut links);
        }
        links
    }

    /// The target, a URI reference as sent; resolve a relative one against
    /// the request URI (§3.1).
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The relation types, in lowercase (§3.3).
    pub fn rel(&self) -> &[String] {
        &self.rel
    }

    /// Whether `rel` is one of the relation types, compared
    /// case-insensitively (§2.1.2).
    pub fn has_rel(&self, rel: &str) -> bool {
        self.rel.iter().any(|r| r.eq_ignore_ascii_case(rel))
    }

    /// The `anchor` parameter, a URI reference that replaces the link
    /// context (§3.2).
    pub fn anchor(&self) -> Option<&str> {
        self.anchor.as_deref()
    }

    /// The target attributes, in order.
    pub fn attributes(&self) -> &[TargetAttribute] {
        &self.attributes
    }

    /// The first target attribute named `name` (without `*`), compared
    /// case-insensitively.
    pub fn attribute(&self, name: &str) -> Option<&TargetAttribute> {
        self.attributes
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
    }

    /// The `title` attribute, from `title*` when that decoded (§3.4.1).
    pub fn title(&self) -> Option<&str> {
        self.attribute("title").map(TargetAttribute::value)
    }

    /// The `type` attribute, the media type hint (§3.4.1).
    pub fn media_type(&self) -> Option<&str> {
        self.attribute("type").map(TargetAttribute::value)
    }

    /// The `media` attribute (§3.4.1).
    pub fn media(&self) -> Option<&str> {
        self.attribute("media").map(TargetAttribute::value)
    }

    /// The `hreflang` attributes; a link can have several (§3.4.1).
    pub fn hreflang(&self) -> impl Iterator<Item = &str> {
        self.attributes
            .iter()
            .filter(|a| a.name == "hreflang")
            .map(TargetAttribute::value)
    }

    /// Whether `rel` is a relation type that [`Link::with_rel`] accepts.
    pub fn is_valid_rel(rel: &str) -> bool {
        is_relation_type(rel)
    }

    /// Adds a relation type: a registered type (a lowercase letter, then
    /// lowercase letters, digits, `.` and `-`; uppercase is folded) or an
    /// extension type, an absolute URI (§3.3).
    pub fn with_rel(mut self, rel: &str) -> Result<Self, InvalidLink> {
        if !is_relation_type(rel) {
            return Err(InvalidLink("invalid relation type"));
        }
        let rel = rel.to_ascii_lowercase();
        if !self.rel.contains(&rel) {
            self.rel.push(rel);
        }
        Ok(self)
    }

    /// Sets the anchor, a URI reference (§3.2).
    pub fn with_anchor(mut self, anchor: impl Into<String>) -> Result<Self, InvalidLink> {
        let anchor = anchor.into();
        if !is_uri_reference_chars(&anchor) {
            return Err(InvalidLink("anchor is not a URI reference"));
        }
        self.anchor = Some(anchor);
        Ok(self)
    }

    /// Sets the title. A printable ASCII title is sent as `title`; any
    /// other as `title*` in UTF-8 (§3.4.1).
    pub fn with_title(self, title: &str) -> Result<Self, InvalidLink> {
        self.with_attribute("title", title)
    }

    /// Sets the title with its language, sent as `title*` (§3.4.1).
    pub fn with_title_in(mut self, title: &str, language: &str) -> Result<Self, InvalidLink> {
        let value = ExtValue::new(title)
            .with_language(language)
            .map_err(|_| InvalidLink("invalid language tag"))?;
        self.set_attribute(TargetAttribute {
            name: "title".into(),
            value: value.value().into(),
            language: value.language().map(String::from),
        });
        Ok(self)
    }

    /// Sets the `type` attribute.
    pub fn with_media_type(self, media_type: &str) -> Result<Self, InvalidLink> {
        self.with_attribute("type", media_type)
    }

    /// Sets target attribute `name`, a token without `*`, `'` or `%`
    /// (§2.2), other than `rel` and `anchor`, replacing an attribute of that
    /// name; `hreflang` is added instead, since a link can have several,
    /// and must be a language tag. A value outside printable ASCII is sent
    /// as `name*` in UTF-8.
    pub fn with_attribute(mut self, name: &str, value: &str) -> Result<Self, InvalidLink> {
        let attribute = Self::checked_attribute(name, value)?;
        if attribute.name == "hreflang" {
            self.attributes.push(attribute);
        } else {
            self.set_attribute(attribute);
        }
        Ok(self)
    }

    /// Appends target attribute `name` after the checks of
    /// [`Link::with_attribute`], with the language of its value, if any,
    /// without replacing an attribute of that name: for callers whose
    /// names are already unique or repeatable, in O(1). A value with a
    /// language is sent as `name*` (RFC 8187).
    #[cfg_attr(
        not(any(feature = "link-template", feature = "linkset")),
        allow(dead_code)
    )]
    pub(crate) fn push_attribute_in(
        &mut self,
        name: &str,
        value: &str,
        language: Option<&str>,
    ) -> Result<(), InvalidLink> {
        let mut attribute = Self::checked_attribute(name, value)?;
        if let Some(language) = language {
            ExtValue::new("")
                .with_language(language)
                .map_err(|_| InvalidLink("invalid language tag"))?;
            attribute.language = Some(language.into());
        }
        self.attributes.push(attribute);
        Ok(())
    }

    /// Adds a relation type that [`Link::is_valid_rel`] accepted and the
    /// link does not have yet, in O(1).
    #[cfg_attr(not(feature = "linkset"), allow(dead_code))]
    pub(crate) fn push_rel(&mut self, rel: &str) {
        self.rel.push(rel.to_ascii_lowercase());
    }

    /// Sets target attribute `name`, replacing any of that name, after the
    /// checks of [`Link::push_attribute_in`].
    #[cfg_attr(not(feature = "linkset"), allow(dead_code))]
    pub(crate) fn set_attribute_in(
        &mut self,
        name: &str,
        value: &str,
        language: Option<&str>,
    ) -> Result<(), InvalidLink> {
        let mut probe = Self::default();
        probe.push_attribute_in(name, value, language)?;
        let attribute = probe.attributes.remove(0);
        self.set_attribute(attribute);
        Ok(())
    }

    /// Whether the target and anchor pass the checks of [`Link::new`] and
    /// [`Link::with_anchor`]: links read from a field are not checked.
    #[cfg_attr(not(feature = "linkset"), allow(dead_code))]
    pub(crate) fn is_buildable(&self) -> bool {
        is_uri_reference_chars(&self.target)
            && self.anchor.as_deref().is_none_or(is_uri_reference_chars)
    }

    /// Whether `attribute` passes the checks of [`Link::push_attribute_in`].
    #[cfg_attr(not(feature = "linkset"), allow(dead_code))]
    pub(crate) fn is_buildable_attribute(attribute: &TargetAttribute) -> bool {
        Self::checked_attribute(&attribute.name, &attribute.value).is_ok()
            && attribute
                .language
                .as_deref()
                .is_none_or(|l| ExtValue::new("").with_language(l).is_ok())
    }

    fn checked_attribute(name: &str, value: &str) -> Result<TargetAttribute, InvalidLink> {
        let name = name.to_ascii_lowercase();
        if !is_token(name.as_bytes())
            || name.contains(['*', '\'', '%'])
            || matches!(name.as_str(), "rel" | "anchor")
        {
            return Err(InvalidLink("invalid attribute name"));
        }
        if name == "hreflang" && ExtValue::new("").with_language(value).is_err() {
            return Err(InvalidLink("hreflang is not a language tag"));
        }
        Ok(TargetAttribute {
            name,
            value: value.into(),
            language: None,
        })
    }

    fn set_attribute(&mut self, attribute: TargetAttribute) {
        self.attributes.retain(|a| a.name != attribute.name);
        self.attributes.push(attribute);
    }

    /// The link-value as a field value.
    pub fn to_header_value(&self) -> HeaderValue {
        to_header_value(core::slice::from_ref(self))
    }

    fn write(&self, out: &mut String) {
        out.push('<');
        out.push_str(&self.target);
        out.push('>');
        if !self.rel.is_empty() {
            out.push_str("; rel=");
            write_quoted(out, &self.rel.join(" "));
        }
        if let Some(anchor) = &self.anchor {
            out.push_str("; anchor=");
            write_quoted(out, anchor);
        }
        // A `name*` replaces every plain `name` when parsed (Appendix B.2
        // step 16), so once one attribute of a name needs the extended
        // form, every attribute of that name is written in it.
        let needs_ext = |a: &TargetAttribute| {
            a.language.is_some() || !a.value.bytes().all(|b| matches!(b, 0x20..=0x7e))
        };
        let extended: BTreeSet<&str> = self
            .attributes
            .iter()
            .filter(|a| needs_ext(a))
            .map(|a| a.name.as_str())
            .collect();
        for a in &self.attributes {
            out.push_str("; ");
            out.push_str(&a.name);
            if !extended.contains(a.name.as_str()) {
                out.push('=');
                // Titles are quoted and other values sent as tokens when they
                // are, as senders did before RFC 8288 (§3).
                if a.name != "title" && is_token(a.value.as_bytes()) {
                    out.push_str(&a.value);
                } else {
                    write_quoted(out, &a.value);
                }
            } else {
                out.push_str("*=UTF-8'");
                if let Some(language) = &a.language {
                    out.push_str(language);
                }
                out.push('\'');
                crate::ext_value::encode_value_chars(out, &a.value);
            }
        }
    }
}

impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.write(&mut out);
        f.write_str(&out)
    }
}

/// Serializes links as one `Link` field value, separated by `", "`.
pub fn serialize(links: &[Link]) -> String {
    let mut out = String::new();
    for (i, link) in links.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        link.write(&mut out);
    }
    out
}

/// Serializes links as one `Link` field value.
pub fn to_header_value(links: &[Link]) -> HeaderValue {
    // Targets, anchors and relation types are URI characters, names are
    // tokens, values are printable ASCII inside quotes or percent-encoded.
    HeaderValue::from_vec(serialize(links).into_bytes()).unwrap_or_else(|_| {
        debug_assert!(false, "link serialized to an invalid field value");
        HeaderValue::from_static("")
    })
}

/// Writes a `quoted-string`, escaping `"` and `\`.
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

/// Whether `s` holds only characters of a URI reference (RFC 3986 §2):
/// unreserved, reserved and `%` followed by two hexadecimal digits.
fn is_uri_reference_chars(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            match b.get(i + 1..i + 3) {
                Some(&[h, l]) if h.is_ascii_hexdigit() && l.is_ascii_hexdigit() => i += 3,
                _ => return false,
            }
            continue;
        }
        let ok = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'/'
                    | b'?'
                    | b'#'
                    | b'['
                    | b']'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            );
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `rel` is a `relation-type` (RFC 8288 §3.3): a registered type,
/// letters folded to lowercase, or an absolute URI.
fn is_relation_type(rel: &str) -> bool {
    let b = rel.as_bytes();
    let registered = b.first().is_some_and(u8::is_ascii_alphabetic)
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
    // A URI (RFC 3986 §3): a scheme, `:` and URI characters.
    let uri = match rel.split_once(':') {
        Some((scheme, _)) => {
            scheme
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
                && scheme
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
                && is_uri_reference_chars(rel)
        }
        None => false,
    };
    registered || uri
}

/// A link, relation type or attribute that cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLink(&'static str);

impl fmt::Display for InvalidLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid link: {}", self.0)
    }
}

impl core::error::Error for InvalidLink {}
