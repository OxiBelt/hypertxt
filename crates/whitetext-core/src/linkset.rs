//! Link sets (RFC 9264): documents that carry a set of links, as
//! `application/linkset` (the `Link` field syntax, with newlines) or as
//! `application/linkset+json`.
//!
//! ```
//! use whitetext_core::link::Link;
//! use whitetext_core::linkset;
//!
//! let json = br#"{ "linkset": [
//!     { "anchor": "https://example.net/bar",
//!       "item": [ {"href": "https://example.com/foo1"},
//!                 {"href": "https://example.com/foo2", "type": "text/html"} ] } ] }"#;
//! let links = linkset::parse_json(json)?;
//! assert_eq!(links.len(), 2);
//! assert_eq!(links[1].anchor(), Some("https://example.net/bar"));
//! assert!(links[1].has_rel("item"));
//! assert_eq!(links[1].media_type(), Some("text/html"));
//!
//! assert_eq!(
//!     linkset::to_text(&links),
//!     "<https://example.com/foo1>; rel=\"item\"; anchor=\"https://example.net/bar\",\n\
//!      <https://example.com/foo2>; rel=\"item\"; anchor=\"https://example.net/bar\"; type=\"text/html\""
//! );
//! assert_eq!(linkset::parse_json(linkset::to_json(&links).as_bytes())?, links);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! Both formats read into the [`Link`]s of the `link` module, one per
//! relation type, and are written from them, so a set converts between
//! the formats and the `Link` field (§4.2.5). RFC 8187 values, such as
//! `title*`, are decoded and encoded on the way (§4.2.4.2).
//!
//! Anchors and targets are returned as sent. A link set may be used
//! outside of the HTTP exchange it came in, so a relative reference must
//! be resolved against a context the application determines, and links
//! whose context it cannot determine should be ignored (§4, §6). A user
//! agent must process each link independently (§6).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::json::{self, Object, Value};
use crate::link::Link;

/// The media type of the `Link` field syntax format (§4.1).
pub const MEDIA_TYPE: &str = "application/linkset";

/// The media type of the JSON format (§4.2).
pub const JSON_MEDIA_TYPE: &str = "application/linkset+json";

/// Parses an `application/linkset` document (§4.1): the `Link` field
/// syntax, in which newlines may also separate. It is parsed as RFC 8288
/// Appendix B parses a field, so parsing stops at the first link that
/// does not parse.
pub fn parse_text(input: &[u8]) -> Vec<Link> {
    let field: Vec<u8> = input
        .iter()
        .map(|&b| if matches!(b, b'\r' | b'\n') { b' ' } else { b })
        .collect();
    Link::parse(&field)
}

/// Writes an `application/linkset` document (§4.1): the links as a `Link`
/// field value, one link per line. Links read from a `Link` field are
/// written as read; one with a non-ASCII target or anchor, which §4.1
/// forbids, should be left out by the caller.
pub fn to_text(links: &[Link]) -> String {
    let mut out = String::new();
    for (i, link) in links.iter().enumerate() {
        if i > 0 {
            out.push_str(",\n");
        }
        out.push_str(&link.to_string());
    }
    out
}

/// Parses an `application/linkset+json` document (§4.2): an object whose
/// `linkset` member is an array of link context objects. The links come
/// in document order, one per relation type and target.
///
/// A document that is not JSON (it must be UTF-8, §4.2) or has no
/// `linkset` array is an error. Inside it, a member that breaks the rules
/// of §4.2.2 to §4.2.4, such as a link target object without `href`, a
/// relation type or target that is not a URI reference or an attribute of
/// the wrong type, leaves out what it describes, and the rest is read;
/// other members of the top-level object are ignored (§4.2.5). An
/// extension attribute given as a string instead of an array, as in the
/// example of §7.2, is read as one value; so is a relation type whose
/// value is one link target object or one absolute target URI instead of
/// an array, as in the example of RFC 9727 §5.1. Attribute names other
/// than the target's `href` are case-insensitive, and a decoded `title*`
/// takes precedence over `title`, as in a `Link` field.
///
/// Each link copies its context's anchor and relation type. A document
/// whose links would copy more than about eight times its size in this
/// way, such as a long anchor shared by many targets, is refused with
/// [`ParseError::TooLarge`], so the caller's body size limit bounds
/// memory use.
pub fn parse_json(input: &[u8]) -> Result<Vec<Link>, ParseError> {
    let Value::Object(doc) = Value::parse(input).map_err(ParseError::Json)? else {
        return Err(ParseError::NoLinkset);
    };
    let contexts = doc
        .get("linkset")
        .and_then(Value::as_array)
        .ok_or(ParseError::NoLinkset)?;
    // Each link copies its context's anchor and relation type, so a long
    // anchor shared by many short targets would multiply the input; bound
    // the copies by a multiple of the input.
    let mut budget = COPY_FACTOR
        .saturating_mul(input.len())
        .saturating_add(COPY_SLACK);
    let mut links = Vec::new();
    for context in contexts {
        let Some(context) = context.as_object() else {
            continue;
        };
        let anchor = match context.get("anchor") {
            None => None,
            Some(Value::String(anchor)) => Some(anchor.as_str()),
            Some(_) => continue,
        };
        for (rel, targets) in context.iter() {
            if rel.eq_ignore_ascii_case("anchor") || !Link::is_valid_rel(rel) {
                continue;
            }
            let copy = rel.len() + anchor.map_or(0, str::len);
            let one = core::slice::from_ref(targets);
            let targets = match targets {
                Value::Array(targets) => targets.as_slice(),
                Value::Object(_) | Value::String(_) => one,
                _ => continue,
            };
            for target in targets {
                let link = match target {
                    Value::Object(t) => link(anchor, rel, t),
                    // A bare absolute target URI, as in the example of
                    // RFC 9727 §5.1; other strings may be metadata.
                    Value::String(href) if has_scheme(href) => bare_link(anchor, rel, href),
                    _ => None,
                };
                if let Some(link) = link {
                    budget = budget.checked_sub(copy).ok_or(ParseError::TooLarge)?;
                    links.push(link);
                }
            }
        }
    }
    Ok(links)
}

/// How many times its size a document may copy into anchors and relation
/// types, plus a fixed allowance for small documents.
const COPY_FACTOR: usize = 8;
const COPY_SLACK: usize = 64 * 1024;

/// Whether `s` starts with a URI scheme and `:` (RFC 3986 §3.1).
fn has_scheme(s: &str) -> bool {
    s.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    })
}

/// The link to `href` without target attributes.
fn bare_link(anchor: Option<&str>, rel: &str, href: &str) -> Option<Link> {
    let mut link = Link::new(href).ok()?;
    if let Some(anchor) = anchor {
        link = link.with_anchor(anchor).ok()?;
    }
    link.push_rel(rel);
    Some(link)
}

/// The link of a link target object (§4.2.3), or `None` if it breaks the
/// rules of §4.2.3 and §4.2.4.
fn link(anchor: Option<&str>, rel: &str, target: &Object) -> Option<Link> {
    let mut link = bare_link(anchor, rel, target.get("href")?.as_str()?)?;
    // The once-only attributes already set from their `*` form.
    let mut starred: Vec<String> = Vec::new();
    for (name, value) in target.iter() {
        // The target's own member, which JSON names with case (§4.2.3).
        if name == "href" {
            continue;
        }
        // Attribute names are case-insensitive (RFC 8288 §3), and a `Link`
        // keeps them in lowercase: `TITLE` is `title` and only once.
        let name = name.to_ascii_lowercase();
        let name = name.as_str();
        match (name, value) {
            // Not repeatable, so a string (§4.2.4.1); `media*`, `title*`
            // and `type*` take precedence over the plain form, as in a
            // `Link` field (RFC 8288 §3.4.1), and only their first value
            // counts.
            ("media" | "title" | "type", Value::String(v)) => {
                if link.attribute(name).is_none() {
                    link.push_attribute_in(name, v, None).ok()?;
                }
            }
            ("media" | "title" | "type", _) => return None,
            // §4.2.4.3 wants an array, but the example of §7.2 gives
            // `datetime` as a string: read it as one value.
            (_, Value::String(v)) if !name.ends_with('*') => {
                link.push_attribute_in(name, v, None).ok()?;
            }
            // Every other attribute is an array (§4.2.4.1, §4.2.4.3) of
            // strings, or of objects for a name with `*` (§4.2.4.2).
            (_, Value::Array(values)) => {
                let (name, ext) = match name.strip_suffix('*') {
                    Some(base) => (base, true),
                    None => (name, false),
                };
                for value in values {
                    let (value, language) = if ext {
                        let o = value.as_object()?;
                        let language = match o.get("language") {
                            None => None,
                            Some(l) => Some(l.as_str()?).filter(|l| !l.is_empty()),
                        };
                        (o.get("value")?.as_str()?, language)
                    } else {
                        (value.as_str()?, None)
                    };
                    if ext && matches!(name, "media" | "title" | "type") {
                        if !starred.iter().any(|s| s == name) {
                            link.set_attribute_in(name, value, language).ok()?;
                            starred.push(String::from(name));
                        }
                        continue;
                    }
                    link.push_attribute_in(name, value, language).ok()?;
                }
            }
            _ => return None,
        }
    }
    Some(link)
}

/// Writes an `application/linkset+json` document (§4.2). Links with the
/// same anchor share a link context object, in the order of their first
/// link, and links with the same relation type in it share its array. A
/// link without relation types cannot be represented and is left out.
///
/// `hreflang` and extension attributes become arrays, `media`, `title`
/// and `type` strings; an attribute with a language becomes `name*` with
/// `value` and `language` (§4.2.4). The relation type `anchor`, attributes
/// named `href`, and what [`parse_json`] would refuse (links with a target,
/// anchor or relation type that is not a URI reference or relation type,
/// attributes with invalid names, language tags, `hreflang` values or
/// noncharacters, which I-JSON forbids) are left out too, so the document
/// reads back. Links read from a `Link` field are not checked, so this can
/// matter for them.
///
/// The output can be much larger than the links: each relation type of a
/// link repeats its target object (§4.2.2), so a link with many relation
/// types and long attributes multiplies. Bound the links of an untrusted
/// field before converting them.
pub fn to_json(links: &[Link]) -> String {
    let mut contexts: Vec<Context<'_>> = Vec::new();
    let mut context_index: BTreeMap<Option<&str>, usize> = BTreeMap::new();
    let mut rel_index: BTreeMap<(usize, &str), usize> = BTreeMap::new();
    for link in links {
        // What `parse_json` would refuse is left out, so the document reads
        // back (§4.2.2, §4.2.3).
        if !link.is_buildable() {
            continue;
        }
        let c = *context_index.entry(link.anchor()).or_insert_with(|| {
            contexts.push((link.anchor(), Vec::new()));
            contexts.len() - 1
        });
        let target = Value::Object(target_object(link));
        // `anchor` names the context's own member (§4.2.2).
        let rels = link.rel().iter();
        for rel in rels.filter(|r| *r != "anchor" && Link::is_valid_rel(r)) {
            let rels = &mut contexts[c].1;
            let r = *rel_index.entry((c, rel.as_str())).or_insert_with(|| {
                rels.push((rel.as_str(), Vec::new()));
                rels.len() - 1
            });
            rels[r].1.push(target.clone());
        }
    }
    let mut array = Vec::new();
    for (anchor, rels) in contexts {
        if rels.is_empty() {
            continue;
        }
        let mut context = Object::new();
        if let Some(anchor) = anchor {
            context.insert("anchor", anchor);
        }
        for (rel, targets) in rels {
            context.insert(rel, targets);
        }
        array.push(Value::Object(context));
    }
    let mut doc = Object::new();
    doc.insert("linkset", array);
    Value::Object(doc).to_json()
}

/// A link context object being built: its anchor and, per relation type,
/// its link target objects.
type Context<'a> = (Option<&'a str>, Vec<(&'a str, Vec<Value>)>);

/// The link target object of `link` (§4.2.3, §4.2.4).
fn target_object(link: &Link) -> Object {
    let mut o = Object::new();
    o.insert("href", link.target());
    for a in link.attributes() {
        let name = a.name();
        if !Link::is_buildable_attribute(a) || a.value().chars().any(json::is_noncharacter) {
            continue;
        }
        match (name, a.language()) {
            // The target's own member; JSON cannot carry such an attribute.
            ("href", _) => {}
            // Not repeatable: the first one counts (RFC 8288 §3.4.1).
            ("media" | "title" | "type", None) => {
                if !o.contains_key(name) {
                    o.insert(name, a.value());
                }
            }
            (_, None) => push(&mut o, String::from(name), Value::from(a.value())),
            (_, Some(language)) => {
                let mut v = Object::new();
                v.insert("value", a.value());
                v.insert("language", language);
                push(&mut o, alloc::format!("{name}*"), Value::Object(v));
            }
        }
    }
    o
}

/// Appends `value` to the array member `name` of `o`.
fn push(o: &mut Object, name: String, value: Value) {
    match o.get_mut(&name) {
        Some(Value::Array(values)) => values.push(value),
        _ => {
            o.insert(name, alloc::vec![value]);
        }
    }
}

/// An `application/linkset+json` document that cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The document is not JSON.
    Json(json::ParseError),
    /// The document is not an object with a `linkset` array (§4.2.1).
    NoLinkset,
    /// The links would take more than a few times the document's size,
    /// because many targets share a long anchor or relation type.
    TooLarge,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => e.fmt(f),
            Self::NoLinkset => f.write_str("document has no linkset array"),
            Self::TooLarge => f.write_str("link set expands too much"),
        }
    }
}

impl core::error::Error for ParseError {}

#[cfg(test)]
mod tests;
