//! The `Link-Template` field (RFC 9652): links whose targets are URI
//! Templates (RFC 6570), in a Structured Field (RFC 9651).
//!
//! ```
//! use hypertxt_core::link_template::LinkTemplate;
//! use hypertxt_core::uri_template::Variables;
//!
//! let templates = LinkTemplate::parse_lines([
//!     &b"\"/books/{book_id}/author\"; rel=\"author\"; anchor=\"#{book_id}\""[..],
//! ])?;
//! let mut vars = Variables::new();
//! vars.set("book_id", "42");
//! let link = templates[0].expand(&vars)?;
//! assert_eq!(link.to_string(), "</books/42/author>; rel=\"author\"; anchor=\"#42\"");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The field is a List of Strings, each a URI Template, with `rel`,
//! `anchor` (also a template), `var-base` and target attributes as
//! Parameters (§2). A field that is not a valid List is an error, which
//! RFC 9651 §4.2 asks the caller to treat as an absent field; a member that
//! RFC 9652 does not allow (not a String, a template that does not parse, a
//! `rel`, `anchor` or `var-base` that is not a String, or an attribute that
//! is neither a String nor a Display String) is skipped.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::header::HeaderValue;
use crate::link::Link;
use crate::sf::{self, BareItem, Item, Key, List, ListEntry};
use crate::uri_template::{ExpandError, UriTemplate, Variables};

/// One templated link of a `Link-Template` field (RFC 9652 §2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LinkTemplate {
    template: UriTemplate,
    rel: Vec<String>,
    anchor: Option<UriTemplate>,
    var_base: Option<String>,
    attributes: Vec<(Key, String)>,
}

impl LinkTemplate {
    /// A templated link to `template`, without relation types. The
    /// template must be printable ASCII, since the field carries it in a
    /// String (§2): percent-encode other characters first.
    pub fn new(template: UriTemplate) -> Result<Self, InvalidLinkTemplate> {
        if !is_printable_ascii(template.as_str()) {
            return Err(InvalidLinkTemplate("template is not printable ASCII"));
        }
        Ok(Self {
            template,
            rel: Vec::new(),
            anchor: None,
            var_base: None,
            attributes: Vec::new(),
        })
    }

    /// Parses a `Link-Template` field from its field lines, combined as
    /// RFC 9651 §4.2 requires.
    pub fn parse_lines<I>(lines: I) -> Result<Vec<Self>, sf::ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let list = List::parse_lines(lines)?;
        Ok(list.iter().filter_map(Self::from_entry).collect())
    }

    /// The templated link of a List member, if RFC 9652 allows it.
    fn from_entry(entry: &ListEntry) -> Option<Self> {
        let item = entry.as_item()?;
        let template = UriTemplate::parse(item.bare_item.as_string()?).ok()?;
        let mut link = Self::new(template).ok()?;
        for (key, value) in item.params.iter() {
            match key.as_str() {
                "rel" => {
                    link.rel = value
                        .as_string()?
                        .split(' ')
                        .filter(|r| !r.is_empty())
                        .map(str::to_ascii_lowercase)
                        .collect();
                }
                "anchor" => link.anchor = Some(UriTemplate::parse(value.as_string()?).ok()?),
                "var-base" => link.var_base = Some(String::from(value.as_string()?)),
                _ => {
                    let text = match value {
                        BareItem::String(s) | BareItem::DisplayString(s) => s.clone(),
                        _ => return None,
                    };
                    link.attributes.push((key.clone(), text));
                }
            }
        }
        Some(link)
    }

    /// The target template.
    pub fn template(&self) -> &UriTemplate {
        &self.template
    }

    /// The relation types, in lowercase.
    pub fn rel(&self) -> &[String] {
        &self.rel
    }

    /// The anchor template, which replaces the link context once expanded.
    pub fn anchor(&self) -> Option<&UriTemplate> {
        self.anchor.as_ref()
    }

    /// The `var-base` parameter (§2.1): a URI reference against which the
    /// variable names resolve to URIs that identify them; a result that is
    /// still relative resolves against the link context.
    pub fn var_base(&self) -> Option<&str> {
        self.var_base.as_deref()
    }

    /// The target attributes, in order.
    pub fn attributes(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.attributes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Adds a relation type, as [`Link::with_rel`] accepts it.
    pub fn with_rel(mut self, rel: &str) -> Result<Self, InvalidLinkTemplate> {
        Link::default()
            .with_rel(rel)
            .map_err(|_| InvalidLinkTemplate("invalid relation type"))?;
        let rel = rel.to_ascii_lowercase();
        if !self.rel.contains(&rel) {
            self.rel.push(rel);
        }
        Ok(self)
    }

    /// Sets the anchor template, which must be printable ASCII.
    pub fn with_anchor(mut self, anchor: UriTemplate) -> Result<Self, InvalidLinkTemplate> {
        if !is_printable_ascii(anchor.as_str()) {
            return Err(InvalidLinkTemplate("anchor is not printable ASCII"));
        }
        self.anchor = Some(anchor);
        Ok(self)
    }

    /// Sets `var-base`, a URI reference.
    pub fn with_var_base(mut self, var_base: &str) -> Result<Self, InvalidLinkTemplate> {
        Link::new(var_base).map_err(|_| InvalidLinkTemplate("var-base is not a URI reference"))?;
        self.var_base = Some(var_base.into());
        Ok(self)
    }

    /// Sets target attribute `key`, a Structured Field key other than
    /// `rel`, `anchor` and `var-base`. Values outside printable ASCII are
    /// sent as Display Strings (§2).
    pub fn with_attribute(mut self, key: &str, value: &str) -> Result<Self, InvalidLinkTemplate> {
        let key = Key::new(key).map_err(|_| InvalidLinkTemplate("invalid attribute key"))?;
        if matches!(key.as_str(), "rel" | "anchor" | "var-base") {
            return Err(InvalidLinkTemplate("reserved attribute key"));
        }
        self.attributes.retain(|(k, _)| *k != key);
        self.attributes.push((key, value.into()));
        Ok(self)
    }

    /// Expands the target and anchor templates into a link (§2). Target
    /// attributes whose key the `Link` field cannot carry (keys with `*`)
    /// are left out; a relative target or anchor still has to be resolved
    /// against the link context.
    pub fn expand(&self, vars: &Variables) -> Result<Link, ExpandLinkError> {
        let target = self.template.expand(vars)?;
        let mut link = Link::new(target).map_err(|_| ExpandLinkError::NotUri)?;
        for rel in &self.rel {
            link = link.with_rel(rel).map_err(|_| ExpandLinkError::NotUri)?;
        }
        if let Some(anchor) = &self.anchor {
            link = link
                .with_anchor(anchor.expand(vars)?)
                .map_err(|_| ExpandLinkError::NotUri)?;
        }
        for (key, value) in &self.attributes {
            if let Ok(with) = link.clone().with_attribute(key.as_str(), value) {
                link = with;
            }
        }
        Ok(link)
    }

    /// The List member of this templated link.
    fn to_item(&self) -> Item {
        let mut item = Item::new(BareItem::String(self.template.as_str().into()));
        let mut set = |key: &str, value: BareItem| {
            if let Ok(key) = Key::new(key) {
                item.params.insert(key, value);
            }
        };
        if !self.rel.is_empty() {
            set("rel", BareItem::String(self.rel.join(" ")));
        }
        if let Some(anchor) = &self.anchor {
            set("anchor", BareItem::String(anchor.as_str().into()));
        }
        if let Some(var_base) = &self.var_base {
            set("var-base", BareItem::String(var_base.clone()));
        }
        for (key, value) in &self.attributes {
            let printable = value.bytes().all(|b| matches!(b, 0x20..=0x7e));
            let bare = if printable {
                BareItem::String(value.clone())
            } else {
                BareItem::DisplayString(value.clone())
            };
            item.params.insert(key.clone(), bare);
        }
        item
    }
}

fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, 0x20..=0x7e))
}

/// Serializes templated links as a `Link-Template` field value, or `None`
/// for none, since the field is then omitted (RFC 9651 §4.1).
pub fn to_header_value(templates: &[LinkTemplate]) -> Option<HeaderValue> {
    let list: List = templates.iter().map(LinkTemplate::to_item).collect();
    // Templates, anchors and `var-base` are printable ASCII and keys valid
    // by construction, so only an empty list fails.
    list.to_header_value().ok()
}

impl fmt::Display for LinkTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_item().serialize() {
            Ok(s) => f.write_str(&s),
            Err(_) => Err(fmt::Error),
        }
    }
}

/// A relation type, attribute or `var-base` that cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLinkTemplate(&'static str);

impl fmt::Display for InvalidLinkTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid link template: {}", self.0)
    }
}

impl core::error::Error for InvalidLinkTemplate {}

/// A templated link that does not expand to a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpandLinkError {
    /// The template could not be expanded.
    Expand(ExpandError),
    /// The expansion is not a URI reference.
    NotUri,
}

impl From<ExpandError> for ExpandLinkError {
    fn from(e: ExpandError) -> Self {
        Self::Expand(e)
    }
}

impl fmt::Display for ExpandLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expand(e) => e.fmt(f),
            Self::NotUri => f.write_str("link template expanded to an invalid link"),
        }
    }
}

impl core::error::Error for ExpandLinkError {}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn parse(field: &str) -> Vec<LinkTemplate> {
        LinkTemplate::parse_lines([field]).unwrap()
    }

    #[test]
    fn rfc_9652_examples() {
        let t = parse("\"/{username}\"; rel=\"item\"");
        let mut vars = Variables::new();
        vars.set("username", "mnot");
        assert_eq!(
            t[0].expand(&vars).unwrap().to_string(),
            "</mnot>; rel=\"item\""
        );

        let t = parse("\"/books/{book_id}/author\"; rel=\"author\"; anchor=\"#{book_id}\"");
        assert_eq!(t[0].anchor().map(UriTemplate::as_str), Some("#{book_id}"));

        let t = parse("\"/author\"; rel=\"author\"; title=%\"Bj%c3%b6rn J%c3%a4rnsida\"");
        assert_eq!(
            t[0].attributes().collect::<Vec<_>>(),
            [("title", "Bj\u{f6}rn J\u{e4}rnsida")]
        );
        let link = t[0].expand(&Variables::new()).unwrap();
        assert_eq!(link.title(), Some("Bj\u{f6}rn J\u{e4}rnsida"));

        let t = parse(
            "\"/widgets/{widget_id}\"; rel=\"https://example.org/rel/widget\"; \
             var-base=\"https://example.org/vars/\"",
        );
        assert_eq!(t[0].var_base(), Some("https://example.org/vars/"));
        assert_eq!(t[0].rel(), ["https://example.org/rel/widget".to_string()]);
    }

    #[test]
    fn skips_members_rfc_9652_does_not_allow() {
        let t = parse(
            "token, \"{bad\", (\"/a\"), \"/b\"; rel=b, \"/c\"; anchor=?1, \"/d\"; x=1, \
             \"/e\"; rel=\"Next Prev\"",
        );
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].rel(), ["next".to_string(), "prev".to_string()]);
        assert!(LinkTemplate::parse_lines(["\"/a\","]).is_err());
        assert_eq!(
            LinkTemplate::parse_lines(Vec::<&str>::new()).unwrap(),
            vec![]
        );
    }

    #[test]
    fn builds_and_round_trips() {
        let t = LinkTemplate::new(UriTemplate::parse("/items{?page}").unwrap())
            .unwrap()
            .with_rel("Next")
            .unwrap()
            .with_anchor(UriTemplate::parse("#p{page}").unwrap())
            .unwrap()
            .with_var_base("/vars/")
            .unwrap()
            .with_attribute("title", "Seite \u{fc}")
            .unwrap()
            .with_attribute("type", "text/html")
            .unwrap();
        let value = to_header_value(core::slice::from_ref(&t)).unwrap();
        assert_eq!(
            value,
            "\"/items{?page}\";rel=\"next\";anchor=\"#p{page}\";var-base=\"/vars/\";\
             title=%\"Seite %c3%bc\";type=\"text/html\""
        );
        assert_eq!(
            LinkTemplate::parse_lines([value.as_bytes()]).unwrap(),
            vec![t.clone()]
        );
        let mut vars = Variables::new();
        vars.set("page", "2");
        assert_eq!(
            t.expand(&vars).unwrap().to_string(),
            "</items?page=2>; rel=\"next\"; anchor=\"#p2\"; title*=UTF-8''Seite%20%C3%BC; \
             type=\"text/html\""
        );
        assert_eq!(to_header_value(&[]), None);
        assert!(LinkTemplate::new(UriTemplate::parse("/caf\u{e9}").unwrap()).is_err());
        assert!(t.clone().with_rel("a b").is_err());
        assert!(t.clone().with_attribute("rel", "x").is_err());
        assert!(t.clone().with_attribute("Title", "x").is_err());
        assert!(t.with_var_base("a b").is_err());
    }
}
