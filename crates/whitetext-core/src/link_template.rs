//! The `Link-Template` field (RFC 9652): links whose targets are URI
//! Templates (RFC 6570), in a Structured Field (RFC 9651).
//!
//! ```
//! use whitetext_core::link_template::LinkTemplate;
//! use whitetext_core::uri_template::Variables;
//!
//! let templates = LinkTemplate::parse_lines([
//!     &b"\"/books/{book_id}/author\"; rel=\"author\"; anchor=\"#{book_id}\""[..],
//! ])?;
//! let mut vars = Variables::new();
//! vars.set("book_id", "42");
//! let link = templates[0].expand(&vars, 8192)?;
//! assert_eq!(link.to_string(), "</books/42/author>; rel=\"author\"; anchor=\"#42\"");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The field is a List of Strings, each a URI Template, with `rel`,
//! `anchor` (also a template), `var-base` and target attributes as
//! Parameters (§2). A field that is not a valid List, or that breaks a
//! rule of RFC 9652, is an error, and RFC 9651 §2.2 and §4.2 ask the
//! caller to ignore the whole field then.

use alloc::collections::BTreeSet;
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
    /// RFC 9651 §4.2 requires. A value that is not a List, or a member that
    /// breaks a rule of RFC 9652 §2 (not a String, not a valid URI Template,
    /// a `rel`, `anchor` or `var-base` that is not a String, a `rel` that is
    /// not a list of relation types, or an attribute that is neither a
    /// String nor a Display String), is an error: RFC 9651 §2.2 says the
    /// whole field is then ignored. Display Strings are accepted for ASCII
    /// attribute values too, which senders should send as Strings.
    pub fn parse_lines<I>(lines: I) -> Result<Vec<Self>, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let list = List::parse_lines(lines).map_err(ParseError::Syntax)?;
        list.iter().map(Self::from_entry).collect()
    }

    /// The templated link of a List member (§2).
    fn from_entry(entry: &ListEntry) -> Result<Self, ParseError> {
        let constraint = ParseError::Constraint;
        let item = entry.as_item().ok_or(constraint("inner list"))?;
        let template = item
            .bare_item
            .as_string()
            .ok_or(constraint("template is not a string"))?;
        let template =
            UriTemplate::parse(template).map_err(|_| constraint("invalid URI template"))?;
        let mut link = Self::new(template).map_err(|_| constraint("invalid URI template"))?;
        let mut rels = BTreeSet::new();
        for (key, value) in item.params.iter() {
            let string = || {
                value
                    .as_string()
                    .ok_or(constraint("parameter is not a string"))
            };
            match key.as_str() {
                "rel" => {
                    for rel in string()?.split(' ').filter(|r| !r.is_empty()) {
                        if !Link::is_valid_rel(rel) {
                            return Err(constraint("invalid relation type"));
                        }
                        let rel = rel.to_ascii_lowercase();
                        if rels.insert(rel.clone()) {
                            link.rel.push(rel);
                        }
                    }
                }
                "anchor" => {
                    let anchor = UriTemplate::parse(string()?)
                        .map_err(|_| constraint("invalid anchor template"))?;
                    link.anchor = Some(anchor);
                }
                "var-base" => link.var_base = Some(String::from(string()?)),
                _ => {
                    let text = match value {
                        BareItem::String(s) | BareItem::DisplayString(s) => s.clone(),
                        _ => return Err(constraint("attribute is not a string")),
                    };
                    link.attributes.push((key.clone(), text));
                }
            }
        }
        Ok(link)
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

    /// Expands the target and anchor templates into a link (§2), each to at
    /// most `max_len` bytes, since templates and values may come from a
    /// peer ([`UriTemplate::expand_with_limit`]). Target attributes that the
    /// `Link` field cannot carry (keys with `*`, or an `hreflang` that is
    /// not a language tag) are left out; a relative target or anchor still
    /// has to be resolved against the link context.
    pub fn expand(&self, vars: &Variables, max_len: usize) -> Result<Link, ExpandLinkError> {
        let target = self.template.expand_with_limit(vars, max_len)?;
        // Expansions hold URI characters only, and relation types were
        // checked when parsing or building.
        let mut link = Link::new(target).map_err(|_| ExpandLinkError::InvalidLink)?;
        for rel in &self.rel {
            link = link
                .with_rel(rel)
                .map_err(|_| ExpandLinkError::InvalidLink)?;
        }
        if let Some(anchor) = &self.anchor {
            link = link
                .with_anchor(anchor.expand_with_limit(vars, max_len)?)
                .map_err(|_| ExpandLinkError::InvalidLink)?;
        }
        // Keys are unique Structured Field keys, so nothing is replaced.
        for (key, value) in &self.attributes {
            let _ = link.push_attribute_in(key.as_str(), value, None);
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

/// A `Link-Template` field that RFC 9652 says to ignore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The value is not a Structured Field List (RFC 9651 §4.2).
    Syntax(sf::ParseError),
    /// A member breaks a rule of RFC 9652 §2.
    Constraint(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(e) => e.fmt(f),
            Self::Constraint(reason) => write!(f, "invalid link-template: {reason}"),
        }
    }
}

impl core::error::Error for ParseError {}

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
    /// The expansion is not a valid link.
    InvalidLink,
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
            Self::InvalidLink => f.write_str("link template expanded to an invalid link"),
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
            t[0].expand(&vars, 1000).unwrap().to_string(),
            "</mnot>; rel=\"item\""
        );

        let t = parse("\"/books/{book_id}/author\"; rel=\"author\"; anchor=\"#{book_id}\"");
        assert_eq!(t[0].anchor().map(UriTemplate::as_str), Some("#{book_id}"));

        let t = parse("\"/author\"; rel=\"author\"; title=%\"Bj%c3%b6rn J%c3%a4rnsida\"");
        assert_eq!(
            t[0].attributes().collect::<Vec<_>>(),
            [("title", "Bj\u{f6}rn J\u{e4}rnsida")]
        );
        let link = t[0].expand(&Variables::new(), 1000).unwrap();
        assert_eq!(link.title(), Some("Bj\u{f6}rn J\u{e4}rnsida"));

        let t = parse(
            "\"/widgets/{widget_id}\"; rel=\"https://example.org/rel/widget\"; \
             var-base=\"https://example.org/vars/\"",
        );
        assert_eq!(t[0].var_base(), Some("https://example.org/vars/"));
        assert_eq!(t[0].rel(), ["https://example.org/rel/widget".to_string()]);
    }

    #[test]
    fn a_member_rfc_9652_does_not_allow_invalidates_the_field() {
        for bad in [
            "token",
            "\"{bad\"",
            "(\"/a\")",
            "\"/b\"; rel=b",
            "\"/c\"; anchor=?1",
            "\"/c\"; anchor=\"{x\"",
            "\"/d\"; x=1",
            "\"/e\"; rel=\"a_b\"",
            "\"/f\"; var-base=@1",
            "\"/ok\", \"/g\"; x=1",
            "\"/a\",",
            "\"/caf%\"",
        ] {
            assert!(LinkTemplate::parse_lines([bad]).is_err(), "{bad}");
        }
        let t = parse("\"/e\"; rel=\"Next  Prev next\"; t=%\"ascii\"");
        assert_eq!(t[0].rel(), ["next".to_string(), "prev".to_string()]);
        assert_eq!(
            LinkTemplate::parse_lines(Vec::<&str>::new()).unwrap(),
            vec![]
        );
    }

    #[test]
    fn expansion_is_bounded_and_linear() {
        use core::fmt::Write;
        let mut field = String::from("\"{a}{a}{a}{a}\"");
        for i in 0..10_000 {
            let _ = write!(field, ";k{i}=\"x\"");
        }
        let t = parse(&field);
        let mut vars = Variables::new();
        vars.set("a", "0123456789");
        let link = t[0].expand(&vars, 100).unwrap();
        assert_eq!(link.attributes().len(), 10_000);
        assert!(t[0].expand(&vars, 39).is_err());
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
            t.expand(&vars, 1000).unwrap().to_string(),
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
