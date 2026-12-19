//! The `DAV:basicsearch` grammar (RFC 5323 §5.2): reading and writing.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::webdav::Depth;
use crate::webdav::body::{BodyError, expect, href, required, single, text_element, value_text};
use crate::webdav::xml::{Element, Name, Node};

/// The deepest nesting of operators read; deeper conditions are refused.
const MAX_NESTING: usize = 64;

/// `xsi:type` (XML Schema Part 1 §2.6.1).
fn xsi_type() -> Name {
    Name::new("http://www.w3.org/2001/XMLSchema-instance", "type")
}

/// A `DAV:basicsearch` query (RFC 5323 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicSearch {
    /// `DAV:select`: the properties to report.
    pub select: Select,
    /// `DAV:from`: one or more scopes.
    pub from: Vec<Scope>,
    /// `DAV:where`: the condition, if any; without one every resource
    /// in scope matches.
    pub condition: Option<Expr>,
    /// `DAV:orderby`: the comparisons that order the results, the most
    /// significant first.
    pub order_by: Vec<Order>,
    /// `DAV:limit`/`DAV:nresults`: the most responses the client wants.
    pub limit: Option<u64>,
}

/// `DAV:select` (RFC 5323 §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Select {
    /// `DAV:allprop`.
    AllProp,
    /// `DAV:prop`: the named properties.
    Prop(Vec<Name>),
}

/// A `DAV:scope` (RFC 5323 §5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// The URI reference; a relative one is relative to the request URI
    /// (§5.4.1).
    pub href: String,
    /// How deep the scope goes below a collection.
    pub depth: Depth,
    /// `DAV:include-versions`: the versions of version-controlled
    /// resources in scope too.
    pub include_versions: bool,
}

/// A search condition (RFC 5323 §5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// `DAV:and`, of one or more operands.
    And(Vec<Expr>),
    /// `DAV:or`, of one or more operands.
    Or(Vec<Expr>),
    /// `DAV:not`.
    Not(Box<Expr>),
    /// `DAV:eq`, `DAV:lt`, `DAV:lte`, `DAV:gt` or `DAV:gte` (§5.8,
    /// §5.9).
    Compare {
        /// The operator.
        op: Compare,
        /// The property.
        property: Name,
        /// The value compared with.
        literal: Literal,
        /// The `caseless` attribute, if given (§5.18).
        caseless: Option<bool>,
    },
    /// `DAV:is-collection` (§5.13).
    IsCollection,
    /// `DAV:is-defined` (§5.14).
    IsDefined(Name),
    /// `DAV:language-defined` (§5.12.1).
    LanguageDefined(Name),
    /// `DAV:language-matches` (§5.12.2): the property and a language.
    LanguageMatches(Name, String),
    /// `DAV:like` (§5.15): the property and a pattern.
    Like {
        /// The property.
        property: Name,
        /// The pattern, with `%`, `_` and `\` escapes. The reader refuses
        /// a malformed one (a `\` before anything but `%`, `_` or `\`).
        pattern: String,
        /// The `caseless` attribute, if given.
        caseless: Option<bool>,
    },
    /// `DAV:contains` (§5.16): a phrase searched in the content.
    Contains(String),
    /// An operator this grammar does not define, kept for a 422 answer.
    Unknown(Name),
}

/// A relational operator (RFC 5323 §5.8, §5.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Compare {
    /// `DAV:eq`.
    Eq,
    /// `DAV:lt`.
    Lt,
    /// `DAV:lte`.
    Lte,
    /// `DAV:gt`.
    Gt,
    /// `DAV:gte`.
    Gte,
}

impl Compare {
    const ALL: [(Self, &'static str); 5] = [
        (Self::Eq, "eq"),
        (Self::Lt, "lt"),
        (Self::Lte, "lte"),
        (Self::Gt, "gt"),
        (Self::Gte, "gte"),
    ];

    fn local(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(op, _)| *op == self)
            .map_or("eq", |(_, local)| local)
    }
}

/// A value in a comparison (RFC 5323 §5.10, §5.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Literal {
    /// `DAV:literal`: text, whitespace included.
    Text(String),
    /// `DAV:typed-literal`: text and its `xsi:type` as written, a
    /// qualified name such as `xs:integer`, if given. Its prefix refers
    /// to the namespace declarations of the request it came from, which
    /// [`BasicSearch::to_element`] does not write.
    Typed(String, Option<String>),
}

impl Literal {
    /// The text of the literal.
    pub fn text(&self) -> &str {
        match self {
            Self::Text(text) | Self::Typed(text, _) => text,
        }
    }
}

/// One `DAV:order` (RFC 5323 §5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    /// What is compared.
    pub key: OrderKey,
    /// `DAV:descending`; ascending by default.
    pub descending: bool,
    /// The `caseless` attribute, if given.
    pub caseless: Option<bool>,
}

/// What a `DAV:order` compares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderKey {
    /// A property.
    Property(Name),
    /// `DAV:score`, the relevance of `DAV:contains` (§5.16.2).
    Score,
}

impl BasicSearch {
    /// Reads the `DAV:basicsearch` of a `DAV:query-schema-discovery`
    /// request (RFC 5323 §4.1.1), which names only the scopes: its
    /// `DAV:from`. Other children are ignored.
    pub fn discovery_scopes(element: &Element) -> Result<Vec<Scope>, BodyError> {
        expect(element, "basicsearch")?;
        scopes(element)
    }

    /// Reads a `DAV:basicsearch` element. A `DAV:select` must hold one of
    /// `DAV:allprop` and `DAV:prop`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "basicsearch")?;
        let select = required(element, "select")?;
        let select = match (single(select, "allprop")?, single(select, "prop")?) {
            (Some(_), None) => Select::AllProp,
            (None, Some(prop)) => Select::Prop(prop.elements().map(|e| e.name.clone()).collect()),
            _ => return Err(BodyError::Invalid("select")),
        };
        let scopes = scopes(element)?;
        let condition = match single(element, "where")? {
            Some(condition) => Some(Expr::from_element(only_child(condition, "where")?, 0)?),
            None => None,
        };
        let order_by = match single(element, "orderby")? {
            Some(order_by) => {
                let orders: Vec<Order> = order_by
                    .elements()
                    .filter(|e| e.name.is_dav("order"))
                    .map(Order::from_element)
                    .collect::<Result<_, _>>()?;
                if orders.is_empty() {
                    return Err(BodyError::Invalid("orderby"));
                }
                orders
            }
            None => Vec::new(),
        };
        let limit = match single(element, "limit")? {
            Some(limit) => {
                let n = value_text(required(limit, "nresults")?);
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BodyError::Invalid("nresults"));
                }
                Some(n.parse().unwrap_or(u64::MAX))
            }
            None => None,
        };
        Ok(Self {
            select,
            from: scopes,
            condition,
            order_by,
            limit,
        })
    }

    /// The `DAV:basicsearch` element.
    pub fn to_element(&self) -> Element {
        let select = match &self.select {
            Select::AllProp => Element::new(Name::dav("allprop")),
            Select::Prop(names) => prop(names),
        };
        let mut root = Element::new(super::BASICSEARCH)
            .with_child(Element::new(Name::dav("select")).with_child(select));
        let mut from = Element::new(Name::dav("from"));
        for scope in &self.from {
            let mut element = Element::new(Name::dav("scope"))
                .with_child(href(scope.href.as_str()))
                .with_child(text_element("depth", scope.depth.as_str()));
            if scope.include_versions {
                element = element.with_child(Element::new(Name::dav("include-versions")));
            }
            from.children.push(Node::Element(element));
        }
        root = root.with_child(from);
        if let Some(condition) = &self.condition {
            root = root
                .with_child(Element::new(Name::dav("where")).with_child(condition.to_element()));
        }
        if !self.order_by.is_empty() {
            let mut order_by = Element::new(Name::dav("orderby"));
            for order in &self.order_by {
                order_by.children.push(Node::Element(order.to_element()));
            }
            root = root.with_child(order_by);
        }
        if let Some(n) = self.limit {
            root = root.with_child(
                Element::new(Name::dav("limit"))
                    .with_child(text_element("nresults", alloc::format!("{n}"))),
            );
        }
        root
    }
}

impl Scope {
    fn from_element(element: &Element) -> Result<Self, BodyError> {
        let uri = value_text(required(element, "href")?);
        if uri.is_empty() {
            return Err(BodyError::Invalid("href"));
        }
        let depth = Depth::parse(value_text(required(element, "depth")?).as_bytes())
            .map_err(|_| BodyError::Invalid("depth"))?;
        Ok(Self {
            href: uri,
            depth,
            include_versions: single(element, "include-versions")?.is_some(),
        })
    }
}

impl Expr {
    fn from_element(element: &Element, nesting: usize) -> Result<Self, BodyError> {
        if nesting >= MAX_NESTING {
            return Err(BodyError::Invalid("where"));
        }
        let name = &element.name;
        if name.namespace.as_deref() != Some(crate::webdav::xml::DAV_NAMESPACE) {
            return Ok(Self::Unknown(name.clone()));
        }
        let operands = || -> Result<Vec<Expr>, BodyError> {
            let operands: Vec<Expr> = element
                .elements()
                .map(|e| Expr::from_element(e, nesting + 1))
                .collect::<Result<_, _>>()?;
            if operands.is_empty() {
                return Err(BodyError::Invalid("operand"));
            }
            Ok(operands)
        };
        Ok(match &*name.local {
            "and" => Self::And(operands()?),
            "or" => Self::Or(operands()?),
            "not" => Self::Not(Box::new(Self::from_element(
                only_child(element, "not")?,
                nesting + 1,
            )?)),
            "is-collection" => Self::IsCollection,
            "is-defined" => Self::IsDefined(property(element)?),
            "language-defined" => Self::LanguageDefined(property(element)?),
            "language-matches" => {
                Self::LanguageMatches(property(element)?, pcdata(required(element, "literal")?)?)
            }
            "like" => {
                let pattern = pcdata(required(element, "literal")?)?;
                if !is_like_pattern(&pattern) {
                    return Err(BodyError::Invalid("like"));
                }
                Self::Like {
                    property: property(element)?,
                    pattern,
                    caseless: caseless(element)?,
                }
            }
            "contains" => Self::Contains(element.text()),
            local => match Compare::ALL.iter().find(|(_, l)| *l == local) {
                Some(&(op, _)) => Self::Compare {
                    op,
                    property: property(element)?,
                    literal: literal(element)?,
                    caseless: caseless(element)?,
                },
                None => Self::Unknown(name.clone()),
            },
        })
    }

    /// The operator element.
    pub fn to_element(&self) -> Element {
        let with_caseless = |element: Element, caseless: &Option<bool>| match caseless {
            Some(yes) => {
                element.with_attribute(Name::local("caseless"), if *yes { "yes" } else { "no" })
            }
            None => element,
        };
        match self {
            Self::And(operands) | Self::Or(operands) => {
                let local = if matches!(self, Self::And(_)) {
                    "and"
                } else {
                    "or"
                };
                let mut element = Element::new(Name::dav(local));
                for operand in operands {
                    element.children.push(Node::Element(operand.to_element()));
                }
                element
            }
            Self::Not(operand) => Element::new(Name::dav("not")).with_child(operand.to_element()),
            Self::Compare {
                op,
                property,
                literal,
                caseless,
            } => {
                let literal = match literal {
                    Literal::Text(text) => text_element("literal", text.as_str()),
                    Literal::Typed(text, kind) => {
                        let element = text_element("typed-literal", text.as_str());
                        match kind {
                            Some(kind) => element.with_attribute(xsi_type(), kind.as_str()),
                            None => element,
                        }
                    }
                };
                let element = Element::new(Name::dav(op.local()))
                    .with_child(prop(core::slice::from_ref(property)))
                    .with_child(literal);
                with_caseless(element, caseless)
            }
            Self::IsCollection => Element::new(Name::dav("is-collection")),
            Self::IsDefined(property) | Self::LanguageDefined(property) => {
                let local = if matches!(self, Self::IsDefined(_)) {
                    "is-defined"
                } else {
                    "language-defined"
                };
                Element::new(Name::dav(local)).with_child(prop(core::slice::from_ref(property)))
            }
            Self::LanguageMatches(property, language) => {
                Element::new(Name::dav("language-matches"))
                    .with_child(prop(core::slice::from_ref(property)))
                    .with_child(text_element("literal", language.as_str()))
            }
            Self::Like {
                property,
                pattern,
                caseless,
            } => with_caseless(
                Element::new(Name::dav("like"))
                    .with_child(prop(core::slice::from_ref(property)))
                    .with_child(text_element("literal", pattern.as_str())),
                caseless,
            ),
            Self::Contains(phrase) => text_element("contains", phrase.as_str()),
            Self::Unknown(name) => Element::new(name.clone()),
        }
    }
}

impl Order {
    fn from_element(element: &Element) -> Result<Self, BodyError> {
        let key = match (single(element, "prop")?, single(element, "score")?) {
            (Some(_), None) => OrderKey::Property(property(element)?),
            (None, Some(_)) => OrderKey::Score,
            _ => return Err(BodyError::Invalid("order")),
        };
        let ascending = single(element, "ascending")?.is_some();
        let descending = single(element, "descending")?.is_some();
        if ascending && descending {
            return Err(BodyError::Invalid("order"));
        }
        Ok(Self {
            key,
            descending,
            caseless: caseless(element)?,
        })
    }

    fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("order")).with_child(match &self.key {
            OrderKey::Property(name) => prop(core::slice::from_ref(name)),
            OrderKey::Score => Element::new(Name::dav("score")),
        });
        if self.descending {
            element = element.with_child(Element::new(Name::dav("descending")));
        }
        if let Some(yes) = self.caseless {
            element =
                element.with_attribute(Name::local("caseless"), if yes { "yes" } else { "no" });
        }
        element
    }
}

/// The only child element of `element`.
fn only_child<'e>(element: &'e Element, what: &'static str) -> Result<&'e Element, BodyError> {
    let mut children = element.elements();
    match (children.next(), children.next()) {
        (Some(child), None) => Ok(child),
        _ => Err(BodyError::Invalid(what)),
    }
}

/// The one property named in the `DAV:prop` of `element`.
fn property(element: &Element) -> Result<Name, BodyError> {
    Ok(only_child(required(element, "prop")?, "prop")?.name.clone())
}

/// The `DAV:literal` or `DAV:typed-literal` of a comparison.
fn literal(element: &Element) -> Result<Literal, BodyError> {
    match (
        single(element, "literal")?,
        single(element, "typed-literal")?,
    ) {
        (Some(text), None) => Ok(Literal::Text(pcdata(text)?)),
        (None, Some(typed)) => Ok(Literal::Typed(
            pcdata(typed)?,
            typed.attribute(&xsi_type()).map(String::from),
        )),
        _ => Err(BodyError::Invalid("literal")),
    }
}

/// The text of a `#PCDATA` element such as `DAV:literal`; one with
/// element children is refused.
fn pcdata(element: &Element) -> Result<String, BodyError> {
    if element.elements().next().is_some() {
        return Err(BodyError::Invalid("literal"));
    }
    Ok(element.text())
}

/// Whether a `DAV:like` pattern is well formed: every `\` escapes `%`,
/// `_` or `\` (RFC 5323 §5.15.1).
pub(super) fn is_like_pattern(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && !matches!(chars.next(), Some('%' | '_' | '\\')) {
            return false;
        }
    }
    true
}

/// The `DAV:scope`s of the `DAV:from` of a `DAV:basicsearch`: at least
/// one.
fn scopes(element: &Element) -> Result<Vec<Scope>, BodyError> {
    let scopes: Vec<Scope> = required(element, "from")?
        .elements()
        .filter(|e| e.name.is_dav("scope"))
        .map(Scope::from_element)
        .collect::<Result<_, _>>()?;
    if scopes.is_empty() {
        return Err(BodyError::Invalid("from"));
    }
    Ok(scopes)
}

/// The `caseless` attribute: `yes`, `no` or absent (§5.18).
fn caseless(element: &Element) -> Result<Option<bool>, BodyError> {
    match element.attribute(&Name::local("caseless")) {
        None => Ok(None),
        Some("yes") => Ok(Some(true)),
        Some("no") => Ok(Some(false)),
        Some(_) => Err(BodyError::Invalid("caseless")),
    }
}

/// A `DAV:prop` with an empty element for each name.
fn prop(names: &[Name]) -> Element {
    let mut prop = Element::new(Name::dav("prop"));
    for name in names {
        prop.children
            .push(Node::Element(Element::new(name.clone())));
    }
    prop
}
