//! WebDAV `SEARCH` (RFC 5323), without I/O.
//!
//! A `SEARCH` request asks a search arbiter (any resource) to run a
//! query: its body is a `DAV:searchrequest` naming the query grammar by
//! its child element, or a `DAV:query-schema-discovery` asking what a
//! grammar can query ([`SearchRequest`], §2.2, §4). The answer is a 207
//! (Multi-Status) with a response with properties for each matching
//! resource; an empty answer is allowed (§2.3), and a server that stops
//! early reports 507 (Insufficient Storage) for the arbiter's own URI
//! (§2.3.1). Servers list their grammars in the `DASL` field of `OPTIONS`
//! ([`parse_dasl`], [`dasl_value`]) and in `DAV:supported-query-grammar-set`
//! ([`SupportedQueryGrammarSet`]).
//!
//! The one grammar RFC 5323 defines, `DAV:basicsearch`, is in
//! [`BasicSearch`]: a selection of properties, scopes with a depth,
//! a condition in three-valued logic ([`Expr`], [`Truth`]), an order
//! and a limit. [`BasicSearch::evaluate`] and [`BasicSearch::sort`] run
//! it over the caller's [`Candidate`]s, and [`BasicSearchSchema`]
//! describes what a server supports (§5.19). Operators a server does not
//! support, such as `DAV:typed-literal` (whose `xsi:type` is a qualified
//! name that this module cannot resolve) or `DAV:contains` without a
//! text index, fail with [`Unsupported`], for a 422 (Unprocessable
//! Entity) answer (§5.5.2).

use alloc::string::String;
use alloc::vec::Vec;

use crate::webdav::body::{BodyError, expect};
use crate::webdav::xml::{self, Element, Limits, Name, Node};
use crate::webdav::{ComplianceClass, InvalidValue, parse_dav};

mod basic;
mod eval;
mod schema;

pub use basic::{BasicSearch, Compare, Expr, Literal, Order, OrderKey, Scope, Select};
pub use eval::{Candidate, MAX_LIKE_PATTERN, Truth, Unsupported};
pub use schema::{
    BasicSearchSchema, OpDesc, Operand, PropDesc, QuerySchema, query_schema_response,
};

/// `DAV:basicsearch`, the grammar of RFC 5323 §5.
pub const BASICSEARCH: Name = Name::dav("basicsearch");
/// The URI of `DAV:basicsearch` in the `DASL` field.
pub const BASICSEARCH_URI: &str = "DAV:basicsearch";
/// `DAV:supported-query-grammar-set` (§3.3), a protected property.
pub const SUPPORTED_QUERY_GRAMMAR_SET: Name = Name::dav("supported-query-grammar-set");
/// `DAV:search-grammar-discovery-supported` (§2.2.2).
pub const SEARCH_GRAMMAR_DISCOVERY_SUPPORTED: Name =
    Name::dav("search-grammar-discovery-supported");
/// `DAV:search-grammar-supported` (§2.2.2).
pub const SEARCH_GRAMMAR_SUPPORTED: Name = Name::dav("search-grammar-supported");
/// `DAV:search-multiple-scope-supported` (§2.2.2).
pub const SEARCH_MULTIPLE_SCOPE_SUPPORTED: Name = Name::dav("search-multiple-scope-supported");
/// `DAV:search-scope-valid` (§2.2.2), with 409 (Conflict); it may hold a
/// `DAV:response` saying why.
pub const SEARCH_SCOPE_VALID: Name = Name::dav("search-scope-valid");

/// The body of a `SEARCH` request (RFC 5323 §2.2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchRequest {
    /// `DAV:searchrequest`: a query, the element of its grammar.
    Search(Element),
    /// `DAV:query-schema-discovery`: the schema of a grammar, named by
    /// its element (§4).
    QuerySchemaDiscovery(Element),
}

impl SearchRequest {
    /// Parses a request body: its root holds exactly one element, the
    /// grammar.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let root = xml::parse(body, limits)?;
        let search = root.name.is_dav("searchrequest");
        if !search && !root.name.is_dav("query-schema-discovery") {
            return Err(BodyError::Invalid("searchrequest"));
        }
        let mut grammars = root.elements();
        let grammar = grammars
            .next()
            .ok_or(BodyError::Invalid("searchrequest"))?
            .clone();
        if grammars.next().is_some() {
            return Err(BodyError::Invalid("searchrequest"));
        }
        Ok(if search {
            Self::Search(grammar)
        } else {
            Self::QuerySchemaDiscovery(grammar)
        })
    }

    /// The grammar element.
    pub fn grammar(&self) -> &Element {
        match self {
            Self::Search(grammar) | Self::QuerySchemaDiscovery(grammar) => grammar,
        }
    }

    /// The request element.
    pub fn to_element(&self) -> Element {
        let root = match self {
            Self::Search(_) => "searchrequest",
            Self::QuerySchemaDiscovery(_) => "query-schema-discovery",
        };
        Element::new(Name::dav(root)).with_child(self.grammar().clone())
    }
}

/// Parses a `DASL` field value (RFC 5323 §3.2): a list of `Coded-URL`s,
/// the URIs of the supported grammars.
pub fn parse_dasl(value: &[u8]) -> Result<Vec<String>, InvalidValue> {
    let mut uris = Vec::new();
    for class in parse_dav(value)? {
        match class {
            ComplianceClass::CodedUrl(uri) => uris.push(uri),
            ComplianceClass::Token(_) => return Err(InvalidValue),
        }
    }
    if uris.is_empty() {
        return Err(InvalidValue);
    }
    Ok(uris)
}

/// The `DASL` field value for `uris`.
pub fn dasl_value(uris: &[&str]) -> String {
    let mut value = String::new();
    for (i, uri) in uris.iter().enumerate() {
        if i > 0 {
            value.push_str(", ");
        }
        value.push('<');
        value.push_str(uri);
        value.push('>');
    }
    value
}

/// The value of `DAV:supported-query-grammar-set` (RFC 5323 §3.3): the
/// grammar elements a search arbiter supports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedQueryGrammarSet(pub Vec<Name>);

impl SupportedQueryGrammarSet {
    /// Reads a `DAV:supported-query-grammar-set` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "supported-query-grammar-set")?;
        Ok(Self(
            element
                .elements()
                .filter(|e| e.name.is_dav("supported-query-grammar"))
                .filter_map(|e| e.dav_child("grammar"))
                .filter_map(|g| g.elements().next())
                .map(|g| g.name.clone())
                .collect(),
        ))
    }

    /// The `DAV:supported-query-grammar-set` element.
    pub fn to_element(&self) -> Element {
        let mut set = Element::new(SUPPORTED_QUERY_GRAMMAR_SET);
        for grammar in &self.0 {
            let entry = Element::new(Name::dav("supported-query-grammar")).with_child(
                Element::new(Name::dav("grammar")).with_child(Element::new(grammar.clone())),
            );
            set.children.push(Node::Element(entry));
        }
        set
    }
}

#[cfg(test)]
mod tests;
