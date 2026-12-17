//! The `REPORT` method (RFC 3253 §3.6), the reports it carries and the
//! `DAV:expand-property` report (RFC 3253 §3.8).
//!
//! `REPORT` is the extensible query method of the WebDAV extensions: the
//! root element of the request body names the report (such as
//! `DAV:expand-property`, `DAV:version-tree` or the reports of access
//! control, CalDAV, CardDAV and collection synchronization), and a
//! resource lists the reports it supports in `DAV:supported-report-set`.
//! This module holds what every report shares, so that the extensions
//! can build their reports on it without depending on versioning:
//! [`parse_request`], [`SupportedReportSet`], the `DAV:supported-report`
//! precondition and the `DAV:expand-property` report, which RFC 3253
//! recommends for every resource that supports `REPORT`.
//!
//! A `REPORT` request without a `Depth` field is a `Depth: 0` request
//! (RFC 3253 §3.6). With a `Depth` field, the answer is a 207
//! (Multi-Status) body with the report of each resource in the
//! `DAV:prop` of its response.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::body::{BodyError, expect, href, parse_root};
use super::multistatus::{Outcome, PropStat, Response};
use super::xml::{self, Element, Limits, Name, Node};
use crate::StatusCode;

/// `DAV:supported-report-set` (RFC 3253 §3.1.5), a protected property.
pub const SUPPORTED_REPORT_SET: Name = Name::dav("supported-report-set");
/// `DAV:supported-report`, the precondition of `REPORT`: the resource
/// supports the report (RFC 3253 §3.6). Servers answer 403 (Forbidden)
/// with it, or 409 (Conflict) when the report could apply in another
/// state.
pub const SUPPORTED_REPORT: Name = Name::dav("supported-report");
/// `DAV:no-modification`, the postcondition of `REPORT` (RFC 3253 §3.6).
pub const NO_MODIFICATION: Name = Name::dav("no-modification");
/// `DAV:expand-property`, the name of the expand-property report.
pub const EXPAND_PROPERTY: Name = Name::dav("expand-property");

/// Parses a `REPORT` request body and returns its root element, whose
/// name is the report type. The caller dispatches on that name and
/// answers 403 (Forbidden) with [`SUPPORTED_REPORT`] for a report it does
/// not support. An empty body is refused: every report has a body.
pub fn parse_request(body: &[u8], limits: &Limits) -> Result<Element, BodyError> {
    Ok(xml::parse(body, limits)?)
}

/// The value of `DAV:supported-report-set`: the report types a resource
/// supports (RFC 3253 §3.1.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedReportSet(pub Vec<Name>);

impl SupportedReportSet {
    /// Whether `report` is in the set.
    pub fn contains(&self, report: &Name) -> bool {
        self.0.contains(report)
    }

    /// Reads a `DAV:supported-report-set` element. Entries without a
    /// report element are skipped, and so is anything WebDAV does not
    /// define there.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "supported-report-set")?;
        let reports = element
            .elements()
            .filter(|e| e.name.is_dav("supported-report"))
            .filter_map(|e| e.dav_child("report"))
            .filter_map(|report| report.elements().next())
            .map(|report| report.name.clone())
            .collect();
        Ok(Self(reports))
    }

    /// The `DAV:supported-report-set` element.
    pub fn to_element(&self) -> Element {
        let mut set = Element::new(SUPPORTED_REPORT_SET);
        for report in &self.0 {
            let entry = Element::new(Name::dav("supported-report")).with_child(
                Element::new(Name::dav("report")).with_child(Element::new(report.clone())),
            );
            set.children.push(Node::Element(entry));
        }
        set
    }
}

/// One `DAV:property` of an expand-property request: a property to
/// report and, when `expand` is not empty, the properties to report of
/// each resource its `DAV:href`s identify (RFC 3253 §3.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandItem {
    /// The property.
    pub name: Name,
    /// The properties of the resources the value refers to.
    pub expand: Vec<ExpandItem>,
}

impl ExpandItem {
    /// A property reported as it is.
    pub fn new(name: Name) -> Self {
        Self {
            name,
            expand: Vec::new(),
        }
    }

    /// A property whose `DAV:href`s are replaced by the properties in
    /// `expand` of the resources they identify.
    pub fn expanding(name: Name, expand: Vec<ExpandItem>) -> Self {
        Self { name, expand }
    }
}

/// A `DAV:expand-property` report request (RFC 3253 §3.8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpandProperty(pub Vec<ExpandItem>);

impl ExpandProperty {
    /// Parses a request body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "expand-property")?, limits)
    }

    /// Reads a `DAV:expand-property` element. A `DAV:property` without a
    /// `name` attribute, with a name that is not an XML name, or with a
    /// namespace longer than `limits.max_namespace_len` is refused. Its
    /// `namespace` defaults to `DAV:`; an empty `namespace` names a
    /// property in no namespace (as an empty `xmlns` does in XML). When a
    /// level lists a property more than once, the first entry is kept and
    /// the others are dropped, so the request asks for each property once.
    pub fn from_element(element: &Element, limits: &Limits) -> Result<Self, BodyError> {
        expect(element, "expand-property")?;
        Ok(Self(items(element, limits)?))
    }

    /// The `DAV:expand-property` element. A property in no namespace is
    /// written with an empty `namespace` attribute.
    pub fn to_element(&self) -> Element {
        let mut root = Element::new(EXPAND_PROPERTY);
        push_items(&mut root, &self.0);
        root
    }

    /// The names of the properties of the top level, to read from the
    /// request's resource.
    pub fn names(&self) -> Vec<Name> {
        self.0.iter().map(|item| item.name.clone()).collect()
    }

    /// Builds the answer for the resource at `href`: its properties as
    /// `source` reports them, with each `DAV:href` directly in the value
    /// of a property that has nested items replaced by the `DAV:response`
    /// of the resource it identifies (RFC 3253 §3.8). Properties that
    /// `source` reports with a status other than 200 are kept as they
    /// are. A resource that `source` does not know becomes a response
    /// with 404 (Not Found).
    ///
    /// Property values can refer to each other in cycles, so the work is
    /// bounded by `budget`: each resource read costs one plus the number
    /// of properties asked of it, nested ones included, and an expansion
    /// that would cost more fails with [`ExpandError::TooLarge`]. A
    /// budget of a few times the properties of one `PROPFIND` answer
    /// suits most requests.
    pub fn expand<S: PropertySource + ?Sized>(
        &self,
        href: &str,
        source: &mut S,
        budget: usize,
    ) -> Result<Response, ExpandError> {
        let mut budget = budget;
        expand_resource(href, &self.0, source, &mut budget)
    }
}

/// Reads the properties of resources for [`ExpandProperty::expand`].
///
/// The `href` of a nested call is the text of a `DAV:href` in a property
/// value, and property values can be dead properties that a client wrote
/// with `PROPPATCH`. It is untrusted: it can name another host, hold dot
/// segments or percent-encoded bytes, or name a resource the requester
/// may not read. A source resolves it against the request URI,
/// normalizes it, and applies the same access control as to a `PROPFIND`
/// of that resource, answering `None` (or 403 propstats) where the
/// requester may not see it. The `budget` of [`ExpandProperty::expand`]
/// bounds the number of calls and of properties asked for.
pub trait PropertySource {
    /// The properties `names` of the resource at `href`, grouped by
    /// status as in a `PROPFIND` answer, or `None` when there is no such
    /// resource.
    fn properties(&mut self, href: &str, names: &[Name]) -> Option<Vec<PropStat>>;
}

/// Why an expand-property answer was not built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpandError {
    /// The answer would cost more than its budget.
    TooLarge,
}

impl core::fmt::Display for ExpandError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("expand-property answer exceeds its budget")
    }
}

impl core::error::Error for ExpandError {}

fn expand_resource<S: PropertySource + ?Sized>(
    uri: &str,
    items: &[ExpandItem],
    source: &mut S,
    budget: &mut usize,
) -> Result<Response, ExpandError> {
    let cost = items.len().saturating_add(1);
    *budget = budget.checked_sub(cost).ok_or(ExpandError::TooLarge)?;
    let names: Vec<Name> = items.iter().map(|item| item.name.clone()).collect();
    // A source can report many properties, so they are matched through
    // an index rather than a scan of the items.
    // The first item of a name wins, as when parsing.
    let mut nested: BTreeMap<&Name, &[ExpandItem]> = BTreeMap::new();
    for item in items.iter().filter(|item| !item.expand.is_empty()) {
        nested.entry(&item.name).or_insert(item.expand.as_slice());
    }
    let Some(mut propstats) = source.properties(uri, &names) else {
        return Ok(Response::status(
            alloc::vec![String::from(uri)],
            StatusCode::NOT_FOUND,
        ));
    };
    for propstat in propstats.iter_mut().filter(|p| p.status == StatusCode::OK) {
        for property in &mut propstat.properties {
            let Some(expand) = nested.get(&property.name).copied() else {
                continue;
            };
            for node in &mut property.children {
                let Node::Element(child) = node else { continue };
                if !child.name.is_dav("href") {
                    continue;
                }
                let target = child.text();
                let target = target.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
                let nested = expand_resource(target, expand, source, budget)?;
                // A response built here always has an href and a status
                // or properties, so it can be written.
                *child = nested.to_element().unwrap_or_else(|_| href(target));
            }
        }
    }
    let outcome = if propstats.is_empty() {
        Outcome::Status(StatusCode::OK)
    } else {
        Outcome::PropStat(propstats)
    };
    let mut response = Response::status(alloc::vec![String::from(uri)], StatusCode::OK);
    response.outcome = outcome;
    Ok(response)
}

fn items(element: &Element, limits: &Limits) -> Result<Vec<ExpandItem>, BodyError> {
    // The parser bounds the depth of the tree, so this recursion is
    // bounded by `limits.max_depth`.
    let mut found: Vec<ExpandItem> = Vec::new();
    let mut seen = BTreeSet::new();
    for property in element.elements().filter(|e| e.name.is_dav("property")) {
        let local = property
            .attribute(&Name::local("name"))
            .filter(|n| xml::is_ncname(n))
            .ok_or(BodyError::Invalid("property"))?;
        let namespace = property
            .attribute(&Name::local("namespace"))
            .unwrap_or(xml::DAV_NAMESPACE);
        if namespace.len() > limits.max_namespace_len {
            return Err(BodyError::Invalid("property"));
        }
        let name = if namespace.is_empty() {
            Name::local(String::from(local))
        } else if namespace == xml::DAV_NAMESPACE {
            Name::new(xml::Namespace::DAV, String::from(local))
        } else {
            Name::new(namespace, String::from(local))
        };
        if !seen.insert(name.clone()) {
            continue;
        }
        found.push(ExpandItem {
            name,
            expand: items(property, limits)?,
        });
    }
    Ok(found)
}

fn push_items(element: &mut Element, items: &[ExpandItem]) {
    for item in items {
        let mut property = Element::new(Name::dav("property"))
            .with_attribute(Name::local("name"), item.name.local.clone().into_owned());
        match &item.name.namespace {
            Some(namespace) if namespace.as_str() == xml::DAV_NAMESPACE => {}
            Some(namespace) => {
                property = property.with_attribute(Name::local("namespace"), namespace.as_str());
            }
            None => property = property.with_attribute(Name::local("namespace"), ""),
        }
        push_items(&mut property, &item.expand);
        element.children.push(Node::Element(property));
    }
}

#[cfg(test)]
mod tests;
