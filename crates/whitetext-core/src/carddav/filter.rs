//! The `CARDDAV:filter` of a `CARDDAV:addressbook-query` report (RFC 6352
//! §10.5) and its evaluation against a vCard.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::matching::{Collation, TextMatch};
use super::name;
use super::property::SupportedCollationSet;
use super::xml::{attribute, property_name, single};
use crate::content_line::is_name;
use crate::webdav::xml::{Element, Name, Node};

/// How the tests of a filter or a property filter combine: the `test`
/// attribute (RFC 6352 §10.5, §10.5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Test {
    /// `anyof`, the default: one test must match (logical OR).
    #[default]
    AnyOf,
    /// `allof`: every test must match (logical AND).
    AllOf,
}

impl Test {
    /// The attribute value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnyOf => "anyof",
            Self::AllOf => "allof",
        }
    }

    /// Reads the `test` attribute of `element`, `anyof` when it is missing.
    fn read(element: &Element) -> Result<Self, &'static str> {
        match attribute(element, "test") {
            None | Some("anyof") => Ok(Self::AnyOf),
            Some("allof") => Ok(Self::AllOf),
            Some(_) => Err("test"),
        }
    }

    /// Adds the attribute to `element`, unless it is the default.
    fn write(self, element: Element) -> Element {
        match self {
            Self::AnyOf => element,
            Self::AllOf => element.with_attribute(Name::local("test"), "allof"),
        }
    }

    /// Combines `results`, which are computed only as far as needed. No
    /// result at all matches, for either test.
    pub(super) fn combine(self, mut results: impl Iterator<Item = bool>) -> bool {
        match self {
            Self::AnyOf => {
                let mut empty = true;
                for result in results.by_ref() {
                    if result {
                        return true;
                    }
                    empty = false;
                }
                empty
            }
            Self::AllOf => results.all(|result| result),
        }
    }
}

/// A `CARDDAV:filter` (RFC 6352 §10.5): property filters, of which any
/// or all must match.
///
/// A filter without property filters matches every vCard, whatever its
/// `test`. RFC 6352 does not say; "any of none" would match none, but an
/// empty filter is how clients ask for a whole address book, and it
/// matches every object in CalDAV.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// The `test` attribute.
    pub test: Test,
    /// The `CARDDAV:prop-filter`s, in order.
    pub prop_filters: Vec<PropFilter>,
}

/// A `CARDDAV:prop-filter` (RFC 6352 §10.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropFilter {
    /// The property name, in upper case, with a group or not, such as
    /// `EMAIL` or `X-ABC.TEL`; matched as
    /// [`Property::is_named`](crate::vcard::Property::is_named) says.
    pub name: String,
    /// The `test` attribute: how the text matches and the parameter
    /// filters combine.
    pub test: Test,
    /// What the property must satisfy.
    pub condition: PropCondition,
}

/// The content of a `CARDDAV:prop-filter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropCondition {
    /// `CARDDAV:is-not-defined`: no such property in the vCard.
    IsNotDefined,
    /// A property of the name exists and, for one of them, any or all
    /// (the `test`) of the text matches and parameter filters match; with
    /// neither, existing is enough.
    Defined {
        /// The `CARDDAV:text-match`es, in order.
        text_matches: Vec<TextMatch>,
        /// The `CARDDAV:param-filter`s, in order.
        param_filters: Vec<ParamFilter>,
    },
}

/// A `CARDDAV:param-filter` (RFC 6352 §10.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamFilter {
    /// The parameter name, such as `TYPE`, in upper case.
    pub name: String,
    /// What the parameter must satisfy.
    pub condition: ParamCondition,
}

/// The content of a `CARDDAV:param-filter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamCondition {
    /// `CARDDAV:is-not-defined`: no such parameter on the property.
    IsNotDefined,
    /// The parameter exists and, with a `CARDDAV:text-match`, matches it.
    ///
    /// The parameter of one property is tested as a whole: every
    /// parameter of the name on the property (vCard 3.0 may repeat
    /// `TYPE`), each of their values, and each part of a value with
    /// commas, such as the quoted list of `TYPE="work,voice"`, as well as
    /// the whole value. The text is found when it is found in any of
    /// them; with `negate-condition`, the match is true when it is found
    /// in none, as a negated match of a property value is true when the
    /// text is not found in that value.
    Defined(Option<TextMatch>),
}

/// A `CARDDAV:filter` that is well-formed XML but not a valid filter.
///
/// Everything wrong inside the `CARDDAV:filter` element is reported this
/// way: a missing or malformed `name`, a `test`, `match-type` or
/// `negate-condition` attribute with another value than RFC 6352 allows,
/// a `CARDDAV:is-not-defined` beside other tests, two text matches in a
/// parameter filter, more than [`Filter::MAX_TESTS`] tests or a text
/// match longer than [`Filter::MAX_TEXT_LEN`]
/// ([`is_limit`](Self::is_limit)). RFC 6352 defines no precondition for
/// an invalid filter: a server answers 400 (Bad Request), and 403
/// (Forbidden) with the
/// [`SUPPORTED_FILTER`](super::condition::SUPPORTED_FILTER) precondition
/// for a filter over the limit ([`QueryError::status`]).
///
/// [`QueryError::status`]: super::QueryError::status
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidFilter {
    what: &'static str,
}

impl InvalidFilter {
    /// The element or attribute that is wrong; `limit` for a filter with
    /// too many tests or too long a text.
    pub fn what(&self) -> &'static str {
        self.what
    }

    /// Whether the filter has more than [`Filter::MAX_TESTS`] tests, or a
    /// text match longer than [`Filter::MAX_TEXT_LEN`] bytes.
    pub fn is_limit(&self) -> bool {
        self.what == "limit"
    }
}

impl From<&'static str> for InvalidFilter {
    fn from(what: &'static str) -> Self {
        Self { what }
    }
}

impl fmt::Display for InvalidFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CardDAV filter: {}", self.what)
    }
}

impl core::error::Error for InvalidFilter {}

fn is_card(element: &Element, local: &str) -> bool {
    super::is_carddav(&element.name, local)
}

/// Counts the tests of a parsed filter against [`Filter::MAX_TESTS`].
struct Budget(usize);

impl Budget {
    fn take(&mut self) -> Result<(), InvalidFilter> {
        self.0 = self.0.checked_sub(1).ok_or("limit")?;
        Ok(())
    }
}

impl Filter {
    /// The most tests of a parsed filter: property filters, text matches
    /// and parameter filters together.
    ///
    /// Clients send a few tests, rarely more than 20; 64 leaves room for
    /// them while bounding the work of a hostile filter.
    ///
    /// Evaluating a filter against a vCard ([`Filter::matches`],
    /// [`PreparedFilter::matches`]) takes time linear in the number of
    /// tests times the size of the vCard: a property filter looks at each
    /// property once, and each of its tests reads each value it applies
    /// to (the value of each property of its name, or each value of a
    /// parameter and its comma-separated parts) in time linear in the
    /// length of that value alone, whatever the length of its text. Each
    /// value is unescaped and case-folded at most once per vCard, however
    /// many tests read it, and only the parameters that tests name are
    /// folded. Preparing the filter ([`Filter::prepare`], or each call of
    /// [`Filter::matches`]) takes time linear in the length of its texts,
    /// each at most [`MAX_TEXT_LEN`](Self::MAX_TEXT_LEN) bytes in a parsed
    /// filter. Memory beyond the filter and the vCard is linear in their
    /// sizes.
    ///
    /// [`PreparedFilter::matches`]: super::PreparedFilter::matches
    pub const MAX_TESTS: usize = 64;

    /// The longest text of a `CARDDAV:text-match` in a parsed filter, in
    /// bytes of UTF-8. A longer one is refused as a filter over the limit
    /// ([`InvalidFilter::is_limit`]), like a filter with too many tests.
    pub const MAX_TEXT_LEN: usize = 1024;

    /// Reads a `CARDDAV:filter` element (RFC 6352 §10.5). Elements that
    /// CardDAV does not define are ignored (RFC 4918 §17).
    pub fn from_element(element: &Element) -> Result<Self, InvalidFilter> {
        if !is_card(element, "filter") {
            return Err("filter".into());
        }
        let mut budget = Budget(Self::MAX_TESTS);
        let test = Test::read(element)?;
        let prop_filters = element
            .elements()
            .filter(|e| is_card(e, "prop-filter"))
            .map(|e| read_prop(e, &mut budget))
            .collect::<Result<_, _>>()?;
        Ok(Self { test, prop_filters })
    }

    /// The `CARDDAV:filter` element.
    pub fn to_element(&self) -> Element {
        let mut element = self.test.write(Element::new(name("filter")));
        for prop in &self.prop_filters {
            element.children.push(Node::Element(prop.to_element()));
        }
        element
    }

    /// The text matches of the filter, of properties and parameters, in
    /// document order.
    pub fn text_matches(&self) -> Vec<&TextMatch> {
        let mut found = Vec::new();
        for prop in &self.prop_filters {
            if let PropCondition::Defined {
                text_matches,
                param_filters,
            } = &prop.condition
            {
                found.extend(text_matches);
                found.extend(param_filters.iter().filter_map(|p| match &p.condition {
                    ParamCondition::Defined(text_match) => text_match.as_ref(),
                    ParamCondition::IsNotDefined => None,
                }));
            }
        }
        found
    }

    /// The first collation of a text match that `supported` lacks, which a
    /// server reports with the
    /// [`SUPPORTED_COLLATION`](super::condition::SUPPORTED_COLLATION)
    /// precondition (RFC 6352 §8.3) before evaluating the filter.
    pub fn unsupported_collation(&self, supported: &SupportedCollationSet) -> Option<&Collation> {
        self.text_matches()
            .into_iter()
            .map(|t| &t.collation)
            .find(|c| !supported.supports(c))
    }
}

/// Reads a `CARDDAV:prop-filter`.
fn read_prop(element: &Element, budget: &mut Budget) -> Result<PropFilter, InvalidFilter> {
    budget.take()?;
    let name = property_name(element).ok_or("name")?;
    let test = Test::read(element)?;
    let is_not_defined = single(element, "is-not-defined")?.is_some();
    let mut text_matches = Vec::new();
    let mut param_filters = Vec::new();
    for child in element.elements() {
        if is_card(child, "text-match") {
            budget.take()?;
            text_matches.push(TextMatch::read(child)?);
        } else if is_card(child, "param-filter") {
            param_filters.push(read_param(child, budget)?);
        }
    }
    let condition = if is_not_defined {
        if !text_matches.is_empty() || !param_filters.is_empty() {
            return Err("is-not-defined".into());
        }
        PropCondition::IsNotDefined
    } else {
        PropCondition::Defined {
            text_matches,
            param_filters,
        }
    };
    Ok(PropFilter {
        name,
        test,
        condition,
    })
}

/// Reads a `CARDDAV:param-filter`.
fn read_param(element: &Element, budget: &mut Budget) -> Result<ParamFilter, InvalidFilter> {
    budget.take()?;
    let name = match attribute(element, "name") {
        Some(name) if is_name(name) => name.to_ascii_uppercase(),
        _ => return Err("name".into()),
    };
    let is_not_defined = single(element, "is-not-defined")?.is_some();
    let text_match = single(element, "text-match")?
        .map(TextMatch::read)
        .transpose()?;
    let condition = match (is_not_defined, text_match) {
        (true, Some(_)) => return Err("is-not-defined".into()),
        (true, None) => ParamCondition::IsNotDefined,
        (false, text_match) => ParamCondition::Defined(text_match),
    };
    Ok(ParamFilter { name, condition })
}

/// A `CARDDAV:<local>` element with a `name` attribute.
fn named(local: &'static str, value: &str) -> Element {
    Element::new(name(local)).with_attribute(Name::local("name"), value)
}

impl PropFilter {
    /// A filter on the property `name` (put in upper case, with a group or
    /// not) with `condition` and the default test, `anyof`.
    pub fn new(name: &str, condition: PropCondition) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            test: Test::AnyOf,
            condition,
        }
    }

    /// The `CARDDAV:prop-filter` element.
    pub fn to_element(&self) -> Element {
        let mut element = self.test.write(named("prop-filter", &self.name));
        match &self.condition {
            PropCondition::IsNotDefined => {
                element = element.with_child(Element::new(name("is-not-defined")));
            }
            PropCondition::Defined {
                text_matches,
                param_filters,
            } => {
                for text in text_matches {
                    element.children.push(Node::Element(text.to_element()));
                }
                for param in param_filters {
                    element.children.push(Node::Element(param.to_element()));
                }
            }
        }
        element
    }
}

impl ParamFilter {
    /// A filter on the parameter `name` (put in upper case) with
    /// `condition`.
    pub fn new(name: &str, condition: ParamCondition) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            condition,
        }
    }

    /// The `CARDDAV:param-filter` element.
    pub fn to_element(&self) -> Element {
        let element = named("param-filter", &self.name);
        match &self.condition {
            ParamCondition::IsNotDefined => {
                element.with_child(Element::new(name("is-not-defined")))
            }
            ParamCondition::Defined(Some(text)) => element.with_child(text.to_element()),
            ParamCondition::Defined(None) => element,
        }
    }
}
