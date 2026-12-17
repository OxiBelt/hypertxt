//! The access control reports (RFC 3744 §9).

use alloc::string::String;
use alloc::vec::Vec;

use super::ace::Principal;
use super::eval::{AclTarget, User};
use crate::webdav::body::{BodyError, expect, required, single, value_text};
use crate::webdav::xml::{Attribute, Element, Name, Node, XML_NAMESPACE};

/// The names in a `DAV:prop` element.
fn prop_names(prop: &Element) -> Vec<Name> {
    prop.elements().map(|e| e.name.clone()).collect()
}

/// A `DAV:prop` element with an empty element for each name.
fn prop(names: &[Name]) -> Element {
    let mut prop = Element::new(Name::dav("prop"));
    for name in names {
        prop.children
            .push(Node::Element(Element::new(name.clone())));
    }
    prop
}

/// The `DAV:acl-principal-prop-set` report (RFC 3744 §9.2): properties of
/// the principals in the ACL of the request URI
/// ([`Acl::principal_urls`](super::Acl::principal_urls)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclPrincipalPropSet {
    /// The properties to report; `DAV:prop` is optional.
    pub properties: Vec<Name>,
}

impl AclPrincipalPropSet {
    /// Reads a `DAV:acl-principal-prop-set` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "acl-principal-prop-set")?;
        Ok(Self {
            properties: single(element, "prop")?.map(prop_names).unwrap_or_default(),
        })
    }

    /// The `DAV:acl-principal-prop-set` element.
    pub fn to_element(&self) -> Element {
        Element::new(super::ACL_PRINCIPAL_PROP_SET).with_child(prop(&self.properties))
    }
}

/// The `DAV:principal-match` report (RFC 3744 §9.3): the members of a
/// collection, at any depth, that match the current user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalMatch {
    /// `DAV:self` ([`Principal::SelfPrincipal`]: members that are
    /// principals the user matches) or `DAV:principal-property`
    /// ([`Principal::Property`]: members whose property names a principal
    /// the user matches). The report has no other form, so
    /// [`to_element`](Self::to_element) writes any other principal as
    /// `DAV:self`.
    pub principal: Principal,
    /// `DAV:prop`: the properties to report, if any.
    pub properties: Option<Vec<Name>>,
}

impl PrincipalMatch {
    /// Reads a `DAV:principal-match` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "principal-match")?;
        let principal = match (
            single(element, "self")?,
            single(element, "principal-property")?,
        ) {
            (Some(_), None) => Principal::SelfPrincipal,
            (None, Some(property)) => {
                let mut names = property.elements();
                match (names.next(), names.next()) {
                    (Some(name), None) => Principal::Property(name.name.clone()),
                    _ => return Err(BodyError::Invalid("principal-property")),
                }
            }
            _ => return Err(BodyError::Invalid("principal-match")),
        };
        Ok(Self {
            principal,
            properties: single(element, "prop")?.map(prop_names),
        })
    }

    /// The `DAV:principal-match` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(super::PRINCIPAL_MATCH).with_child(match &self.principal {
            Principal::Property(name) => {
                Element::new(Name::dav("principal-property")).with_child(Element::new(name.clone()))
            }
            _ => Element::new(Name::dav("self")),
        });
        if let Some(properties) = &self.properties {
            element = element.with_child(prop(properties));
        }
        element
    }

    /// Whether the member `target` matches `user`.
    pub fn matches<U: User + ?Sized, T: AclTarget + ?Sized>(&self, user: &U, target: &T) -> bool {
        matches!(
            self.principal,
            Principal::SelfPrincipal | Principal::Property(_)
        ) && self.principal.matches(user, target)
    }
}

/// One `DAV:property-search` (RFC 3744 §9.4): properties that must all
/// match a string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertySearch {
    /// The properties searched.
    pub properties: Vec<Name>,
    /// `DAV:match`: the string searched for.
    pub pattern: String,
}

/// The `DAV:principal-property-search` report (RFC 3744 §9.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalPropertySearch {
    /// The searches, all of which must match.
    pub searches: Vec<PropertySearch>,
    /// `DAV:prop`: the properties to report.
    pub properties: Vec<Name>,
    /// `DAV:apply-to-principal-collection-set`: search the collections of
    /// `DAV:principal-collection-set` instead of the request URI.
    pub apply_to_principal_collection_set: bool,
}

impl PrincipalPropertySearch {
    /// Reads a `DAV:principal-property-search` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "principal-property-search")?;
        let searches: Vec<PropertySearch> = element
            .elements()
            .filter(|e| e.name.is_dav("property-search"))
            .map(|search| {
                let properties = prop_names(required(search, "prop")?);
                if properties.is_empty() {
                    return Err(BodyError::Invalid("property-search"));
                }
                Ok(PropertySearch {
                    properties,
                    pattern: required(search, "match")?.text(),
                })
            })
            .collect::<Result<_, _>>()?;
        if searches.is_empty() {
            return Err(BodyError::Invalid("principal-property-search"));
        }
        Ok(Self {
            searches,
            properties: single(element, "prop")?.map(prop_names).unwrap_or_default(),
            apply_to_principal_collection_set: single(
                element,
                "apply-to-principal-collection-set",
            )?
            .is_some(),
        })
    }

    /// The `DAV:principal-property-search` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(super::PRINCIPAL_PROPERTY_SEARCH);
        for search in &self.searches {
            element = element.with_child(
                Element::new(Name::dav("property-search"))
                    .with_child(prop(&search.properties))
                    .with_child(
                        Element::new(Name::dav("match")).with_text(search.pattern.as_str()),
                    ),
            );
        }
        if !self.properties.is_empty() {
            element = element.with_child(prop(&self.properties));
        }
        if self.apply_to_principal_collection_set {
            element =
                element.with_child(Element::new(Name::dav("apply-to-principal-collection-set")));
        }
        element
    }

    /// Whether a principal matches, with the preferred semantics of §9.4:
    /// each searched property is defined and one of its runs of
    /// character data contains the string, without regard to case
    /// (§9.4.1). `property` gives a property of the principal, or `None`
    /// when it is not defined or not searchable. Case is folded to the
    /// lowercase forms, an approximation of Unicode caseless matching
    /// (`ß` does not match `SS`). An empty `DAV:match` matches every
    /// principal with the property, so a server may want to answer such
    /// searches with `DAV:number-of-matches-within-limits` when they find
    /// too many.
    pub fn matches(&self, mut property: impl FnMut(&Name) -> Option<Element>) -> bool {
        self.searches.iter().all(|search| {
            let pattern = fold(&search.pattern);
            search.properties.iter().all(|name| {
                property(name).is_some_and(|value| {
                    let mut found = false;
                    runs(&value, &mut |run| {
                        found = found || fold(run).contains(&pattern)
                    });
                    found
                })
            })
        })
    }
}

/// `text` in lower case, for caseless matching.
fn fold(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).collect()
}

/// Calls `f` with each contiguous run of character data in `element`,
/// without recursion.
fn runs(element: &Element, f: &mut impl FnMut(&str)) {
    let mut stack: Vec<core::slice::Iter<'_, Node>> = alloc::vec![element.children.iter()];
    while let Some(top) = stack.last_mut() {
        match top.next() {
            Some(Node::Text(text)) => f(text),
            Some(Node::Element(child)) => stack.push(child.children.iter()),
            None => {
                stack.pop();
            }
        }
    }
}

/// One `DAV:principal-search-property` (RFC 3744 §9.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalSearchProperty {
    /// The searchable property.
    pub property: Name,
    /// `DAV:description`, for people.
    pub description: String,
    /// The `xml:lang` of the description.
    pub language: Option<String>,
}

/// The answer to the `DAV:principal-search-property-set` report (RFC
/// 3744 §9.5): the properties [`PrincipalPropertySearch`] can search.
/// The request is an empty `DAV:principal-search-property-set` element.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrincipalSearchPropertySet(pub Vec<PrincipalSearchProperty>);

impl PrincipalSearchPropertySet {
    /// Checks a request body: an empty
    /// `DAV:principal-search-property-set` element.
    pub fn check_request(element: &Element) -> Result<(), BodyError> {
        expect(element, "principal-search-property-set")?;
        if element.elements().next().is_some() {
            return Err(BodyError::Invalid("principal-search-property-set"));
        }
        Ok(())
    }

    /// Reads a `DAV:principal-search-property-set` answer.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "principal-search-property-set")?;
        Ok(Self(
            element
                .elements()
                .filter(|e| e.name.is_dav("principal-search-property"))
                .map(|entry| {
                    let mut names = required(entry, "prop")?.elements();
                    let (Some(name), None) = (names.next(), names.next()) else {
                        return Err(BodyError::Invalid("principal-search-property"));
                    };
                    let description = required(entry, "description")?;
                    Ok(PrincipalSearchProperty {
                        property: name.name.clone(),
                        description: value_text(description),
                        language: description
                            .attribute(&Name::new(XML_NAMESPACE, "lang"))
                            .map(String::from),
                    })
                })
                .collect::<Result<_, _>>()?,
        ))
    }

    /// The `DAV:principal-search-property-set` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(super::PRINCIPAL_SEARCH_PROPERTY_SET);
        for entry in &self.0 {
            let mut description =
                Element::new(Name::dav("description")).with_text(entry.description.as_str());
            if let Some(language) = &entry.language {
                description.attributes.push(Attribute {
                    name: Name::new(XML_NAMESPACE, "lang"),
                    value: language.clone(),
                });
            }
            element = element.with_child(
                Element::new(Name::dav("principal-search-property"))
                    .with_child(prop(core::slice::from_ref(&entry.property)))
                    .with_child(description),
            );
        }
        element
    }
}
