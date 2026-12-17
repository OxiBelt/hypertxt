//! Privileges and their aggregation (RFC 3744 §3, §5.3, §5.4).

use alloc::string::String;
use alloc::vec::Vec;

use crate::webdav::body::{BodyError, expect, required, single, value_text};
use crate::webdav::xml::{Attribute, Element, Name, Node, XML_NAMESPACE};

/// The deepest nesting of `DAV:supported-privilege` read.
const MAX_DEPTH: usize = 32;

/// A privilege a resource supports, and those it aggregates (RFC 3744
/// §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportedPrivilege {
    /// The privilege.
    pub privilege: Name,
    /// `DAV:abstract`: it cannot be granted or denied in an ACE.
    pub is_abstract: bool,
    /// `DAV:description`, for people.
    pub description: String,
    /// The `xml:lang` of the description.
    pub language: Option<String>,
    /// The privileges it aggregates.
    pub contains: Vec<SupportedPrivilege>,
}

impl SupportedPrivilege {
    /// A privilege with an English description.
    pub fn new(privilege: Name, description: &str, contains: Vec<SupportedPrivilege>) -> Self {
        Self {
            privilege,
            is_abstract: false,
            description: String::from(description),
            language: Some(String::from("en")),
            contains,
        }
    }

    fn from_element(element: &Element, depth: usize) -> Result<Self, BodyError> {
        if depth >= MAX_DEPTH {
            return Err(BodyError::Invalid("supported-privilege"));
        }
        let privilege = only_child(required(element, "privilege")?)?;
        let description = required(element, "description")?;
        let contains = element
            .elements()
            .filter(|e| e.name.is_dav("supported-privilege"))
            .map(|e| Self::from_element(e, depth + 1))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            privilege,
            is_abstract: single(element, "abstract")?.is_some(),
            description: value_text(description),
            language: description
                .attribute(&Name::new(XML_NAMESPACE, "lang"))
                .map(String::from),
            contains,
        })
    }

    fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("supported-privilege"))
            .with_child(privilege_element(self.privilege.clone()));
        if self.is_abstract {
            element = element.with_child(Element::new(Name::dav("abstract")));
        }
        let mut description =
            Element::new(Name::dav("description")).with_text(self.description.as_str());
        if let Some(language) = &self.language {
            description.attributes.push(Attribute {
                name: Name::new(XML_NAMESPACE, "lang"),
                value: language.clone(),
            });
        }
        element = element.with_child(description);
        for contained in &self.contains {
            element.children.push(Node::Element(contained.to_element()));
        }
        element
    }

    fn walk<'s>(&'s self, out: &mut Vec<&'s SupportedPrivilege>) {
        out.push(self);
        for contained in &self.contains {
            contained.walk(out);
        }
    }

    fn leaves(&self, out: &mut Vec<Name>) {
        if self.contains.is_empty() {
            if !out.contains(&self.privilege) {
                out.push(self.privilege.clone());
            }
        } else {
            for contained in &self.contains {
                contained.leaves(out);
            }
        }
    }
}

/// `DAV:supported-privilege-set` (RFC 3744 §5.3): the privilege trees of
/// a resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedPrivilegeSet(pub Vec<SupportedPrivilege>);

impl SupportedPrivilegeSet {
    /// The privileges of RFC 3744 §3: `DAV:all` aggregating `read`,
    /// `write` (with `write-properties`, `write-content`, `bind` and
    /// `unbind`, §3.12), `unlock`, `read-acl`,
    /// `read-current-user-privilege-set` and `write-acl`, none abstract.
    pub fn standard() -> Self {
        use super::{
            ALL, BIND, READ, READ_ACL, READ_CURRENT_USER_PRIVILEGE_SET, UNBIND, UNLOCK, WRITE,
            WRITE_ACL, WRITE_CONTENT, WRITE_PROPERTIES,
        };
        let leaf =
            |name: Name, description: &str| SupportedPrivilege::new(name, description, Vec::new());
        Self(alloc::vec![SupportedPrivilege::new(
            ALL,
            "Any operation",
            alloc::vec![
                leaf(READ, "Read the resource"),
                SupportedPrivilege::new(
                    WRITE,
                    "Write the resource",
                    alloc::vec![
                        leaf(WRITE_PROPERTIES, "Write properties"),
                        leaf(WRITE_CONTENT, "Write the content"),
                        leaf(BIND, "Add members"),
                        leaf(UNBIND, "Remove members"),
                    ],
                ),
                leaf(UNLOCK, "Unlock the resource"),
                leaf(READ_ACL, "Read the access control list"),
                leaf(
                    READ_CURRENT_USER_PRIVILEGE_SET,
                    "Read the current user privilege set"
                ),
                leaf(WRITE_ACL, "Write the access control list"),
            ],
        )])
    }

    /// Reads a `DAV:supported-privilege-set` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "supported-privilege-set")?;
        Ok(Self(
            element
                .elements()
                .filter(|e| e.name.is_dav("supported-privilege"))
                .map(|e| SupportedPrivilege::from_element(e, 0))
                .collect::<Result<_, _>>()?,
        ))
    }

    /// The `DAV:supported-privilege-set` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(super::SUPPORTED_PRIVILEGE_SET);
        for privilege in &self.0 {
            element.children.push(Node::Element(privilege.to_element()));
        }
        element
    }

    /// Every supported privilege, aggregates before what they contain.
    pub fn privileges(&self) -> Vec<&SupportedPrivilege> {
        let mut all = Vec::new();
        for privilege in &self.0 {
            privilege.walk(&mut all);
        }
        all
    }

    /// The description of `privilege`, if it is supported.
    pub fn find(&self, privilege: &Name) -> Option<&SupportedPrivilege> {
        self.privileges()
            .into_iter()
            .find(|p| p.privilege == *privilege)
    }

    /// The privileges that are not aggregates and that `privilege` stands
    /// for: itself when it aggregates nothing or is not supported, and
    /// every supported one for `DAV:all` when the set does not list it
    /// (§3.11).
    pub fn leaves(&self, privilege: &Name) -> Vec<Name> {
        let mut out = Vec::new();
        match self.find(privilege) {
            Some(found) => found.leaves(&mut out),
            None if *privilege == super::ALL && !self.0.is_empty() => {
                for root in &self.0 {
                    root.leaves(&mut out);
                }
            }
            None => out.push(privilege.clone()),
        }
        out
    }
}

/// A `DAV:privilege` element holding `privilege`.
pub(super) fn privilege_element(privilege: Name) -> Element {
    Element::new(Name::dav("privilege")).with_child(Element::new(privilege))
}

/// The privileges in the `DAV:privilege` children of `element`, such as
/// `DAV:grant` or `DAV:current-user-privilege-set`.
pub fn parse_privileges(element: &Element) -> Result<Vec<Name>, BodyError> {
    element
        .elements()
        .filter(|e| e.name.is_dav("privilege"))
        .map(only_child)
        .collect()
}

/// A property listing privileges, such as
/// `DAV:current-user-privilege-set` (§5.4).
pub fn privilege_set(name: Name, privileges: &[Name]) -> Element {
    let mut element = Element::new(name);
    for privilege in privileges {
        element
            .children
            .push(Node::Element(privilege_element(privilege.clone())));
    }
    element
}

/// The name of the only child of a `DAV:privilege`.
fn only_child(element: &Element) -> Result<Name, BodyError> {
    let mut children = element.elements();
    match (children.next(), children.next()) {
        (Some(child), None) => Ok(child.name.clone()),
        _ => Err(BodyError::Invalid("privilege")),
    }
}
