//! Privileges and their aggregation (RFC 3744 §3, §5.3, §5.4).

use alloc::collections::BTreeMap;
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

    /// Records this node and what it contains in `index`; returns the
    /// leaves of the node. Recursion is bounded by the depth of the
    /// tree, which the reader limits to `MAX_DEPTH`.
    fn index<'s>(&'s self, index: &mut PrivilegeIndex<'s>) -> Vec<usize> {
        // The entry is made before the children are read, so the first
        // node in tree order is the one `find` returns.
        index.names.entry(&self.privilege).or_insert_with(|| Entry {
            node: self,
            is_abstract: false,
            leaves: Vec::new(),
        });
        let mut leaves = Vec::new();
        if self.contains.is_empty() {
            let next = index.leaves.len();
            let leaf = *index.leaf_ids.entry(&self.privilege).or_insert(next);
            if leaf == next {
                index.leaves.push(&self.privilege);
            }
            leaves.push(leaf);
        } else {
            for contained in &self.contains {
                leaves.extend(contained.index(index));
            }
        }
        let Some(entry) = index.names.get_mut(&self.privilege) else {
            return leaves;
        };
        entry.is_abstract |= self.is_abstract;
        entry.leaves.extend_from_slice(&leaves);
        leaves
    }
}

/// A supported privilege name in a [`PrivilegeIndex`].
#[derive(Debug)]
struct Entry<'a> {
    /// Its first node, in tree order.
    node: &'a SupportedPrivilege,
    /// Whether any of its nodes is abstract.
    is_abstract: bool,
    /// The leaves of all its nodes, sorted and each once.
    leaves: Vec<usize>,
}

/// A [`SupportedPrivilegeSet`] prepared for lookups: each privilege name
/// maps to the leaf privileges it stands for, so that ACL checks cost a
/// lookup per privilege instead of a walk of the trees. A name that
/// appears more than once stands for the leaves of all its nodes.
#[derive(Debug)]
pub struct PrivilegeIndex<'a> {
    /// The leaf privileges, each once, in tree order.
    leaves: Vec<&'a Name>,
    leaf_ids: BTreeMap<&'a Name, usize>,
    names: BTreeMap<&'a Name, Entry<'a>>,
    /// The leaves of `DAV:all` (§3.11): those of its nodes when the set
    /// lists it, every leaf otherwise.
    all: Vec<usize>,
}

impl<'a> PrivilegeIndex<'a> {
    /// Indexes `set`.
    pub fn new(set: &'a SupportedPrivilegeSet) -> Self {
        let mut index = Self {
            leaves: Vec::new(),
            leaf_ids: BTreeMap::new(),
            names: BTreeMap::new(),
            all: Vec::new(),
        };
        for root in &set.0 {
            root.index(&mut index);
        }
        for entry in index.names.values_mut() {
            entry.leaves.sort_unstable();
            entry.leaves.dedup();
        }
        index.all = match index.names.get(&super::ALL) {
            Some(entry) => entry.leaves.clone(),
            None => (0..index.leaves.len()).collect(),
        };
        index
    }

    /// The first node of `privilege` in tree order, if it is supported.
    pub fn find(&self, privilege: &Name) -> Option<&'a SupportedPrivilege> {
        self.names.get(privilege).map(|entry| entry.node)
    }

    /// The number of distinct leaf privileges.
    pub(super) fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    /// Whether `privilege` is supported and abstract (any of its nodes),
    /// or `None` when it is not supported.
    pub fn is_abstract(&self, privilege: &Name) -> Option<bool> {
        self.names.get(privilege).map(|entry| entry.is_abstract)
    }

    /// The leaves `privilege` stands for, as indices into the leaves of
    /// the set, sorted; `None` when it is not supported, except for
    /// `DAV:all`, which stands for every leaf when the set does not list
    /// it (§3.11).
    pub(super) fn leaf_ids(&self, privilege: &Name) -> Option<&[usize]> {
        match self.names.get(privilege) {
            Some(entry) => Some(&entry.leaves),
            None if *privilege == super::ALL && !self.all.is_empty() => Some(&self.all),
            None => None,
        }
    }

    /// The privileges that are not aggregates and that `privilege` stands
    /// for, in tree order: itself when it aggregates nothing or is not
    /// supported, and every supported one for `DAV:all` when the set does
    /// not list it (§3.11).
    pub fn leaves(&self, privilege: &Name) -> Vec<Name> {
        match self.leaf_ids(privilege) {
            Some(ids) => ids.iter().map(|&id| self.leaves[id].clone()).collect(),
            None => alloc::vec![privilege.clone()],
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

    /// The description of `privilege`, if it is supported: its first
    /// node in tree order.
    pub fn find(&self, privilege: &Name) -> Option<&SupportedPrivilege> {
        fn search<'s>(
            nodes: &'s [SupportedPrivilege],
            privilege: &Name,
        ) -> Option<&'s SupportedPrivilege> {
            nodes.iter().find_map(|node| {
                if node.privilege == *privilege {
                    Some(node)
                } else {
                    search(&node.contains, privilege)
                }
            })
        }
        search(&self.0, privilege)
    }

    /// The set prepared for many lookups, such as the evaluation of an
    /// ACL.
    pub fn index(&self) -> PrivilegeIndex<'_> {
        PrivilegeIndex::new(self)
    }

    /// The privileges that are not aggregates and that `privilege` stands
    /// for: see [`PrivilegeIndex::leaves`]. For many lookups, use
    /// [`index`](Self::index).
    pub fn leaves(&self, privilege: &Name) -> Vec<Name> {
        self.index().leaves(privilege)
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
