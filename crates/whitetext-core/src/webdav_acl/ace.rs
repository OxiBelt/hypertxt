//! Access control entries and lists (RFC 3744 §5.5, §5.6).

use alloc::string::String;
use alloc::vec::Vec;

use super::privilege::{parse_privileges, privilege_element};
use crate::webdav::body::{BodyError, expect, href, parse_root, required, single, value_text};
use crate::webdav::xml::{Element, Limits, Name, Node};

/// Who an ACE applies to (RFC 3744 §5.5.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Principal {
    /// `DAV:href`: the principal with that URL, or a member of it.
    Href(String),
    /// `DAV:all`: every user.
    All,
    /// `DAV:authenticated`: every authenticated user.
    Authenticated,
    /// `DAV:unauthenticated`: every user who is not authenticated.
    Unauthenticated,
    /// `DAV:property`: the principal named by a property of the
    /// resource, such as `DAV:owner`.
    Property(Name),
    /// `DAV:self`: the resource itself, when it is a principal.
    SelfPrincipal,
}

/// Whether an ACE grants or denies (RFC 3744 §5.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AceKind {
    /// `DAV:grant`.
    Grant,
    /// `DAV:deny`.
    Deny,
}

/// An access control entry (RFC 3744 §5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    /// The principal.
    pub principal: Principal,
    /// `DAV:invert`: the ACE applies to users the principal does not
    /// match.
    pub invert: bool,
    /// Grant or deny.
    pub kind: AceKind,
    /// The privileges, one or more.
    pub privileges: Vec<Name>,
    /// `DAV:protected`: an `ACL` request cannot remove it (§5.5.3).
    pub protected: bool,
    /// `DAV:inherited`: the resource the ACE is inherited from (§5.5.4).
    pub inherited: Option<String>,
}

impl Ace {
    /// An ACE granting `privileges` to `principal`.
    pub fn grant(principal: Principal, privileges: impl Into<Vec<Name>>) -> Self {
        Self {
            principal,
            invert: false,
            kind: AceKind::Grant,
            privileges: privileges.into(),
            protected: false,
            inherited: None,
        }
    }

    /// An ACE denying `privileges` to `principal`.
    pub fn deny(principal: Principal, privileges: impl Into<Vec<Name>>) -> Self {
        Self {
            kind: AceKind::Deny,
            ..Self::grant(principal, privileges)
        }
    }

    /// Whether an `ACL` request can change the ACE: neither protected nor
    /// inherited (§8.1).
    pub fn is_modifiable(&self) -> bool {
        !self.protected && self.inherited.is_none()
    }

    /// Reads a `DAV:ace` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "ace")?;
        let (principal, invert) = match (single(element, "principal")?, single(element, "invert")?)
        {
            (Some(principal), None) => (Principal::from_element(principal)?, false),
            (None, Some(invert)) => (
                Principal::from_element(required(invert, "principal")?)?,
                true,
            ),
            _ => return Err(BodyError::Invalid("ace")),
        };
        let (kind, privileges) = match (single(element, "grant")?, single(element, "deny")?) {
            (Some(grant), None) => (AceKind::Grant, parse_privileges(grant)?),
            (None, Some(deny)) => (AceKind::Deny, parse_privileges(deny)?),
            _ => return Err(BodyError::Invalid("ace")),
        };
        if privileges.is_empty() {
            return Err(BodyError::Invalid("privilege"));
        }
        let inherited = match single(element, "inherited")? {
            Some(inherited) => {
                let uri = value_text(required(inherited, "href")?);
                if uri.is_empty() {
                    return Err(BodyError::Invalid("inherited"));
                }
                Some(uri)
            }
            None => None,
        };
        Ok(Self {
            principal,
            invert,
            kind,
            privileges,
            protected: single(element, "protected")?.is_some(),
            inherited,
        })
    }

    /// The `DAV:ace` element.
    pub fn to_element(&self) -> Element {
        let principal = self.principal.to_element();
        let principal = if self.invert {
            Element::new(Name::dav("invert")).with_child(principal)
        } else {
            principal
        };
        let mut kind = Element::new(Name::dav(match self.kind {
            AceKind::Grant => "grant",
            AceKind::Deny => "deny",
        }));
        for privilege in &self.privileges {
            kind.children
                .push(Node::Element(privilege_element(privilege.clone())));
        }
        let mut ace = Element::new(Name::dav("ace"))
            .with_child(principal)
            .with_child(kind);
        if self.protected {
            ace = ace.with_child(Element::new(Name::dav("protected")));
        }
        if let Some(uri) = &self.inherited {
            ace =
                ace.with_child(Element::new(Name::dav("inherited")).with_child(href(uri.as_str())));
        }
        ace
    }
}

impl Principal {
    /// Reads a `DAV:principal` element, or the content of a
    /// `DAV:required-principal`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        let mut children = element.elements();
        let (Some(child), None) = (children.next(), children.next()) else {
            return Err(BodyError::Invalid("principal"));
        };
        Self::from_child(child)
    }

    fn from_child(child: &Element) -> Result<Self, BodyError> {
        if child.name.namespace.as_deref() != Some(crate::webdav::xml::DAV_NAMESPACE) {
            return Err(BodyError::Invalid("principal"));
        }
        Ok(match &*child.name.local {
            "href" => {
                let uri = value_text(child);
                if uri.is_empty() {
                    return Err(BodyError::Invalid("href"));
                }
                Self::Href(uri)
            }
            "all" => Self::All,
            "authenticated" => Self::Authenticated,
            "unauthenticated" => Self::Unauthenticated,
            "property" => {
                let mut names = child.elements();
                match (names.next(), names.next()) {
                    (Some(name), None) => Self::Property(name.name.clone()),
                    _ => return Err(BodyError::Invalid("property")),
                }
            }
            "self" => Self::SelfPrincipal,
            _ => return Err(BodyError::Invalid("principal")),
        })
    }

    /// The element naming the principal inside `DAV:principal`.
    pub fn to_child(&self) -> Element {
        match self {
            Self::Href(uri) => href(uri.as_str()),
            Self::All => Element::new(Name::dav("all")),
            Self::Authenticated => Element::new(Name::dav("authenticated")),
            Self::Unauthenticated => Element::new(Name::dav("unauthenticated")),
            Self::Property(name) => {
                Element::new(Name::dav("property")).with_child(Element::new(name.clone()))
            }
            Self::SelfPrincipal => Element::new(Name::dav("self")),
        }
    }

    /// The `DAV:principal` element.
    pub fn to_element(&self) -> Element {
        Element::new(Name::dav("principal")).with_child(self.to_child())
    }
}

/// An access control list: the value of `DAV:acl` and the body of the
/// `ACL` method (RFC 3744 §5.5, §8.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl(pub Vec<Ace>);

impl Acl {
    /// Parses the body of an `ACL` request: one `DAV:acl` element.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "acl")?)
    }

    /// Reads a `DAV:acl` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "acl")?;
        Ok(Self(
            element
                .elements()
                .filter(|e| e.name.is_dav("ace"))
                .map(Ace::from_element)
                .collect::<Result<_, _>>()?,
        ))
    }

    /// The `DAV:acl` element.
    pub fn to_element(&self) -> Element {
        let mut acl = Element::new(super::ACL);
        for ace in &self.0 {
            acl.children.push(Node::Element(ace.to_element()));
        }
        acl
    }
}

/// `DAV:acl-restrictions` (RFC 3744 §5.6): what an `ACL` request may set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclRestrictions {
    /// `DAV:grant-only`: no deny ACEs.
    pub grant_only: bool,
    /// `DAV:no-invert`: no `DAV:invert`.
    pub no_invert: bool,
    /// `DAV:deny-before-grant`: every deny ACE before every grant ACE.
    pub deny_before_grant: bool,
    /// `DAV:required-principal`: principals that must have an ACE.
    pub required_principals: Vec<Principal>,
}

impl AclRestrictions {
    /// Reads a `DAV:acl-restrictions` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "acl-restrictions")?;
        let required_principals = match single(element, "required-principal")? {
            Some(required) => required
                .elements()
                .map(Principal::from_child)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        Ok(Self {
            grant_only: single(element, "grant-only")?.is_some(),
            no_invert: single(element, "no-invert")?.is_some(),
            deny_before_grant: single(element, "deny-before-grant")?.is_some(),
            required_principals,
        })
    }

    /// The `DAV:acl-restrictions` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(super::ACL_RESTRICTIONS);
        for (set, local) in [
            (self.grant_only, "grant-only"),
            (self.no_invert, "no-invert"),
            (self.deny_before_grant, "deny-before-grant"),
        ] {
            if set {
                element = element.with_child(Element::new(Name::dav(local)));
            }
        }
        if !self.required_principals.is_empty() {
            let mut required = Element::new(Name::dav("required-principal"));
            for principal in &self.required_principals {
                required.children.push(Node::Element(principal.to_child()));
            }
            element = element.with_child(required);
        }
        element
    }
}
