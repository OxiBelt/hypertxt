//! WebDAV Access Control Protocol (RFC 3744), without I/O.
//!
//! Principals are resources (users and groups) with the
//! `DAV:principal` resource type and the properties of §4. A resource
//! under access control has the properties of §5: its owner and group,
//! the privileges it supports ([`SupportedPrivilegeSet`], with the
//! aggregation of §3), what the current user may do
//! (`DAV:current-user-privilege-set`), its access control list
//! ([`Acl`] of [`Ace`]s), what an `ACL` request may set
//! ([`AclRestrictions`]), the ACLs it inherits and where principals live.
//!
//! [`Acl::check`] evaluates a list in order as §6 does, for the caller's
//! [`User`] on an [`AclTarget`]; a refusal names the missing privileges
//! for a 403 (Forbidden) answer with [`NeedPrivileges`] (§7.1.1).
//! Inherited ACLs (`DAV:inherited-acl-set`) must each grant too: the
//! caller checks them all. [`AclPolicy::apply`] runs an `ACL` request
//! (§8.1): it replaces the ACEs that are neither protected nor inherited
//! and checks the preconditions. The four reports of §9 are in
//! [`AclPrincipalPropSet`], [`PrincipalMatch`],
//! [`PrincipalPropertySearch`] and [`PrincipalSearchPropertySet`].

use alloc::string::String;
use alloc::vec::Vec;

use crate::webdav::body::{BodyError, href, hrefs, value_text};
use crate::webdav::xml::{Element, Name, Node};
use crate::webdav::{ComplianceClass, Depth};

mod ace;
mod eval;
mod privilege;
mod report;

pub use ace::{Ace, AceKind, Acl, AclRestrictions, Principal};
pub use eval::{Access, AclPolicy, AclTarget, User};
pub use privilege::{
    PrivilegeIndex, SupportedPrivilege, SupportedPrivilegeSet, parse_privileges, privilege_set,
};
pub use report::{
    AclPrincipalPropSet, PrincipalMatch, PrincipalPropertySearch, PrincipalSearchProperty,
    PrincipalSearchPropertySet, PropertySearch,
};

/// The `access-control` compliance class of the `DAV` field (§7.2).
pub const ACCESS_CONTROL: ComplianceClass =
    ComplianceClass::Token(alloc::borrow::Cow::Borrowed("access-control"));

/// `DAV:read` (§3.1).
pub const READ: Name = Name::dav("read");
/// `DAV:write` (§3.2): contains `write-properties`, `write-content`,
/// `bind` and `unbind`.
pub const WRITE: Name = Name::dav("write");
/// `DAV:write-properties` (§3.3).
pub const WRITE_PROPERTIES: Name = Name::dav("write-properties");
/// `DAV:write-content` (§3.4).
pub const WRITE_CONTENT: Name = Name::dav("write-content");
/// `DAV:unlock` (§3.5).
pub const UNLOCK: Name = Name::dav("unlock");
/// `DAV:read-acl` (§3.6).
pub const READ_ACL: Name = Name::dav("read-acl");
/// `DAV:read-current-user-privilege-set` (§3.7).
pub const READ_CURRENT_USER_PRIVILEGE_SET: Name = Name::dav("read-current-user-privilege-set");
/// `DAV:write-acl` (§3.8).
pub const WRITE_ACL: Name = Name::dav("write-acl");
/// `DAV:bind` (§3.9): add members to a collection.
pub const BIND: Name = Name::dav("bind");
/// `DAV:unbind` (§3.10): remove members from a collection.
pub const UNBIND: Name = Name::dav("unbind");
/// `DAV:all` (§3.11): every privilege.
pub const ALL: Name = Name::dav("all");

/// `DAV:principal`, the resource type of principals (§4).
pub const PRINCIPAL: Name = Name::dav("principal");
/// `DAV:alternate-URI-set` (§4.1), protected.
pub const ALTERNATE_URI_SET: Name = Name::dav("alternate-URI-set");
/// `DAV:principal-URL` (§4.2), protected: the URL that identifies the
/// principal in ACEs.
pub const PRINCIPAL_URL: Name = Name::dav("principal-URL");
/// `DAV:group-member-set` (§4.3): the direct members of a group.
pub const GROUP_MEMBER_SET: Name = Name::dav("group-member-set");
/// `DAV:group-membership` (§4.4), protected: the groups a principal is
/// directly a member of.
pub const GROUP_MEMBERSHIP: Name = Name::dav("group-membership");
/// `DAV:owner` (§5.1).
pub const OWNER: Name = Name::dav("owner");
/// `DAV:group` (§5.2).
pub const GROUP: Name = Name::dav("group");
/// `DAV:supported-privilege-set` (§5.3), protected.
pub const SUPPORTED_PRIVILEGE_SET: Name = Name::dav("supported-privilege-set");
/// `DAV:current-user-privilege-set` (§5.4), protected.
pub const CURRENT_USER_PRIVILEGE_SET: Name = Name::dav("current-user-privilege-set");
/// `DAV:acl` (§5.5), protected: set with the `ACL` method.
pub const ACL: Name = Name::dav("acl");
/// `DAV:acl-restrictions` (§5.6), protected.
pub const ACL_RESTRICTIONS: Name = Name::dav("acl-restrictions");
/// `DAV:inherited-acl-set` (§5.7), protected.
pub const INHERITED_ACL_SET: Name = Name::dav("inherited-acl-set");
/// `DAV:principal-collection-set` (§5.8), protected.
pub const PRINCIPAL_COLLECTION_SET: Name = Name::dav("principal-collection-set");

/// The precondition of every method (§7.1.1), with 403 (Forbidden):
/// see [`NeedPrivileges`].
pub const NEED_PRIVILEGES: Name = Name::dav("need-privileges");
/// `DAV:no-ace-conflict` (§8.1.1).
pub const NO_ACE_CONFLICT: Name = Name::dav("no-ace-conflict");
/// `DAV:no-protected-ace-conflict` (§8.1.1).
pub const NO_PROTECTED_ACE_CONFLICT: Name = Name::dav("no-protected-ace-conflict");
/// `DAV:no-inherited-ace-conflict` (§8.1.1).
pub const NO_INHERITED_ACE_CONFLICT: Name = Name::dav("no-inherited-ace-conflict");
/// `DAV:limited-number-of-aces` (§8.1.1).
pub const LIMITED_NUMBER_OF_ACES: Name = Name::dav("limited-number-of-aces");
/// `DAV:deny-before-grant` (§8.1.1), also a restriction (§5.6.3).
pub const DENY_BEFORE_GRANT: Name = Name::dav("deny-before-grant");
/// `DAV:grant-only` (§8.1.1), also a restriction (§5.6.1).
pub const GRANT_ONLY: Name = Name::dav("grant-only");
/// `DAV:no-invert` (§8.1.1), also a restriction (§5.6.2).
pub const NO_INVERT: Name = Name::dav("no-invert");
/// `DAV:no-abstract` (§8.1.1).
pub const NO_ABSTRACT: Name = Name::dav("no-abstract");
/// `DAV:not-supported-privilege` (§8.1.1).
pub const NOT_SUPPORTED_PRIVILEGE: Name = Name::dav("not-supported-privilege");
/// `DAV:missing-required-principal` (§8.1.1).
pub const MISSING_REQUIRED_PRINCIPAL: Name = Name::dav("missing-required-principal");
/// `DAV:recognized-principal` (§8.1.1).
pub const RECOGNIZED_PRINCIPAL: Name = Name::dav("recognized-principal");
/// `DAV:allowed-principal` (§8.1.1).
pub const ALLOWED_PRINCIPAL: Name = Name::dav("allowed-principal");
/// `DAV:number-of-matches-within-limits` (§9.2, §9.4), a postcondition
/// of the reports.
pub const NUMBER_OF_MATCHES_WITHIN_LIMITS: Name = Name::dav("number-of-matches-within-limits");

/// `DAV:acl-principal-prop-set` report (§9.2).
pub const ACL_PRINCIPAL_PROP_SET: Name = Name::dav("acl-principal-prop-set");
/// `DAV:principal-match` report (§9.3).
pub const PRINCIPAL_MATCH: Name = Name::dav("principal-match");
/// `DAV:principal-property-search` report (§9.4).
pub const PRINCIPAL_PROPERTY_SEARCH: Name = Name::dav("principal-property-search");
/// `DAV:principal-search-property-set` report (§9.5).
pub const PRINCIPAL_SEARCH_PROPERTY_SET: Name = Name::dav("principal-search-property-set");

/// Whether a report of §9 may run with `depth`: they are defined for
/// `Depth: 0` only, the default of `REPORT`; others get 400 (Bad
/// Request).
pub fn report_depth_ok(depth: Option<Depth>) -> bool {
    matches!(depth, None | Some(Depth::Zero))
}

/// A property holding a set of `DAV:href`s, such as
/// `DAV:alternate-URI-set`, `DAV:group-member-set`,
/// `DAV:group-membership`, `DAV:inherited-acl-set` or
/// `DAV:principal-collection-set`.
pub fn href_set(name: Name, uris: &[&str]) -> Element {
    let mut element = Element::new(name);
    for uri in uris {
        element.children.push(Node::Element(href(*uri)));
    }
    element
}

/// The `DAV:href`s of a property such as `DAV:group-member-set`.
pub fn parse_href_set(element: &Element) -> Vec<String> {
    hrefs(element)
}

/// A property holding at most one `DAV:href`, such as `DAV:owner`,
/// `DAV:group` (empty when unknown) or `DAV:principal-URL`.
pub fn principal_property(name: Name, uri: Option<&str>) -> Element {
    let element = Element::new(name);
    match uri {
        Some(uri) => element.with_child(href(uri)),
        None => element,
    }
}

/// The principal a property identifies: its only `DAV:href`. `None` when
/// it has none or several, so that a `DAV:property` principal does not
/// match (§5.5.1).
pub fn single_href(element: &Element) -> Option<String> {
    let mut found = element.elements().filter(|e| e.name.is_dav("href"));
    match (found.next(), found.next()) {
        (Some(uri), None) => Some(value_text(uri)).filter(|uri| !uri.is_empty()),
        _ => None,
    }
}

/// The body of `DAV:need-privileges` (§7.1.1): the resources and the
/// privileges the user lacks on them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NeedPrivileges(pub Vec<(String, Name)>);

impl NeedPrivileges {
    /// The `DAV:error` element of a 403 (Forbidden) answer.
    pub fn to_error(&self) -> Element {
        let mut need = Element::new(NEED_PRIVILEGES);
        for (uri, privilege) in &self.0 {
            let resource = Element::new(Name::dav("resource"))
                .with_child(href(uri.as_str()))
                .with_child(
                    Element::new(Name::dav("privilege"))
                        .with_child(Element::new(privilege.clone())),
                );
            need.children.push(Node::Element(resource));
        }
        Element::new(Name::dav("error")).with_child(need)
    }

    /// Reads the `DAV:need-privileges` of a `DAV:error` element, if it
    /// has one. Each `DAV:resource` must name an href and a privilege.
    pub fn from_error(error: &Element) -> Result<Option<Self>, BodyError> {
        if !error.name.is_dav("error") {
            return Err(BodyError::Invalid("error"));
        }
        let Some(need) = error.elements().find(|e| e.name == NEED_PRIVILEGES) else {
            return Ok(None);
        };
        let mut lacking = Vec::new();
        for resource in need.elements().filter(|e| e.name.is_dav("resource")) {
            let uri = resource
                .dav_child("href")
                .map(value_text)
                .ok_or(BodyError::Invalid("resource"))?;
            let privileges = parse_privileges(resource)?;
            if privileges.is_empty() {
                return Err(BodyError::Invalid("resource"));
            }
            for privilege in privileges {
                lacking.push((uri.clone(), privilege));
            }
        }
        Ok(Some(Self(lacking)))
    }
}

#[cfg(test)]
mod tests;
