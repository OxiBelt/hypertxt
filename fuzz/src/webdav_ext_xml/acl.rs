//! Access control (RFC 3744): ACLs, restrictions, privileges, principal
//! properties and the access control reports.

use whitetext_core::webdav::xml::{Element, Limits};
use whitetext_core::webdav_acl::{
    Acl, AclPrincipalPropSet, AclRestrictions, NeedPrivileges, PrincipalMatch,
    PrincipalPropertySearch, PrincipalSearchPropertySet, SupportedPrivilegeSet, href_set,
    parse_href_set, parse_privileges, principal_property, privilege_set, single_href,
};

use super::{back, rooted};
use crate::webdav_xml::reread;

/// The element readers.
pub(super) fn elements(element: &Element) {
    if let Ok(acl) = Acl::from_element(element) {
        back(&acl, &acl.to_element(), Acl::from_element);
    }
    if let Ok(restrictions) = AclRestrictions::from_element(element) {
        back(
            &restrictions,
            &restrictions.to_element(),
            AclRestrictions::from_element,
        );
    }
    if let Ok(set) = SupportedPrivilegeSet::from_element(element) {
        back(&set, &set.to_element(), SupportedPrivilegeSet::from_element);
        privileges(&set);
    }
    reports(element);
    if let Ok(names) = parse_privileges(element) {
        let written = privilege_set(element.name.clone(), &names);
        back(&names, &written, parse_privileges);
    }
    if let Ok(Some(need)) = NeedPrivileges::from_error(element) {
        let written = need.to_error();
        assert_eq!(NeedPrivileges::from_error(&written), Ok(Some(need)));
    }
    let uris = parse_href_set(element);
    let refs: Vec<&str> = uris.iter().map(String::as_str).collect();
    assert_eq!(parse_href_set(&href_set(element.name.clone(), &refs)), uris);
    if let Some(uri) = single_href(element) {
        let written = principal_property(element.name.clone(), Some(&uri));
        assert_eq!(single_href(&written), Some(uri));
    }
}

/// A supported privilege set and its index agree.
fn privileges(set: &SupportedPrivilegeSet) {
    let index = set.index();
    for privilege in set.privileges() {
        let name = &privilege.privilege;
        let first = set.find(name).expect("a listed privilege is found");
        assert!(core::ptr::eq(index.find(name).unwrap(), first));
        let leaves = index.leaves(name);
        assert!(!leaves.is_empty());
        assert_eq!(set.leaves(name), leaves);
        if privilege.contains.is_empty() {
            assert!(leaves.contains(name), "{name}: {leaves:?}");
        }
    }
}

/// The reports of §9.
fn reports(element: &Element) {
    if let Ok(report) = AclPrincipalPropSet::from_element(element) {
        back(
            &report,
            &report.to_element(),
            AclPrincipalPropSet::from_element,
        );
    }
    if let Ok(report) = PrincipalMatch::from_element(element) {
        back(&report, &report.to_element(), PrincipalMatch::from_element);
    }
    if let Ok(report) = PrincipalPropertySearch::from_element(element) {
        back(
            &report,
            &report.to_element(),
            PrincipalPropertySearch::from_element,
        );
    }
    if let Ok(set) = PrincipalSearchPropertySet::from_element(element) {
        back(
            &set,
            &set.to_element(),
            PrincipalSearchPropertySet::from_element,
        );
    }
    let _ = PrincipalSearchPropertySet::check_request(element);
}

/// The `ACL` request body.
pub(super) fn documents(tree: &Element, document: &[u8], limits: &Limits) {
    if rooted(tree, "acl")
        && let Ok(acl) = Acl::parse(document, limits)
    {
        assert_eq!(Ok(&acl), Acl::from_element(tree).as_ref());
        reread(&acl.to_element(), |doc| Acl::parse(doc, limits), &acl);
    }
}
