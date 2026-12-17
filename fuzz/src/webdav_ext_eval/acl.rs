//! ACL evaluation (RFC 3744 §6) for a user and a resource built from the
//! input.

use std::collections::BTreeSet;

use whitetext_core::webdav::xml::Name;
use whitetext_core::webdav_acl::{
    ALL, Access, Ace, AceKind, Acl, AclTarget, Principal, PrivilegeIndex, SupportedPrivilege,
    SupportedPrivilegeSet, User,
};

use crate::input::Input;

/// The principal URLs a user can be or be a member of.
const PRINCIPALS: [&str; 3] = ["/p/alice", "/p/bob", "/g/staff"];

/// The privileges of the sets, ACEs and checks: the standard ones and
/// some of another namespace.
fn privilege(input: &mut Input<'_>) -> Name {
    let local = [
        "all",
        "read",
        "write",
        "write-properties",
        "write-content",
        "bind",
        "unbind",
        "read-acl",
        "a",
        "b",
        "c",
    ];
    let i = input.choose(local.len());
    if i < 8 {
        Name::dav(local[i])
    } else {
        Name::new("urn:x", local[i])
    }
}

struct Requester {
    authenticated: bool,
    /// Indices into `PRINCIPALS`.
    member_of: [bool; 3],
}

impl User for Requester {
    fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    fn is_or_member_of(&self, principal: &str) -> bool {
        member(self, principal)
    }
}

struct Resource {
    owner: Option<String>,
    group: Option<String>,
    url: Option<String>,
}

impl AclTarget for Resource {
    fn principal_property(&self, name: &Name) -> Option<String> {
        if name.is_dav("owner") {
            self.owner.clone()
        } else if name.is_dav("group") {
            self.group.clone()
        } else {
            None
        }
    }

    fn principal_url(&self) -> Option<String> {
        self.url.clone()
    }
}

fn url(input: &mut Input<'_>) -> Option<String> {
    let i = input.choose(PRINCIPALS.len() + 2);
    PRINCIPALS
        .get(i)
        .map(|p| String::from(*p))
        .or_else(|| (i == PRINCIPALS.len()).then(|| String::from("/p/other")))
}

fn principal(input: &mut Input<'_>) -> Principal {
    match input.choose(9) {
        0 => Principal::All,
        1 => Principal::Authenticated,
        2 => Principal::Unauthenticated,
        3 => Principal::Property(Name::dav("owner")),
        4 => Principal::Property(Name::dav("group")),
        5 => Principal::SelfPrincipal,
        n => Principal::Href(String::from(PRINCIPALS[n - 6])),
    }
}

/// A privilege tree of at most three levels.
fn supported(input: &mut Input<'_>, depth: usize) -> SupportedPrivilege {
    let name = privilege(input);
    let flags = input.byte();
    let children = if depth < 2 {
        usize::from(flags >> 1) % 4
    } else {
        0
    };
    let contains = (0..children).map(|_| supported(input, depth + 1)).collect();
    let mut node = SupportedPrivilege::new(name, "", contains);
    node.is_abstract = flags & 1 != 0;
    node
}

/// Builds an ACL, a supported privilege set, a user and a resource, and
/// checks privileges.
pub(super) fn run(input: &mut Input<'_>) {
    let set = if input.bool() {
        SupportedPrivilegeSet::standard()
    } else {
        let roots = input.choose(3) + 1;
        SupportedPrivilegeSet((0..roots).map(|_| supported(input, 0)).collect())
    };
    let aces = input.choose(9);
    let acl = Acl((0..aces)
        .map(|_| {
            let flags = input.byte();
            let principal = principal(input);
            let privileges: Vec<Name> = (0..=usize::from(flags) % 3)
                .map(|_| privilege(input))
                .collect();
            let mut ace = if flags & 4 == 0 {
                Ace::grant(principal, privileges)
            } else {
                Ace::deny(principal, privileges)
            };
            ace.invert = flags & 8 != 0;
            ace
        })
        .collect());
    let flags = input.byte();
    let user = Requester {
        authenticated: flags & 1 != 0,
        member_of: [flags & 2 != 0, flags & 4 != 0, flags & 8 != 0],
    };
    let target = Resource {
        owner: url(input),
        group: url(input),
        url: url(input),
    };
    let index = set.index();
    for _ in 0..input.choose(4) + 1 {
        let required: Vec<Name> = (0..input.choose(4)).map(|_| privilege(input)).collect();
        let access = acl.check(&required, &set, &user, &target);
        assert_eq!(acl.check_indexed(&required, &index, &user, &target), access);
        assert_eq!(evaluate(&acl, &required, &index, &user, &target), access);
        if let Access::Denied(missing) = &access {
            assert!(!missing.is_empty() && missing.iter().all(|p| required.contains(p)));
        }
    }
    current(&acl, &set, &user, &target);
}

/// `current_user_privileges` lists each supported privilege that is not
/// abstract exactly when `check` grants it alone.
fn current(acl: &Acl, set: &SupportedPrivilegeSet, user: &Requester, target: &Resource) {
    let index = set.index();
    let current = acl.current_user_privileges(set, user, target);
    let unique: BTreeSet<&Name> = current.iter().collect();
    assert_eq!(unique.len(), current.len(), "{current:?}");
    let mut seen = BTreeSet::new();
    for privilege in set.privileges() {
        let name = &privilege.privilege;
        if !seen.insert(name) || index.is_abstract(name) == Some(true) {
            continue;
        }
        let granted = acl.check_indexed(core::slice::from_ref(name), &index, user, target);
        assert_eq!(
            current.contains(name),
            granted == Access::Granted,
            "{name}: {current:?}"
        );
    }
    assert!(current.iter().all(|name| seen.contains(name)));
}

/// Whether the principal of an ACE matches the user (§5.5.1).
fn matches(principal: &Principal, user: &Requester, target: &Resource) -> bool {
    let member = |url: Option<&str>| user.authenticated && url.is_some_and(|u| member(user, u));
    match principal {
        Principal::All => true,
        Principal::Authenticated => user.authenticated,
        Principal::Unauthenticated => !user.authenticated,
        Principal::Href(url) => member(Some(url)),
        Principal::Property(name) if name.is_dav("owner") => member(target.owner.as_deref()),
        Principal::Property(name) if name.is_dav("group") => member(target.group.as_deref()),
        Principal::Property(_) => false,
        Principal::SelfPrincipal => member(target.url.as_deref()),
    }
}

fn member(user: &Requester, url: &str) -> bool {
    PRINCIPALS
        .iter()
        .zip(user.member_of)
        .any(|(p, member)| member && *p == url)
}

/// The evaluation of §6, written independently: the leaf privileges asked
/// for are granted in ACE order, and a deny of one not yet granted (or of
/// `DAV:all`) refuses.
fn evaluate(
    acl: &Acl,
    required: &[Name],
    index: &PrivilegeIndex<'_>,
    user: &Requester,
    target: &Resource,
) -> Access {
    let mut wanted: Vec<Name> = Vec::new();
    for privilege in required {
        for leaf in index.leaves(privilege) {
            if !wanted.contains(&leaf) {
                wanted.push(leaf);
            }
        }
    }
    if wanted.is_empty() {
        return Access::Granted;
    }
    let mut granted: BTreeSet<Name> = BTreeSet::new();
    let denied = |granted: &BTreeSet<Name>| {
        Access::Denied(
            required
                .iter()
                .filter(|p| index.leaves(p).iter().any(|leaf| !granted.contains(leaf)))
                .cloned()
                .collect(),
        )
    };
    for ace in &acl.0 {
        if matches(&ace.principal, user, target) == ace.invert {
            continue;
        }
        for privilege in &ace.privileges {
            if ace.kind == AceKind::Deny && *privilege == ALL {
                return denied(&granted);
            }
            let leaves = index.leaves(privilege);
            let asked = leaves.iter().filter(|leaf| wanted.contains(leaf));
            match ace.kind {
                AceKind::Grant => granted.extend(asked.cloned()),
                AceKind::Deny => {
                    if asked.clone().any(|leaf| !granted.contains(leaf)) {
                        return denied(&granted);
                    }
                }
            }
        }
        if wanted.iter().all(|leaf| granted.contains(leaf)) {
            return Access::Granted;
        }
    }
    denied(&granted)
}
