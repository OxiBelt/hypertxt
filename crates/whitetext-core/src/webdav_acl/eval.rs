//! ACL evaluation (RFC 3744 §6) and the `ACL` method (§8.1).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::ALL;
use super::ace::{Ace, AceKind, Acl, AclRestrictions, Principal};
use super::privilege::{PrivilegeIndex, SupportedPrivilegeSet};
use crate::webdav::Condition;
use crate::webdav::xml::Name;

/// The user a request is made for.
pub trait User {
    /// Whether the user is authenticated.
    fn is_authenticated(&self) -> bool;

    /// Whether the user is the principal with the URL `principal`, or a
    /// member of it, directly or through other groups. Only called for
    /// authenticated users.
    fn is_or_member_of(&self, principal: &str) -> bool;
}

/// The resource an ACL belongs to.
pub trait AclTarget {
    /// The principal URL in the property `name` of the resource, for a
    /// `DAV:property` principal: the only `DAV:href` of the value
    /// ([`single_href`](super::single_href)), or `None`.
    ///
    /// Whoever can write the property decides whom such an ACE applies
    /// to, so answer only for properties the server controls, such as
    /// `DAV:owner` and `DAV:group`, and `None` for dead properties that
    /// clients write with `PROPPATCH`. The `principal` callback of
    /// [`AclPolicy::apply`] sees `DAV:property` principals too and can
    /// refuse those that name other properties.
    fn principal_property(&self, name: &Name) -> Option<alloc::string::String>;

    /// The principal URL of the resource when it is a principal, for
    /// `DAV:self`.
    fn principal_url(&self) -> Option<alloc::string::String> {
        None
    }
}

/// The result of evaluating an ACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// Every privilege is granted.
    Granted,
    /// The privileges asked for that are not granted, for
    /// [`NeedPrivileges`](super::NeedPrivileges).
    Denied(Vec<Name>),
}

impl Principal {
    /// Whether `user` matches the principal in an ACL of `target`
    /// (§5.5.1).
    pub fn matches<U: User + ?Sized, T: AclTarget + ?Sized>(&self, user: &U, target: &T) -> bool {
        let member = |principal: Option<alloc::string::String>| {
            user.is_authenticated() && principal.is_some_and(|p| user.is_or_member_of(&p))
        };
        match self {
            Self::All => true,
            Self::Authenticated => user.is_authenticated(),
            Self::Unauthenticated => !user.is_authenticated(),
            Self::Href(uri) => user.is_authenticated() && user.is_or_member_of(uri),
            Self::Property(name) => member(target.principal_property(name)),
            Self::SelfPrincipal => member(target.principal_url()),
        }
    }
}

impl Ace {
    /// Whether the ACE applies to `user`, `DAV:invert` included.
    pub fn applies<U: User + ?Sized, T: AclTarget + ?Sized>(&self, user: &U, target: &T) -> bool {
        self.principal.matches(user, target) != self.invert
    }
}

/// One privilege an evaluation looks for: a supported leaf, or a
/// privilege the set does not list, which stands for itself.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key<'n> {
    Leaf(usize),
    Other(&'n Name),
}

/// The keys a privilege stands for.
enum Keys<'x> {
    Leaves(&'x [usize]),
    One(Key<'x>),
}

impl<'x> Keys<'x> {
    fn of(index: &'x PrivilegeIndex<'_>, privilege: &'x Name) -> Self {
        match index.leaf_ids(privilege) {
            Some(ids) => Self::Leaves(ids),
            None => Self::One(Key::Other(privilege)),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Leaves(ids) => ids.len(),
            Self::One(_) => 1,
        }
    }

    fn contains(&self, key: &Key<'_>) -> bool {
        match (self, key) {
            (Self::Leaves(ids), Key::Leaf(id)) => ids.binary_search(id).is_ok(),
            (Self::One(Key::Other(a)), Key::Other(b)) => a == b,
            _ => false,
        }
    }

    fn for_each(&self, mut f: impl FnMut(Key<'x>)) {
        match self {
            Self::Leaves(ids) => ids.iter().for_each(|&id| f(Key::Leaf(id))),
            Self::One(key) => f(*key),
        }
    }
}

impl Acl {
    /// Evaluates the ACL for `user` and the `required` privileges, in the
    /// manner of §6: the ACEs that apply to the user are read in order;
    /// grants accumulate, and a deny of a privilege not yet granted ends
    /// the evaluation with a refusal, as does the end of the list.
    /// Aggregate privileges stand for what they contain in `supported`,
    /// and a privilege it does not list stands for itself. A deny of
    /// `DAV:all` denies every privilege, listed or not, while a grant of
    /// `DAV:all` grants only the supported ones (§3.11), so the check
    /// fails closed. An empty `required` is granted.
    pub fn check<U: User + ?Sized, T: AclTarget + ?Sized>(
        &self,
        required: &[Name],
        supported: &SupportedPrivilegeSet,
        user: &U,
        target: &T,
    ) -> Access {
        self.check_indexed(required, &supported.index(), user, target)
    }

    /// [`check`](Self::check) with a prepared [`PrivilegeIndex`], for
    /// many checks against the same set. The work grows with the ACEs
    /// that apply times the privileges they name, each costing a lookup.
    pub fn check_indexed<U: User + ?Sized, T: AclTarget + ?Sized>(
        &self,
        required: &[Name],
        index: &PrivilegeIndex<'_>,
        user: &U,
        target: &T,
    ) -> Access {
        let mut wanted: BTreeMap<Key<'_>, usize> = BTreeMap::new();
        for privilege in required {
            Keys::of(index, privilege).for_each(|key| {
                let next = wanted.len();
                wanted.entry(key).or_insert(next);
            });
        }
        if wanted.is_empty() {
            return Access::Granted;
        }
        let mut granted = alloc::vec![false; wanted.len()];
        let mut missing = wanted.len();
        let denied = |granted: &[bool]| {
            let open = |key: Key<'_>| wanted.get(&key).is_some_and(|&i| !granted[i]);
            Access::Denied(
                required
                    .iter()
                    .filter(|privilege| {
                        let mut any = false;
                        Keys::of(index, privilege).for_each(|key| any |= open(key));
                        any
                    })
                    .cloned()
                    .collect(),
            )
        };
        for ace in self.0.iter().filter(|ace| ace.applies(user, target)) {
            for privilege in &ace.privileges {
                if ace.kind == AceKind::Deny && *privilege == ALL {
                    return denied(&granted);
                }
                let keys = Keys::of(index, privilege);
                let mut matched = |i: usize| match ace.kind {
                    AceKind::Grant => {
                        if !granted[i] {
                            granted[i] = true;
                            missing -= 1;
                        }
                        true
                    }
                    AceKind::Deny => granted[i],
                };
                // Walk whichever side is smaller.
                let ok = if keys.len() > wanted.len() {
                    wanted
                        .iter()
                        .filter(|(key, _)| keys.contains(key))
                        .fold(true, |ok, (_, &i)| matched(i) && ok)
                } else {
                    let mut ok = true;
                    keys.for_each(|key| {
                        if let Some(&i) = wanted.get(&key) {
                            ok &= matched(i);
                        }
                    });
                    ok
                };
                if !ok {
                    return denied(&granted);
                }
            }
            if missing == 0 {
                return Access::Granted;
            }
        }
        denied(&granted)
    }

    /// The value of `DAV:current-user-privilege-set` (§5.4): every
    /// privilege of `supported` that is not abstract and that this ACL
    /// grants to `user`, aggregates and what they contain alike. The
    /// server combines it with the ACLs of `DAV:inherited-acl-set`
    /// (§5.7), which this ACL does not hold.
    ///
    /// The §6 evaluation of a set of leaf privileges succeeds exactly
    /// when each leaf is granted by an applying ACE before any applying
    /// ACE denies it (a deny of `DAV:all` denies every leaf). So one pass
    /// over the ACL finds, for each leaf, whether that holds, and a
    /// privilege is granted when it holds for all its leaves: the work
    /// grows with the ACL plus the size of the privilege trees, not with
    /// their product.
    pub fn current_user_privileges<U: User + ?Sized, T: AclTarget + ?Sized>(
        &self,
        supported: &SupportedPrivilegeSet,
        user: &U,
        target: &T,
    ) -> Vec<Name> {
        let index = supported.index();
        // `None` until decided; then whether the leaf was granted first.
        let mut decided: Vec<Option<bool>> = alloc::vec![None; index.leaf_count()];
        let mut done: BTreeSet<(bool, &Name)> = BTreeSet::new();
        'aces: for ace in self.0.iter().filter(|ace| ace.applies(user, target)) {
            let grant = ace.kind == AceKind::Grant;
            for privilege in &ace.privileges {
                if !grant && *privilege == ALL {
                    // Every leaf not granted yet is denied.
                    for leaf in decided.iter_mut().filter(|leaf| leaf.is_none()) {
                        *leaf = Some(false);
                    }
                    break 'aces;
                }
                // A name seen with the same kind decides nothing new.
                if !done.insert((grant, privilege)) {
                    continue;
                }
                if let Some(ids) = index.leaf_ids(privilege) {
                    for &id in ids {
                        decided[id].get_or_insert(grant);
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        let mut privileges: Vec<Name> = Vec::new();
        for privilege in supported.privileges() {
            let name = &privilege.privilege;
            if !seen.insert(name) || index.is_abstract(name) == Some(true) {
                continue;
            }
            let granted = index
                .leaf_ids(name)
                .is_some_and(|ids| ids.iter().all(|&id| decided[id] == Some(true)));
            if granted {
                privileges.push(name.clone());
            }
        }
        privileges
    }

    /// The principals of the ACL for the `DAV:acl-principal-prop-set`
    /// report (§9.2): the URLs of `DAV:href` principals that are not of
    /// another scheme than http(s), and those `DAV:property` principals
    /// name on `target`, each once, in order. URLs compare as strings,
    /// without normalization.
    pub fn principal_urls<T: AclTarget + ?Sized>(&self, target: &T) -> Vec<alloc::string::String> {
        let mut seen = BTreeSet::new();
        let mut urls: Vec<alloc::string::String> = Vec::new();
        for ace in &self.0 {
            let url = match &ace.principal {
                Principal::Href(uri) if is_http(uri) => Some(uri.clone()),
                Principal::Property(name) => target.principal_property(name),
                _ => None,
            };
            if let Some(url) = url
                && seen.insert(url.clone())
            {
                urls.push(url);
            }
        }
        urls
    }
}

/// Whether a principal URL is an http(s) URL or a relative reference.
fn is_http(uri: &str) -> bool {
    match crate::uri::Reference::parse(uri.as_bytes()) {
        Ok(reference) => reference.scheme().is_none_or(|scheme| {
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
        }),
        Err(_) => false,
    }
}

/// What a resource lets an `ACL` request set (RFC 3744 §8.1.1).
#[derive(Clone, Copy, Debug)]
pub struct AclPolicy<'a> {
    /// `DAV:supported-privilege-set`.
    pub supported: &'a SupportedPrivilegeSet,
    /// `DAV:acl-restrictions`.
    pub restrictions: &'a AclRestrictions,
    /// The most ACEs a request may submit, if limited.
    pub max_aces: Option<usize>,
}

impl AclPolicy<'_> {
    /// Applies the ACEs of an `ACL` request to `current` (§8.1): the
    /// result keeps the protected and inherited ACEs of `current` and
    /// puts the submitted ones in place of its other ACEs (where the
    /// first of them was, or else before the first inherited ACE).
    ///
    /// A submitted ACE marked protected or inherited is accepted only as
    /// a copy of such an ACE of `current`, and is then dropped. Every
    /// `DAV:href` principal goes through `principal`, which answers with
    /// `DAV:recognized-principal` or `DAV:allowed-principal` to refuse
    /// it; other principals go through it too, for
    /// `DAV:allowed-principal` (such as `DAV:property` principals naming
    /// properties clients can write). A submitted ACE that grants what a
    /// protected ACE of the same principal denies, or denies what it
    /// grants, is refused; conflicts with inherited ACEs are allowed and
    /// left to evaluation (§8.1.1 lets a server choose). Principals
    /// compare by structure: hrefs as strings, and a `DAV:property`
    /// principal never equals an href.
    ///
    /// Privileges must be listed in the supported set, `DAV:all`
    /// included, although [`Acl::check`] gives an unlisted `DAV:all` a
    /// meaning. `deny-before-grant` is enforced, when the restrictions
    /// list it, on the resulting ACL: every non-inherited deny ACE,
    /// protected ones included, must come before every non-inherited
    /// grant ACE (§8.1.1). RFC 3744 §6 shows a deny after a grant
    /// without that restriction, so it is not enforced otherwise. A
    /// refusal is a precondition for a 403 (Forbidden) answer.
    pub fn apply(
        &self,
        current: &Acl,
        request: &Acl,
        mut principal: impl FnMut(&Principal) -> Result<(), Condition>,
    ) -> Result<Acl, Condition> {
        let refuse = |name: Name| Err(Condition::new(name));
        let mut submitted = Vec::new();
        for ace in &request.0 {
            if !ace.is_modifiable() {
                if current.0.contains(ace) {
                    continue;
                }
                return refuse(if ace.inherited.is_some() {
                    super::NO_INHERITED_ACE_CONFLICT
                } else {
                    super::NO_PROTECTED_ACE_CONFLICT
                });
            }
            submitted.push(ace);
        }
        if self.max_aces.is_some_and(|max| submitted.len() > max) {
            return refuse(super::LIMITED_NUMBER_OF_ACES);
        }
        let index = self.supported.index();
        let protected: Vec<&Ace> = current
            .0
            .iter()
            .filter(|other| other.protected && other.inherited.is_none())
            .collect();
        for ace in &submitted {
            if ace.invert && self.restrictions.no_invert {
                return refuse(super::NO_INVERT);
            }
            if ace.kind == AceKind::Deny && self.restrictions.grant_only {
                return refuse(super::GRANT_ONLY);
            }
            for privilege in &ace.privileges {
                match index.is_abstract(privilege) {
                    None => return refuse(super::NOT_SUPPORTED_PRIVILEGE),
                    Some(true) => return refuse(super::NO_ABSTRACT),
                    Some(false) => {}
                }
            }
            principal(&ace.principal)?;
            if protected.iter().any(|other| conflicts(&index, ace, other)) {
                return refuse(super::NO_PROTECTED_ACE_CONFLICT);
            }
        }
        let mut result = Vec::with_capacity(current.0.len() + submitted.len());
        let mut placed = false;
        for ace in &current.0 {
            if ace.is_modifiable() || (ace.inherited.is_some() && !placed) {
                if !placed {
                    result.extend(submitted.iter().map(|ace| (*ace).clone()));
                    placed = true;
                }
                if ace.is_modifiable() {
                    continue;
                }
            }
            result.push(ace.clone());
        }
        if !placed {
            result.extend(submitted.iter().map(|ace| (*ace).clone()));
        }
        if self.restrictions.deny_before_grant {
            let mut seen_grant = false;
            for ace in result.iter().filter(|ace| ace.inherited.is_none()) {
                match ace.kind {
                    AceKind::Grant => seen_grant = true,
                    AceKind::Deny if seen_grant => return refuse(super::DENY_BEFORE_GRANT),
                    AceKind::Deny => {}
                }
            }
        }
        for required in &self.restrictions.required_principals {
            if !result
                .iter()
                .any(|ace| !ace.invert && ace.principal == *required)
            {
                return refuse(super::MISSING_REQUIRED_PRINCIPAL);
            }
        }
        Ok(Acl(result))
    }
}

/// Whether two ACEs of the same principal grant and deny a common
/// privilege.
fn conflicts(index: &PrivilegeIndex<'_>, a: &Ace, b: &Ace) -> bool {
    if a.kind == b.kind || a.principal != b.principal || a.invert != b.invert {
        return false;
    }
    // A deny of DAV:all conflicts with any grant (§3.11).
    let deny = if a.kind == AceKind::Deny { a } else { b };
    if deny.privileges.contains(&ALL) && !a.privileges.is_empty() && !b.privileges.is_empty() {
        return true;
    }
    let mut keys = BTreeSet::new();
    for privilege in &a.privileges {
        Keys::of(index, privilege).for_each(|key| {
            keys.insert(key);
        });
    }
    let mut common = false;
    for privilege in &b.privileges {
        Keys::of(index, privilege).for_each(|key| common |= keys.contains(&key));
    }
    common
}
