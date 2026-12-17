//! ACL evaluation (RFC 3744 §6) and the `ACL` method (§8.1).

use alloc::vec::Vec;

use super::ace::{Ace, AceKind, Acl, AclRestrictions, Principal};
use super::privilege::SupportedPrivilegeSet;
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

impl Acl {
    /// Evaluates the ACL for `user` and the `required` privileges, in the
    /// manner of §6: the ACEs that apply to the user are read in order;
    /// grants accumulate, and a deny of a privilege not yet granted ends
    /// the evaluation with a refusal, as does the end of the list.
    /// Aggregate privileges stand for what they contain in `supported`.
    pub fn check<U: User + ?Sized, T: AclTarget + ?Sized>(
        &self,
        required: &[Name],
        supported: &SupportedPrivilegeSet,
        user: &U,
        target: &T,
    ) -> Access {
        let mut wanted: Vec<Name> = Vec::new();
        for privilege in required {
            for leaf in supported.leaves(privilege) {
                if !wanted.contains(&leaf) {
                    wanted.push(leaf);
                }
            }
        }
        let mut granted = alloc::vec![false; wanted.len()];
        let denied = |granted: &[bool]| {
            Access::Denied(
                required
                    .iter()
                    .filter(|privilege| {
                        supported.leaves(privilege).iter().any(|leaf| {
                            wanted
                                .iter()
                                .position(|w| w == leaf)
                                .is_some_and(|i| !granted[i])
                        })
                    })
                    .cloned()
                    .collect(),
            )
        };
        if wanted.is_empty() {
            return Access::Granted;
        }
        for ace in &self.0 {
            if !ace.applies(user, target) {
                continue;
            }
            for privilege in &ace.privileges {
                for leaf in supported.leaves(privilege) {
                    let Some(i) = wanted.iter().position(|w| *w == leaf) else {
                        continue;
                    };
                    match ace.kind {
                        AceKind::Grant => granted[i] = true,
                        AceKind::Deny if !granted[i] => return denied(&granted),
                        AceKind::Deny => {}
                    }
                }
            }
            if granted.iter().all(|g| *g) {
                return Access::Granted;
            }
        }
        denied(&granted)
    }

    /// The value of `DAV:current-user-privilege-set` (§5.4): every
    /// privilege of `supported` that is not abstract and that the ACL
    /// grants to `user`, aggregates and what they contain alike.
    pub fn current_user_privileges<U: User + ?Sized, T: AclTarget + ?Sized>(
        &self,
        supported: &SupportedPrivilegeSet,
        user: &U,
        target: &T,
    ) -> Vec<Name> {
        let mut privileges: Vec<Name> = Vec::new();
        for privilege in supported.privileges() {
            if privilege.is_abstract || privileges.contains(&privilege.privilege) {
                continue;
            }
            let required = core::slice::from_ref(&privilege.privilege);
            if self.check(required, supported, user, target) == Access::Granted {
                privileges.push(privilege.privilege.clone());
            }
        }
        privileges
    }

    /// The principals of the ACL for the `DAV:acl-principal-prop-set`
    /// report (§9.2): the URLs of `DAV:href` principals that are not of
    /// another scheme than http(s), and those `DAV:property` principals
    /// name on `target`, each once, in order.
    pub fn principal_urls<T: AclTarget + ?Sized>(&self, target: &T) -> Vec<alloc::string::String> {
        let mut urls: Vec<alloc::string::String> = Vec::new();
        for ace in &self.0 {
            let url = match &ace.principal {
                Principal::Href(uri) if is_http(uri) => Some(uri.clone()),
                Principal::Property(name) => target.principal_property(name),
                _ => None,
            };
            if let Some(url) = url
                && !urls.contains(&url)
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
    /// `DAV:allowed-principal`. Deny ACEs that conflict with protected
    /// ACEs are refused; conflicts with inherited ACEs are allowed and
    /// left to evaluation (§8.1.1 lets a server choose). `deny-before-
    /// grant` is enforced when the restrictions list it. A refusal is a
    /// precondition for a 403 (Forbidden) answer.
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
        let mut seen_grant = false;
        for ace in &submitted {
            if ace.invert && self.restrictions.no_invert {
                return refuse(super::NO_INVERT);
            }
            match ace.kind {
                AceKind::Deny if self.restrictions.grant_only => return refuse(super::GRANT_ONLY),
                AceKind::Deny if seen_grant && self.restrictions.deny_before_grant => {
                    return refuse(super::DENY_BEFORE_GRANT);
                }
                AceKind::Deny => {}
                AceKind::Grant => seen_grant = true,
            }
            for privilege in &ace.privileges {
                match self.supported.find(privilege) {
                    None => return refuse(super::NOT_SUPPORTED_PRIVILEGE),
                    Some(found) if found.is_abstract => return refuse(super::NO_ABSTRACT),
                    Some(_) => {}
                }
            }
            principal(&ace.principal)?;
            if current
                .0
                .iter()
                .filter(|other| other.protected && other.inherited.is_none())
                .any(|other| self.conflicts(ace, other))
            {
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

    /// Whether two ACEs of the same principal grant and deny a common
    /// privilege.
    fn conflicts(&self, a: &Ace, b: &Ace) -> bool {
        if a.kind == b.kind || a.principal != b.principal || a.invert != b.invert {
            return false;
        }
        let leaves = |ace: &Ace| -> Vec<Name> {
            ace.privileges
                .iter()
                .flat_map(|privilege| self.supported.leaves(privilege))
                .collect()
        };
        let b = leaves(b);
        leaves(a).iter().any(|leaf| b.contains(leaf))
    }
}
