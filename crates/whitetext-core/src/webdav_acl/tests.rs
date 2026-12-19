use alloc::string::String;
use alloc::vec::Vec;

use super::*;
use crate::webdav::Condition;
use crate::webdav::xml::{self, Limits};

const LIMITS: Limits = Limits::DEFAULT;

fn element(xml: &str) -> Element {
    xml::parse(xml.as_bytes(), &LIMITS).unwrap()
}

/// The privilege tree of RFC 3744 §5.3.1.
const TREE: &str = "<D:supported-privilege-set xmlns:D=\"DAV:\">\
    <D:supported-privilege><D:privilege><D:all/></D:privilege><D:abstract/>\
      <D:description xml:lang=\"en\">Any operation</D:description>\
      <D:supported-privilege><D:privilege><D:read/></D:privilege>\
        <D:description xml:lang=\"en\">Read any object</D:description>\
        <D:supported-privilege><D:privilege><D:read-acl/></D:privilege><D:abstract/>\
          <D:description xml:lang=\"en\">Read ACL</D:description></D:supported-privilege>\
        <D:supported-privilege><D:privilege><D:read-current-user-privilege-set/></D:privilege>\
          <D:abstract/><D:description xml:lang=\"en\">Read current user privilege set property\
          </D:description></D:supported-privilege>\
      </D:supported-privilege>\
      <D:supported-privilege><D:privilege><D:write/></D:privilege>\
        <D:description xml:lang=\"en\">Write any object</D:description>\
        <D:supported-privilege><D:privilege><D:write-acl/></D:privilege>\
          <D:description xml:lang=\"en\">Write ACL</D:description><D:abstract/></D:supported-privilege>\
        <D:supported-privilege><D:privilege><D:write-properties/></D:privilege>\
          <D:description xml:lang=\"en\">Write properties</D:description></D:supported-privilege>\
        <D:supported-privilege><D:privilege><D:write-content/></D:privilege>\
          <D:description xml:lang=\"en\">Write resource content</D:description></D:supported-privilege>\
      </D:supported-privilege>\
      <D:supported-privilege><D:privilege><D:unlock/></D:privilege>\
        <D:description xml:lang=\"en\">Unlock resource</D:description></D:supported-privilege>\
    </D:supported-privilege>\
    </D:supported-privilege-set>";

/// The ACL method body of RFC 3744 §8.1.2.
const ACL_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
    <D:acl xmlns:D=\"DAV:\">\
      <D:ace><D:principal><D:href>http://www.example.com/users/esedlar</D:href></D:principal>\
        <D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege></D:grant>\
      </D:ace>\
      <D:ace><D:principal><D:property><D:owner/></D:property></D:principal>\
        <D:grant><D:privilege><D:read-acl/></D:privilege><D:privilege><D:write-acl/></D:privilege>\
        </D:grant></D:ace>\
      <D:ace><D:principal><D:all/></D:principal>\
        <D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>\
    </D:acl>";

/// A user who is some principals.
struct Someone(Option<&'static [&'static str]>);

impl User for Someone {
    fn is_authenticated(&self) -> bool {
        self.0.is_some()
    }

    fn is_or_member_of(&self, principal: &str) -> bool {
        self.0.is_some_and(|ps| ps.contains(&principal))
    }
}

/// A resource with an owner and a group, possibly a principal itself.
struct Target {
    owner: Option<&'static str>,
    group: Option<&'static str>,
    principal: Option<&'static str>,
}

impl AclTarget for Target {
    fn principal_property(&self, name: &Name) -> Option<String> {
        if *name == OWNER {
            self.owner.map(String::from)
        } else if *name == GROUP {
            self.group.map(String::from)
        } else {
            None
        }
    }

    fn principal_url(&self) -> Option<String> {
        self.principal.map(String::from)
    }
}

const NOBODY: Target = Target {
    owner: None,
    group: None,
    principal: None,
};

#[test]
fn rfc_supported_privileges() {
    let set = SupportedPrivilegeSet::from_element(&element(TREE)).unwrap();
    let all = set.find(&ALL).unwrap();
    assert!(all.is_abstract);
    assert_eq!(all.description, "Any operation");
    assert_eq!(all.language.as_deref(), Some("en"));
    assert_eq!(set.privileges().len(), 9);
    assert_eq!(
        set.leaves(&READ),
        [READ_ACL, READ_CURRENT_USER_PRIVILEGE_SET]
    );
    assert_eq!(
        set.leaves(&WRITE),
        [WRITE_ACL, WRITE_PROPERTIES, WRITE_CONTENT]
    );
    assert_eq!(set.leaves(&UNLOCK), [UNLOCK]);
    assert_eq!(set.leaves(&BIND), [BIND]);
    assert_eq!(set.leaves(&ALL).len(), 6);
    let xml = set.to_element().to_document().unwrap();
    assert_eq!(SupportedPrivilegeSet::from_element(&element(&xml)), Ok(set));
    // The standard tree and DAV:all when the set has no such node.
    let standard = SupportedPrivilegeSet::standard();
    assert_eq!(
        standard.leaves(&WRITE),
        [WRITE_PROPERTIES, WRITE_CONTENT, BIND, UNBIND]
    );
    let flat = SupportedPrivilegeSet(standard.find(&ALL).unwrap().contains.clone());
    assert_eq!(flat.leaves(&ALL).len(), 9);
    // Nesting is bounded.
    let deep = alloc::format!(
        "<D:supported-privilege-set xmlns:D=\"DAV:\">{}{}</D:supported-privilege-set>",
        "<D:supported-privilege><D:privilege><D:p/></D:privilege><D:description/>".repeat(40),
        "</D:supported-privilege>".repeat(40)
    );
    if let Ok(deep) = xml::parse(deep.as_bytes(), &LIMITS) {
        assert!(SupportedPrivilegeSet::from_element(&deep).is_err());
    }
}

#[test]
fn rfc_acl_bodies() {
    let acl = Acl::parse(ACL_BODY.as_bytes(), &LIMITS).unwrap();
    assert_eq!(
        acl.0,
        [
            Ace::grant(
                Principal::Href(String::from("http://www.example.com/users/esedlar")),
                [READ, WRITE]
            ),
            Ace::grant(Principal::Property(OWNER), [READ_ACL, WRITE_ACL]),
            Ace::grant(Principal::All, [READ]),
        ]
    );
    let xml = acl.to_element().to_document().unwrap();
    assert_eq!(Acl::parse(xml.as_bytes(), &LIMITS), Ok(acl));
    // Every form of an ACE survives a round trip.
    let mut deny = Ace::deny(Principal::SelfPrincipal, [WRITE_ACL]);
    deny.invert = true;
    deny.protected = true;
    deny.inherited = Some(String::from("/top/"));
    let acl = Acl(alloc::vec![
        deny,
        Ace::grant(Principal::Authenticated, [READ]),
        Ace::grant(Principal::Unauthenticated, [Name::new("urn:x", "p")]),
    ]);
    let xml = acl.to_element().to_document().unwrap();
    assert_eq!(Acl::parse(xml.as_bytes(), &LIMITS), Ok(acl));
    for bad in [
        "<D:ace><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>",
        "<D:ace><D:principal><D:all/></D:principal></D:ace>",
        "<D:ace><D:principal><D:all/></D:principal><D:grant/></D:ace>",
        "<D:ace><D:principal><D:all/><D:self/></D:principal>\
         <D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>",
        "<D:ace><D:principal><D:href/></D:principal>\
         <D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>",
        "<D:ace><D:principal><D:all/></D:principal>\
         <D:grant><D:privilege><D:read/><D:write/></D:privilege></D:grant></D:ace>",
        "<D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege>\
         </D:grant><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>",
        "<D:ace><D:principal><X:who xmlns:X=\"urn:x\"/></D:principal>\
         <D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>",
    ] {
        let body = alloc::format!("<D:acl xmlns:D=\"DAV:\">{bad}</D:acl>");
        assert!(Acl::parse(body.as_bytes(), &LIMITS).is_err(), "{bad}");
    }
    // RFC 3744 §5.6.5.
    let restrictions = AclRestrictions::from_element(&element(
        "<D:acl-restrictions xmlns:D=\"DAV:\"><D:grant-only/><D:no-invert/>\
         <D:required-principal><D:all/><D:property><D:owner/></D:property></D:required-principal>\
         </D:acl-restrictions>",
    ))
    .unwrap();
    assert!(restrictions.grant_only && restrictions.no_invert && !restrictions.deny_before_grant);
    assert_eq!(
        restrictions.required_principals,
        [Principal::All, Principal::Property(OWNER)]
    );
    let xml = restrictions.to_element().to_document().unwrap();
    assert_eq!(
        AclRestrictions::from_element(&element(&xml)),
        Ok(restrictions)
    );
}

#[test]
fn evaluation() {
    // RFC 3744 §6: UNIX "r--rw-r--".
    let acl = Acl(alloc::vec![
        Ace::grant(Principal::Property(OWNER), [READ]),
        Ace::deny(Principal::Property(OWNER), [ALL]),
        Ace::grant(Principal::Property(GROUP), [READ, WRITE]),
        Ace::deny(Principal::Property(GROUP), [ALL]),
        Ace::grant(Principal::All, [READ]),
    ]);
    let supported = SupportedPrivilegeSet::standard();
    let file = Target {
        owner: Some("/u/owner"),
        group: Some("/g/staff"),
        principal: None,
    };
    let owner = Someone(Some(&["/u/owner", "/g/staff"]));
    let member = Someone(Some(&["/u/m", "/g/staff"]));
    let other = Someone(Some(&["/u/o"]));
    let anonymous = Someone(None);
    let check =
        |user: &Someone, privileges: &[Name]| acl.check(privileges, &supported, user, &file);
    assert_eq!(check(&owner, &[READ]), Access::Granted);
    // The owner's deny comes before the group's grant.
    assert_eq!(
        check(&owner, &[WRITE_CONTENT]),
        Access::Denied(alloc::vec![WRITE_CONTENT])
    );
    assert_eq!(check(&member, &[READ, WRITE]), Access::Granted);
    assert_eq!(check(&member, &[WRITE_CONTENT, BIND]), Access::Granted);
    assert_eq!(
        check(&member, &[READ, WRITE_ACL]),
        Access::Denied(alloc::vec![WRITE_ACL])
    );
    assert_eq!(check(&other, &[READ]), Access::Granted);
    assert_eq!(check(&anonymous, &[READ]), Access::Granted);
    assert_eq!(
        check(&anonymous, &[READ, WRITE]),
        Access::Denied(alloc::vec![WRITE])
    );
    assert_eq!(check(&anonymous, &[]), Access::Granted);
    assert_eq!(
        acl.current_user_privileges(&supported, &member, &file),
        [READ, WRITE, WRITE_PROPERTIES, WRITE_CONTENT, BIND, UNBIND]
    );
    assert_eq!(
        acl.current_user_privileges(&supported, &other, &file),
        [READ]
    );
    // The end of the list denies.
    assert_eq!(
        Acl::default().check(&[READ], &supported, &owner, &file),
        Access::Denied(alloc::vec![READ])
    );
    // Invert, self, and principals that need authentication.
    let alice = Target {
        owner: None,
        group: None,
        principal: Some("/u/alice"),
    };
    let mut not_alice = Ace::grant(Principal::Href(String::from("/u/alice")), [READ]);
    not_alice.invert = true;
    let acl = Acl(alloc::vec![
        Ace::grant(Principal::SelfPrincipal, [WRITE]),
        not_alice,
    ]);
    let alice_user = Someone(Some(&["/u/alice"]));
    assert_eq!(
        acl.check(&[WRITE], &supported, &alice_user, &alice),
        Access::Granted
    );
    assert_eq!(
        acl.check(&[READ], &supported, &alice_user, &alice),
        Access::Denied(alloc::vec![READ])
    );
    assert_eq!(
        acl.check(&[READ], &supported, &other, &alice),
        Access::Granted
    );
    assert_eq!(
        acl.check(&[READ], &supported, &anonymous, &alice),
        Access::Granted
    );
    assert_eq!(
        acl.check(&[WRITE], &supported, &other, &NOBODY),
        Access::Denied(alloc::vec![WRITE])
    );
    // The §5.3.1 tree: DAV:read stands for its abstract members.
    let tree = SupportedPrivilegeSet::from_element(&element(TREE)).unwrap();
    let acl = Acl(alloc::vec![Ace::grant(Principal::All, [READ])]);
    assert_eq!(
        acl.check(&[READ_ACL], &tree, &anonymous, &NOBODY),
        Access::Granted
    );
    assert_eq!(
        acl.current_user_privileges(&tree, &anonymous, &NOBODY),
        [READ]
    );
}

#[test]
fn acl_method() {
    let supported = SupportedPrivilegeSet::standard();
    let restrictions = AclRestrictions::default();
    let policy = AclPolicy {
        supported: &supported,
        restrictions: &restrictions,
        max_aces: Some(3),
    };
    let mut protected = Ace::grant(Principal::Property(OWNER), [READ_ACL, WRITE_ACL]);
    protected.protected = true;
    let mut inherited = Ace::grant(Principal::All, [READ]);
    inherited.inherited = Some(String::from("/top/"));
    let current = Acl(alloc::vec![
        protected.clone(),
        Ace::grant(Principal::Authenticated, [WRITE]),
        inherited.clone(),
    ]);
    let any = |_: &Principal| Ok(());
    let request = Acl::parse(ACL_BODY.as_bytes(), &LIMITS).unwrap();
    let result = policy.apply(&current, &request, any).unwrap();
    assert_eq!(result.0.len(), 5);
    assert_eq!(result.0[0], protected);
    assert_eq!(result.0[1..4], request.0[..]);
    assert_eq!(result.0[4], inherited);
    // Copies of protected and inherited ACEs are dropped; others refused.
    let mut copy = request.clone();
    copy.0.insert(0, protected.clone());
    copy.0.push(inherited.clone());
    assert_eq!(policy.apply(&current, &copy, any), Ok(result));
    let refused = |request: Vec<Ace>, policy: &AclPolicy<'_>| {
        policy
            .apply(&current, &Acl(request), any)
            .map_err(|c| c.name)
    };
    let mut fake = Ace::grant(Principal::All, [WRITE]);
    fake.protected = true;
    assert_eq!(
        refused(alloc::vec![fake.clone()], &policy),
        Err(NO_PROTECTED_ACE_CONFLICT)
    );
    fake.protected = false;
    fake.inherited = Some(String::from("/elsewhere/"));
    assert_eq!(
        refused(alloc::vec![fake], &policy),
        Err(NO_INHERITED_ACE_CONFLICT)
    );
    assert_eq!(
        refused(
            alloc::vec![Ace::deny(Principal::Property(OWNER), [WRITE_ACL])],
            &policy
        ),
        Err(NO_PROTECTED_ACE_CONFLICT)
    );
    // A different principal does not conflict.
    let other_principal = Acl(alloc::vec![Ace::deny(
        Principal::Property(GROUP),
        [WRITE_ACL]
    )]);
    assert!(policy.apply(&current, &other_principal, any).is_ok());
    assert_eq!(
        refused(
            alloc::vec![Ace::grant(Principal::All, [Name::new("urn:x", "p")])],
            &policy
        ),
        Err(NOT_SUPPORTED_PRIVILEGE)
    );
    assert_eq!(
        refused(alloc::vec![Ace::grant(Principal::All, [READ]); 4], &policy),
        Err(LIMITED_NUMBER_OF_ACES)
    );
    let tree = SupportedPrivilegeSet::from_element(&element(TREE)).unwrap();
    let abstract_policy = AclPolicy {
        supported: &tree,
        ..policy
    };
    assert_eq!(
        refused(
            alloc::vec![Ace::grant(Principal::All, [READ_ACL])],
            &abstract_policy
        ),
        Err(NO_ABSTRACT)
    );
    // Restrictions.
    let mut inverted = Ace::grant(Principal::All, [READ]);
    inverted.invert = true;
    let strict = AclRestrictions {
        grant_only: true,
        no_invert: true,
        deny_before_grant: false,
        required_principals: alloc::vec![Principal::Property(OWNER), Principal::All],
    };
    let strict_policy = AclPolicy {
        restrictions: &strict,
        ..policy
    };
    assert_eq!(
        refused(alloc::vec![inverted], &strict_policy),
        Err(NO_INVERT)
    );
    assert_eq!(
        refused(
            alloc::vec![Ace::deny(Principal::All, [WRITE])],
            &strict_policy
        ),
        Err(GRANT_ONLY)
    );
    // DAV:all comes only from the inherited ACE, the owner from the
    // protected one.
    assert!(strict_policy.apply(&current, &Acl::default(), any).is_ok());
    let no_all = Acl(alloc::vec![protected.clone()]);
    assert_eq!(
        strict_policy
            .apply(&no_all, &Acl::default(), any)
            .map_err(|c| c.name),
        Err(MISSING_REQUIRED_PRINCIPAL)
    );
    let ordered = AclRestrictions {
        deny_before_grant: true,
        ..AclRestrictions::default()
    };
    let ordered_policy = AclPolicy {
        restrictions: &ordered,
        ..policy
    };
    let deny_then_grant = alloc::vec![
        Ace::deny(Principal::Unauthenticated, [WRITE]),
        Ace::grant(Principal::All, [READ]),
    ];
    // The order holds over the result: the protected grant comes first,
    // so no submitted deny may follow it.
    assert_eq!(
        refused(deny_then_grant.clone(), &ordered_policy),
        Err(DENY_BEFORE_GRANT)
    );
    let unprotected = Acl(alloc::vec![inherited.clone()]);
    assert!(
        ordered_policy
            .apply(&unprotected, &Acl(deny_then_grant.clone()), any)
            .is_ok()
    );
    let grant_then_deny: Vec<Ace> = deny_then_grant.into_iter().rev().collect();
    assert_eq!(
        ordered_policy
            .apply(&unprotected, &Acl(grant_then_deny), any)
            .map_err(|c| c.name),
        Err(DENY_BEFORE_GRANT)
    );
    // The caller's principal check.
    let known = |p: &Principal| match p {
        Principal::Href(uri) if uri != "/u/known" => Err(Condition::new(RECOGNIZED_PRINCIPAL)),
        Principal::Unauthenticated => Err(Condition::new(ALLOWED_PRINCIPAL)),
        _ => Ok(()),
    };
    let apply = |ace: Ace| {
        policy
            .apply(&current, &Acl(alloc::vec![ace]), known)
            .map_err(|c| c.name)
    };
    assert!(
        apply(Ace::grant(
            Principal::Href(String::from("/u/known")),
            [READ]
        ))
        .is_ok()
    );
    assert_eq!(
        apply(Ace::grant(
            Principal::Href(String::from("/u/ghost")),
            [READ]
        )),
        Err(RECOGNIZED_PRINCIPAL)
    );
    assert_eq!(
        apply(Ace::grant(Principal::Unauthenticated, [READ])),
        Err(ALLOWED_PRINCIPAL)
    );
    // Without modifiable ACEs, submitted ones go before inherited ones.
    let base = Acl(alloc::vec![protected.clone(), inherited.clone()]);
    let added = Ace::grant(Principal::Authenticated, [READ]);
    let result = policy
        .apply(&base, &Acl(alloc::vec![added.clone()]), any)
        .unwrap();
    assert_eq!(result.0, [protected, added, inherited]);
}

#[test]
fn need_privileges() {
    // RFC 3744 §7.1.1.
    let body = "<D:error xmlns:D=\"DAV:\"><D:need-privileges>\
        <D:resource><D:href>/a</D:href><D:privilege><D:unbind/></D:privilege></D:resource>\
        <D:resource><D:href>/c</D:href><D:privilege><D:bind/></D:privilege></D:resource>\
        </D:need-privileges></D:error>";
    let need = NeedPrivileges::from_error(&element(body)).unwrap().unwrap();
    assert_eq!(
        need.0,
        [(String::from("/a"), UNBIND), (String::from("/c"), BIND)]
    );
    let xml = need.to_error().to_document().unwrap();
    assert_eq!(NeedPrivileges::from_error(&element(&xml)), Ok(Some(need)));
    assert_eq!(
        NeedPrivileges::from_error(&element(
            "<D:error xmlns:D=\"DAV:\"><D:lock-token-submitted/></D:error>"
        )),
        Ok(None)
    );
    assert!(NeedPrivileges::from_error(&element("<D:multistatus xmlns:D=\"DAV:\"/>")).is_err());
    assert!(
        NeedPrivileges::from_error(&element(
            "<D:error xmlns:D=\"DAV:\"><D:need-privileges><D:resource><D:href>/a</D:href>\
             </D:resource></D:need-privileges></D:error>"
        ))
        .is_err()
    );
    // Property helpers.
    let set = href_set(GROUP_MEMBER_SET, &["/u/a", "/u/b"]);
    assert_eq!(parse_href_set(&set), ["/u/a", "/u/b"]);
    assert_eq!(single_href(&set), None);
    let owner = principal_property(OWNER, Some("/u/a"));
    assert_eq!(single_href(&owner).as_deref(), Some("/u/a"));
    assert_eq!(single_href(&principal_property(OWNER, None)), None);
    let privileges = privilege_set(CURRENT_USER_PRIVILEGE_SET, &[READ, WRITE]);
    assert_eq!(parse_privileges(&privileges), Ok(alloc::vec![READ, WRITE]));
    assert!(report_depth_ok(None));
    assert!(report_depth_ok(Some(Depth::Zero)));
    assert!(!report_depth_ok(Some(Depth::One)));
}

#[test]
fn reports() {
    // RFC 3744 §9.2.1.
    let body = element(
        "<D:acl-principal-prop-set xmlns:D=\"DAV:\"><D:prop><D:displayname/></D:prop>\
         </D:acl-principal-prop-set>",
    );
    let report = AclPrincipalPropSet::from_element(&body).unwrap();
    assert_eq!(report.properties, [Name::dav("displayname")]);
    let xml = report.to_element().to_document().unwrap();
    assert_eq!(
        AclPrincipalPropSet::from_element(&element(&xml)),
        Ok(report)
    );
    let acl = Acl(alloc::vec![
        Ace::grant(Principal::All, [READ]),
        Ace::grant(
            Principal::Href(String::from("http://www.example.com/people/gstein")),
            [WRITE]
        ),
        Ace::grant(
            Principal::Href(String::from("http://www.example.com/groups/authors")),
            [WRITE]
        ),
        Ace::grant(
            Principal::Href(String::from("http://www.example.com/people/gstein")),
            [READ_ACL]
        ),
        Ace::grant(
            Principal::Href(String::from("mailto:x@example.com")),
            [READ]
        ),
        Ace::grant(Principal::Property(OWNER), [WRITE_ACL]),
        Ace::grant(Principal::Property(GROUP), [READ]),
    ]);
    let file = Target {
        owner: Some("/people/owner"),
        group: None,
        principal: None,
    };
    assert_eq!(
        acl.principal_urls(&file),
        [
            "http://www.example.com/people/gstein",
            "http://www.example.com/groups/authors",
            "/people/owner"
        ]
    );
    // RFC 3744 §9.3.1.
    let body = element(
        "<D:principal-match xmlns:D=\"DAV:\"><D:principal-property><D:owner/>\
         </D:principal-property></D:principal-match>",
    );
    let report = PrincipalMatch::from_element(&body).unwrap();
    assert_eq!(report.principal, Principal::Property(OWNER));
    assert_eq!(report.properties, None);
    let owner = Someone(Some(&["/people/owner"]));
    assert!(report.matches(&owner, &file));
    assert!(!report.matches(&Someone(Some(&["/people/x"])), &file));
    assert!(!report.matches(&Someone(None), &file));
    let xml = report.to_element().to_document().unwrap();
    assert_eq!(PrincipalMatch::from_element(&element(&xml)), Ok(report));
    let selfish = PrincipalMatch::from_element(&element(
        "<D:principal-match xmlns:D=\"DAV:\"><D:self/><D:prop><D:displayname/></D:prop>\
         </D:principal-match>",
    ))
    .unwrap();
    assert_eq!(selfish.principal, Principal::SelfPrincipal);
    let group = Target {
        owner: None,
        group: None,
        principal: Some("/groups/g"),
    };
    assert!(selfish.matches(&Someone(Some(&["/u/m", "/groups/g"])), &group));
    for bad in [
        "<D:principal-match xmlns:D=\"DAV:\"/>",
        "<D:principal-match xmlns:D=\"DAV:\"><D:self/><D:principal-property><D:owner/>\
         </D:principal-property></D:principal-match>",
        "<D:principal-match xmlns:D=\"DAV:\"><D:principal-property/></D:principal-match>",
    ] {
        assert!(
            PrincipalMatch::from_element(&element(bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn principal_property_search() {
    // RFC 3744 §9.4.2.
    let body = element(
        "<D:principal-property-search xmlns:D=\"DAV:\">\
           <D:property-search><D:prop><D:displayname/></D:prop><D:match>doE</D:match>\
           </D:property-search>\
           <D:property-search><D:prop xmlns:B=\"http://www.example.com/ns/\"><B:title/></D:prop>\
             <D:match>Sales</D:match></D:property-search>\
           <D:prop xmlns:B=\"http://www.example.com/ns/\"><D:displayname/><B:department/>\
             <B:phone/><B:office/><B:salary/></D:prop>\
         </D:principal-property-search>",
    );
    let search = PrincipalPropertySearch::from_element(&body).unwrap();
    assert_eq!(search.searches.len(), 2);
    assert_eq!(search.searches[0].pattern, "doE");
    assert_eq!(search.properties.len(), 5);
    assert!(!search.apply_to_principal_collection_set);
    let title = Name::new("http://www.example.com/ns/", "title");
    let principal = |name: &'static str, job: &'static str| {
        let title = title.clone();
        move |property: &Name| -> Option<Element> {
            if property.is_dav("displayname") {
                Some(Element::new(Name::dav("displayname")).with_text(name))
            } else if *property == title {
                Some(
                    Element::new(title.clone())
                        .with_text("Senior ")
                        .with_child(Element::new(Name::local("em")).with_text(job)),
                )
            } else {
                None
            }
        }
    };
    assert!(search.matches(principal("John Doe", "Widget Sales")));
    assert!(search.matches(principal("Zygdoebert Smith", "Gadget sales")));
    assert!(!search.matches(principal("Jane Roe", "Sales")));
    assert!(!search.matches(principal("John Doe", "Engineering")));
    assert!(!search.matches(|_: &Name| None));
    let xml = search.to_element().to_document().unwrap();
    assert_eq!(
        PrincipalPropertySearch::from_element(&element(&xml)),
        Ok(search)
    );
    // Matching runs one character run at a time (§9.4.1).
    let split = PrincipalPropertySearch {
        searches: alloc::vec![PropertySearch {
            properties: alloc::vec![title.clone()],
            pattern: String::from("or sa"),
        }],
        properties: Vec::new(),
        apply_to_principal_collection_set: true,
    };
    assert!(!split.matches(principal("x", "Sales")));
    let xml = split.to_element().to_document().unwrap();
    assert_eq!(
        PrincipalPropertySearch::from_element(&element(&xml)),
        Ok(split)
    );
    for bad in [
        "<D:principal-property-search xmlns:D=\"DAV:\"/>",
        "<D:principal-property-search xmlns:D=\"DAV:\"><D:property-search><D:prop/>\
         <D:match>x</D:match></D:property-search></D:principal-property-search>",
        "<D:principal-property-search xmlns:D=\"DAV:\"><D:property-search>\
         <D:prop><D:displayname/></D:prop></D:property-search></D:principal-property-search>",
    ] {
        assert!(
            PrincipalPropertySearch::from_element(&element(bad)).is_err(),
            "{bad}"
        );
    }
    // RFC 3744 §9.5.1.
    let request = element("<D:principal-search-property-set xmlns:D=\"DAV:\"/>");
    assert_eq!(PrincipalSearchPropertySet::check_request(&request), Ok(()));
    assert!(
        PrincipalSearchPropertySet::check_request(&element(
            "<D:principal-search-property-set xmlns:D=\"DAV:\"><D:prop/></D:principal-search-property-set>"
        ))
        .is_err()
    );
    let answer = element(
        "<D:principal-search-property-set xmlns:D=\"DAV:\">\
           <D:principal-search-property><D:prop><D:displayname/></D:prop>\
             <D:description xml:lang=\"en\">Full name</D:description></D:principal-search-property>\
           <D:principal-search-property><D:prop xmlns:B=\"http://BigCorp.com/ns/\"><B:title/></D:prop>\
             <D:description xml:lang=\"en\">Job title</D:description></D:principal-search-property>\
         </D:principal-search-property-set>",
    );
    let set = PrincipalSearchPropertySet::from_element(&answer).unwrap();
    assert_eq!(set.0.len(), 2);
    assert_eq!(
        set.0[1].property,
        Name::new("http://BigCorp.com/ns/", "title")
    );
    assert_eq!(set.0[1].description, "Job title");
    assert_eq!(set.0[1].language.as_deref(), Some("en"));
    let xml = set.to_element().to_document().unwrap();
    assert_eq!(
        PrincipalSearchPropertySet::from_element(&element(&xml)),
        Ok(set)
    );
}

#[test]
fn deny_all_fails_closed() {
    let user = Someone(Some(&["/u"]));
    let custom = Name::new("urn:x", "custom");
    let unknown = Name::new("urn:x", "unknown");
    // A deny of DAV:all denies what the set does not list too, while a
    // later grant cannot reach past it.
    let deny_all_then = |granted: Name| {
        Acl(alloc::vec![
            Ace::deny(Principal::All, [ALL]),
            Ace::grant(Principal::All, [granted]),
        ])
    };
    let empty = SupportedPrivilegeSet::default();
    assert_eq!(
        deny_all_then(READ).check(&[READ], &empty, &user, &NOBODY),
        Access::Denied(alloc::vec![READ])
    );
    let mut with_custom = SupportedPrivilegeSet::standard();
    with_custom.0.push(SupportedPrivilege::new(
        custom.clone(),
        "Custom",
        Vec::new(),
    ));
    assert_eq!(
        deny_all_then(custom.clone()).check(
            core::slice::from_ref(&custom),
            &with_custom,
            &user,
            &NOBODY
        ),
        Access::Denied(alloc::vec![custom.clone()])
    );
    let standard = SupportedPrivilegeSet::standard();
    assert_eq!(
        deny_all_then(unknown.clone()).check(
            core::slice::from_ref(&unknown),
            &standard,
            &user,
            &NOBODY
        ),
        Access::Denied(alloc::vec![unknown.clone()])
    );
    // A grant of DAV:all reaches only supported privileges.
    let grant_all = Acl(alloc::vec![Ace::grant(Principal::All, [ALL])]);
    assert_eq!(
        grant_all.check(&[READ], &standard, &user, &NOBODY),
        Access::Granted
    );
    assert_eq!(
        grant_all.check(core::slice::from_ref(&unknown), &standard, &user, &NOBODY),
        Access::Denied(alloc::vec![unknown])
    );
    // A privilege listed twice stands for the leaves of both nodes.
    let mut twice = SupportedPrivilegeSet::standard();
    twice
        .0
        .insert(0, SupportedPrivilege::new(WRITE, "Write", Vec::new()));
    let deny_write = Acl(alloc::vec![
        Ace::deny(Principal::All, [WRITE]),
        Ace::grant(Principal::All, [ALL]),
    ]);
    assert_eq!(
        deny_write.check(&[WRITE_CONTENT], &twice, &user, &NOBODY),
        Access::Denied(alloc::vec![WRITE_CONTENT])
    );
    assert_eq!(
        twice.leaves(&WRITE),
        [WRITE, WRITE_PROPERTIES, WRITE_CONTENT, BIND, UNBIND]
    );
    // A name nested in itself: both finds give the outer node.
    let nested = SupportedPrivilegeSet(alloc::vec![SupportedPrivilege::new(
        custom.clone(),
        "outer",
        alloc::vec![SupportedPrivilege::new(custom.clone(), "inner", Vec::new())],
    )]);
    assert_eq!(nested.find(&custom).unwrap().description, "outer");
    assert_eq!(nested.index().find(&custom).unwrap().description, "outer");
}

#[test]
fn large_acls_stay_fast() {
    // Scans per ACE or per URL would make these quadratic.
    const N: usize = 16_000;
    let hrefs: Vec<String> = (0..N)
        .map(|i| alloc::format!("/principals/{i:0200}"))
        .collect();
    let acl = Acl(hrefs
        .iter()
        .map(|href| Ace::grant(Principal::Href(href.clone()), [READ]))
        .collect());
    assert_eq!(acl.principal_urls(&NOBODY).len(), N);
    // A wide privilege tree and many ACEs that name DAV:all.
    let wide = SupportedPrivilegeSet(alloc::vec![SupportedPrivilege::new(
        ALL,
        "All",
        (0..25_000)
            .map(|i| SupportedPrivilege::new(
                Name::new("urn:x", alloc::format!("p{i}")),
                "",
                Vec::new()
            ))
            .collect(),
    )]);
    let user = Someone(Some(&["/u"]));
    let mut aces: Vec<Ace> = (0..200)
        .map(|i| Ace::grant(Principal::Href(alloc::format!("/other{i}")), [ALL]))
        .collect();
    aces.push(Ace::grant(Principal::All, [ALL]));
    let acl = Acl(aces);
    assert_eq!(acl.check(&[ALL], &wide, &user, &NOBODY), Access::Granted);
    assert_eq!(wide.leaves(&ALL).len(), 25_000);
}

#[test]
fn current_user_privileges_match_checks() {
    // Random ACLs over a tree with a duplicate and an unlisted privilege:
    // the one-pass answer equals a check of each privilege.
    let mut tree = SupportedPrivilegeSet::standard();
    tree.0
        .push(SupportedPrivilege::new(WRITE, "Write again", Vec::new()));
    let names: Vec<Name> = alloc::vec![
        ALL,
        READ,
        WRITE,
        WRITE_CONTENT,
        WRITE_PROPERTIES,
        BIND,
        UNBIND,
        UNLOCK,
        READ_ACL,
        WRITE_ACL,
        Name::new("urn:x", "unlisted"),
    ];
    let principals = [
        Principal::All,
        Principal::Href(String::from("/u")),
        Principal::Unauthenticated,
    ];
    let user = Someone(Some(&["/u"]));
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    for _ in 0..2_000 {
        let aces: Vec<Ace> = (0..next(6))
            .map(|_| {
                let privileges: Vec<Name> = (0..1 + next(3))
                    .map(|_| names[next(names.len())].clone())
                    .collect();
                let principal = principals[next(principals.len())].clone();
                if next(2) == 0 {
                    Ace::grant(principal, privileges)
                } else {
                    Ace::deny(principal, privileges)
                }
            })
            .collect();
        let acl = Acl(aces);
        let mut expected = Vec::new();
        for privilege in tree.privileges() {
            let name = &privilege.privilege;
            if expected.contains(name) || tree.index().is_abstract(name) == Some(true) {
                continue;
            }
            if acl.check(core::slice::from_ref(name), &tree, &user, &NOBODY) == Access::Granted {
                expected.push(name.clone());
            }
        }
        assert_eq!(
            acl.current_user_privileges(&tree, &user, &NOBODY),
            expected,
            "{acl:?}"
        );
    }
}

#[test]
fn current_user_privileges_stay_fast() {
    // A wide tree and many ACEs naming many privileges each.
    let leaves: Vec<Name> = (0..25_000)
        .map(|i| Name::new("urn:x", alloc::format!("p{i}")))
        .collect();
    let wide = SupportedPrivilegeSet(alloc::vec![SupportedPrivilege::new(
        ALL,
        "All",
        leaves
            .iter()
            .map(|name| SupportedPrivilege::new(name.clone(), "", Vec::new()))
            .collect(),
    )]);
    let acl = Acl((0..200)
        .map(|i| Ace::grant(Principal::All, leaves[i * 100..i * 100 + 125].to_vec()))
        .collect());
    let user = Someone(Some(&["/u"]));
    let granted = acl.current_user_privileges(&wide, &user, &NOBODY);
    assert_eq!(granted.len(), 20_025);
}
