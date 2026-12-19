//! The WebDAV client and access control (RFC 3744) against a scripted
//! server.

#![cfg(all(feature = "h1", feature = "webdav-acl"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::start;
use whitetext::webdav::report::parse_request;
use whitetext::webdav::xml::{Limits, Name};
use whitetext::webdav::{DavError, PropFind, property};
use whitetext::webdav_acl::{
    ACL, Ace, AceKind, Acl, AclPrincipalPropSet, NO_ACE_CONFLICT, Principal, PrincipalMatch,
    PrincipalPropertySearch, PropertySearch, READ, WRITE,
};
use whitetext::{Method, StatusCode};

fn grant(principal: Principal, privilege: Name) -> Ace {
    Ace {
        principal,
        invert: false,
        kind: AceKind::Grant,
        privileges: vec![privilege],
        protected: false,
        inherited: None,
    }
}

#[tokio::test]
async fn read_acl_reads_the_property() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:acl>
            <D:ace><D:principal><D:href>/p/alice</D:href></D:principal>
              <D:grant><D:privilege><D:write/></D:privilege></D:grant></D:ace>
            <D:ace><D:principal><D:all/></D:principal>
              <D:grant><D:privilege><D:read/></D:privilege></D:grant>
              <D:protected/></D:ace>
          </D:acl></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let acl = dav.read_acl(&format!("{base}/f")).await.unwrap().unwrap();
    assert_eq!(acl.0.len(), 2);
    assert_eq!(
        acl.0[0],
        grant(Principal::Href("/p/alice".to_owned()), WRITE)
    );
    assert!(acl.0[1].protected);
    let seen = script.last();
    assert_eq!(
        PropFind::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        PropFind::Prop(vec![ACL])
    );

    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:acl/></D:prop>
            <D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    assert_eq!(dav.read_acl(&format!("{base}/f")).await.unwrap(), None);
}

#[tokio::test]
async fn set_acl_sends_the_list() {
    let (dav, script, base) = start().await;
    let acl = Acl(vec![grant(Principal::Authenticated, READ)]);
    script.answer(200, &[], "");
    dav.set_acl(&format!("{base}/f"), &acl, None).await.unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::ACL);
    assert_eq!(Acl::parse(&seen.body, &Limits::DEFAULT).unwrap(), acl);

    script.answer(
        403,
        &[],
        r#"<D:error xmlns:D="DAV:"><D:no-ace-conflict/></D:error>"#,
    );
    let error = dav.set_acl(&format!("{base}/f"), &acl, None).await;
    assert!(matches!(
        error,
        Err(DavError::Status { status, conditions })
            if status == StatusCode::FORBIDDEN && conditions[0].name == NO_ACE_CONFLICT
    ));
}

#[tokio::test]
async fn privilege_properties_are_read() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:current-user-privilege-set>
            <D:privilege><D:read/></D:privilege>
            <D:privilege><D:write/></D:privilege>
          </D:current-user-privilege-set></D:prop>
          <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let privileges = dav
        .current_user_privileges(&format!("{base}/f"))
        .await
        .unwrap();
    assert_eq!(privileges, Some(vec![READ, WRITE]));

    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:supported-privilege-set>
            <D:supported-privilege><D:privilege><D:all/></D:privilege>
              <D:abstract/><D:description xml:lang="en">Any</D:description>
              <D:supported-privilege><D:privilege><D:read/></D:privilege>
                <D:description xml:lang="en">Read</D:description>
              </D:supported-privilege>
            </D:supported-privilege>
          </D:supported-privilege-set></D:prop>
          <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let set = dav
        .supported_privileges(&format!("{base}/f"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(set.0.len(), 1);

    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:principal-collection-set>
            <D:href>/principals/users/</D:href><D:href>/principals/groups/</D:href>
          </D:principal-collection-set></D:prop>
          <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let collections = dav
        .principal_collections(&format!("{base}/f"))
        .await
        .unwrap();
    assert_eq!(collections, ["/principals/users/", "/principals/groups/"]);
}

const EMPTY: &str = r#"<D:multistatus xmlns:D="DAV:"/>"#;

#[tokio::test]
async fn reports_are_sent_with_depth_zero() {
    let (dav, script, base) = start().await;
    let uri = format!("{base}/p/");

    script.answer(207, &[], EMPTY);
    let request = AclPrincipalPropSet {
        properties: vec![property::DISPLAYNAME],
    };
    dav.acl_principal_prop_set(&uri, &request).await.unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::REPORT);
    assert_eq!(seen.field("depth"), Some("0"));
    let element = parse_request(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(
        AclPrincipalPropSet::from_element(&element).unwrap(),
        request
    );

    script.answer(207, &[], EMPTY);
    let request = PrincipalMatch {
        principal: Principal::SelfPrincipal,
        properties: None,
    };
    dav.principal_match(&uri, &request).await.unwrap();
    let seen = script.last();
    assert_eq!(seen.field("depth"), Some("0"));
    let element = parse_request(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(PrincipalMatch::from_element(&element).unwrap(), request);

    script.answer(207, &[], EMPTY);
    let request = PrincipalPropertySearch {
        searches: vec![PropertySearch {
            properties: vec![property::DISPLAYNAME],
            pattern: "doe".to_owned(),
        }],
        properties: vec![property::DISPLAYNAME],
        apply_to_principal_collection_set: true,
    };
    dav.principal_property_search(&uri, &request).await.unwrap();
    let seen = script.last();
    let element = parse_request(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(
        PrincipalPropertySearch::from_element(&element).unwrap(),
        request
    );
}

#[tokio::test]
async fn principal_search_property_set_reads_the_answer() {
    let (dav, script, base) = start().await;
    script.answer(
        200,
        &[("content-type", "application/xml")],
        r#"<D:principal-search-property-set xmlns:D="DAV:">
          <D:principal-search-property><D:prop><D:displayname/></D:prop>
            <D:description xml:lang="en">Full name</D:description>
          </D:principal-search-property>
        </D:principal-search-property-set>"#,
    );
    let set = dav
        .principal_search_property_set(&format!("{base}/p/"))
        .await
        .unwrap();
    assert_eq!(set.0.len(), 1);
    let seen = script.last();
    assert_eq!(seen.field("depth"), Some("0"));
    assert!(
        String::from_utf8(seen.body)
            .unwrap()
            .contains("principal-search-property-set")
    );

    script.answer(200, &[], "<html/>");
    let error = dav
        .principal_search_property_set(&format!("{base}/p/"))
        .await;
    assert!(matches!(error, Err(DavError::Body(_))));
}
