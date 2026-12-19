//! The WebDAV client and redirect references (RFC 4437) against a
//! scripted server.

#![cfg(all(feature = "h1", feature = "webdav-redirectref"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::start;
use whitetext::webdav::xml::Limits;
use whitetext::webdav::{DavError, Depth, PropFind};
use whitetext::webdav_redirectref::{
    LEGAL_REFTARGET, Lifetime, MkRedirectRef, REDIRECT_LIFETIME, REFTARGET, UpdateRedirectRef,
};
use whitetext::{Method, StatusCode};

#[tokio::test]
async fn mkredirectref_sends_the_body() {
    let (dav, script, base) = start().await;
    let request = MkRedirectRef {
        target: "../other/".to_owned(),
        lifetime: Some(Lifetime::Permanent),
    };
    script.answer(201, &[], "");
    dav.mkredirectref(&format!("{base}/a/ref"), &request, None)
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::MKREDIRECTREF);
    assert_eq!(seen.field("apply-to-redirect-ref"), None);
    assert_eq!(
        MkRedirectRef::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );

    script.answer(
        409,
        &[],
        r#"<D:error xmlns:D="DAV:"><D:legal-reftarget/></D:error>"#,
    );
    let error = dav
        .mkredirectref(&format!("{base}/a/ref"), &request, None)
        .await;
    match error {
        Err(DavError::Status { status, conditions }) => {
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(conditions[0].name, LEGAL_REFTARGET);
        }
        other => panic!("{other:?}"),
    }
    script.last();

    for target in ["", "#here"] {
        let request = MkRedirectRef {
            target: target.to_owned(),
            lifetime: None,
        };
        let error = dav
            .mkredirectref(&format!("{base}/a/ref"), &request, None)
            .await;
        assert!(matches!(error, Err(DavError::Invalid(_))), "{target:?}");
    }
    assert_eq!(script.count(), 0);
}

#[tokio::test]
async fn update_redirectref_sends_the_changes() {
    let (dav, script, base) = start().await;
    let request = UpdateRedirectRef {
        target: None,
        lifetime: Some(Lifetime::Temporary),
    };
    script.answer(200, &[], "");
    dav.update_redirectref(&format!("{base}/ref"), &request, None)
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::UPDATEREDIRECTREF);
    assert_eq!(
        UpdateRedirectRef::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );
    let bad = UpdateRedirectRef {
        target: Some(String::new()),
        lifetime: None,
    };
    let error = dav
        .update_redirectref(&format!("{base}/ref"), &bad, None)
        .await;
    assert!(matches!(error, Err(DavError::Invalid(_))));
    assert_eq!(script.count(), 0);
}

#[tokio::test]
async fn redirect_target_applies_to_the_reference() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/ref</D:href>
          <D:propstat><D:prop>
            <D:reftarget><D:href>/target/</D:href></D:reftarget>
            <D:redirect-lifetime><D:permanent/></D:redirect-lifetime>
          </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let found = dav.redirect_target(&format!("{base}/ref")).await.unwrap();
    let found = found.unwrap();
    assert_eq!(found.target, "/target/");
    assert_eq!(found.lifetime, Lifetime::Permanent);
    let seen = script.last();
    assert_eq!(seen.method, Method::PROPFIND);
    assert_eq!(seen.field("apply-to-redirect-ref"), Some("T"));
    assert_eq!(seen.field("depth"), Some("0"));
    assert_eq!(
        PropFind::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        PropFind::Prop(vec![REFTARGET, REDIRECT_LIFETIME])
    );

    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/ref</D:href>
          <D:propstat><D:prop><D:reftarget><D:href>t</D:href></D:reftarget></D:prop>
            <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
          <D:propstat><D:prop><D:redirect-lifetime/></D:prop>
            <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let found = dav.redirect_target(&format!("{base}/ref")).await.unwrap();
    let found = found.unwrap();
    assert_eq!(
        (found.target.as_str(), found.lifetime),
        ("t", Lifetime::Temporary)
    );

    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:reftarget/><D:redirect-lifetime/></D:prop>
            <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    assert_eq!(
        dav.redirect_target(&format!("{base}/f")).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn apply_to_redirect_refs_marks_every_request() {
    let (dav, script, base) = start().await;
    let on_refs = dav.clone().apply_to_redirect_refs();
    script.answer(204, &[], "");
    on_refs.delete(&format!("{base}/ref"), None).await.unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::DELETE);
    assert_eq!(seen.field("apply-to-redirect-ref"), Some("T"));

    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    on_refs
        .propfind(&format!("{base}/"), Depth::One, &PropFind::PropName)
        .await
        .unwrap();
    assert_eq!(script.last().field("apply-to-redirect-ref"), Some("T"));

    // The original client is unchanged.
    script.answer(204, &[], "");
    dav.delete(&format!("{base}/ref"), None).await.unwrap();
    assert_eq!(script.last().field("apply-to-redirect-ref"), None);
}
