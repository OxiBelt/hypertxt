//! The WebDAV client methods of the WebDAV extensions against a scripted
//! server: the requests they send and how they read the answers.

#![cfg(all(feature = "h1", feature = "webdav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::start;
use whitetext::webdav::report::{EXPAND_PROPERTY, ExpandItem, ExpandProperty, SUPPORTED_REPORT};
use whitetext::webdav::xml::{Element, Limits, Name};
use whitetext::webdav::{DavError, Depth, PropFind, property};
use whitetext::{Method, StatusCode};

const SUPPORTED: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
  <D:propstat><D:prop><D:supported-report-set>
    <D:supported-report><D:report><D:expand-property/></D:report></D:supported-report>
    <D:supported-report><D:report><D:version-tree/></D:report></D:supported-report>
  </D:supported-report-set></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
</D:response></D:multistatus>"#;

#[tokio::test]
async fn properties_returns_what_the_server_found() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:displayname>F</D:displayname></D:prop>
            <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
          <D:propstat><D:prop><D:getetag/></D:prop>
            <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let names = [property::DISPLAYNAME, property::GETETAG];
    let found = dav.properties(&format!("{base}/f"), &names).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, property::DISPLAYNAME);
    let seen = script.last();
    assert_eq!(seen.method, Method::PROPFIND);
    assert_eq!(seen.field("depth"), Some("0"));
    let request = PropFind::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(request, PropFind::Prop(names.to_vec()));

    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/g</D:href>
          <D:status>HTTP/1.1 403 Forbidden</D:status></D:response></D:multistatus>"#,
    );
    let error = dav.properties(&format!("{base}/g"), &names).await;
    assert!(matches!(
        error,
        Err(DavError::Status { status, .. }) if status == StatusCode::FORBIDDEN
    ));

    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    let error = dav.properties(&format!("{base}/h"), &names).await;
    assert!(matches!(error, Err(DavError::Invalid(_))));
}

#[tokio::test]
async fn report_sends_the_body_and_depth() {
    let (dav, script, base) = start().await;
    let request = ExpandProperty(vec![ExpandItem::expanding(
        Name::dav("version-history"),
        vec![ExpandItem::new(property::DISPLAYNAME)],
    )]);
    script.answer(207, &[], SUPPORTED);
    let answer = dav
        .expand_property(&format!("{base}/f"), None, &request)
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 1);
    let seen = script.last();
    assert_eq!(seen.method, Method::REPORT);
    assert_eq!(seen.field("depth"), None);
    assert!(
        seen.field("content-type")
            .unwrap()
            .starts_with("application/xml")
    );
    let sent = ExpandProperty::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, request);

    script.answer(207, &[], SUPPORTED);
    let element = Element::new(EXPAND_PROPERTY);
    dav.report(&format!("{base}/f"), Some(Depth::One), &element)
        .await
        .unwrap();
    assert_eq!(script.last().field("depth"), Some("1"));
}

#[tokio::test]
async fn report_errors_carry_the_precondition() {
    let (dav, script, base) = start().await;
    script.answer(
        403,
        &[],
        r#"<D:error xmlns:D="DAV:"><D:supported-report/></D:error>"#,
    );
    let element = Element::new(Name::dav("version-tree"));
    let error = dav.report(&format!("{base}/f"), None, &element).await;
    match error {
        Err(DavError::Status { status, conditions }) => {
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(conditions[0].name, SUPPORTED_REPORT);
        }
        other => panic!("{other:?}"),
    }
    // A report answered with 200 is not a 207 answer.
    script.answer(200, &[], "BEGIN:VCALENDAR");
    let error = dav.report(&format!("{base}/f"), None, &element).await;
    assert!(matches!(error, Err(DavError::Status { .. })));
}

#[tokio::test]
async fn report_document_returns_the_body() {
    let (dav, script, base) = start().await;
    script.answer(200, &[("content-type", "text/calendar")], "BEGIN:VCALENDAR");
    let element = Element::new(Name::new("urn:example", "free-busy"));
    let body = dav
        .report_document(&format!("{base}/cal/"), Some(Depth::One), &element)
        .await
        .unwrap();
    assert_eq!(body, b"BEGIN:VCALENDAR");
    script.answer(207, &[], SUPPORTED);
    let error = dav
        .report_document(&format!("{base}/cal/"), None, &element)
        .await;
    assert!(matches!(error, Err(DavError::Partial(_))));
}

#[tokio::test]
async fn supported_reports_reads_the_property() {
    let (dav, script, base) = start().await;
    script.answer(207, &[], SUPPORTED);
    let set = dav.supported_reports(&format!("{base}/f")).await.unwrap();
    assert!(set.contains(&EXPAND_PROPERTY));
    assert!(set.contains(&Name::dav("version-tree")));
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:supported-report-set/></D:prop>
            <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let set = dav.supported_reports(&format!("{base}/f")).await.unwrap();
    assert!(set.0.is_empty());
}

#[cfg(feature = "webdav-prefer")]
mod prefer {
    use whitetext::webdav::xml::{Element, Name};
    use whitetext::webdav::{DavError, Depth, Outcome, PropFind, PropPatch, property};
    use whitetext::{Method, StatusCode};

    use super::start;

    const ANSWER: &str = r#"<D:multistatus xmlns:D="DAV:">
      <D:response><D:href>/c/</D:href>
        <D:propstat><D:prop><D:getetag/></D:prop>
          <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
      </D:response>
      <D:response><D:href>/c/a</D:href>
        <D:propstat><D:prop><D:getetag>"1"</D:getetag></D:prop>
          <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        <D:propstat><D:prop><D:displayname/></D:prop>
          <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
      </D:response>
    </D:multistatus>"#;

    #[tokio::test]
    async fn propfind_minimal_prefers_and_minimizes() {
        let (dav, script, base) = start().await;
        let request = PropFind::Prop(vec![property::GETETAG, property::DISPLAYNAME]);
        // The server ignores the preference; the answer is minimal anyway.
        script.answer(207, &[], ANSWER);
        let answer = dav
            .propfind_minimal(&format!("{base}/c/"), Depth::One, &request, true)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::PROPFIND);
        assert_eq!(seen.field("prefer"), Some("return=minimal, depth-noroot"));
        assert_eq!(seen.field("depth"), Some("1"));
        for response in &answer.responses {
            let Outcome::PropStat(propstats) = &response.outcome else {
                panic!("{response:?}");
            };
            assert!(propstats.iter().all(|p| p.status == StatusCode::OK));
        }
        // `depth-noroot` means nothing with `Depth: 0`.
        script.answer(207, &[], ANSWER);
        dav.propfind_minimal(&format!("{base}/c/"), Depth::Zero, &request, true)
            .await
            .unwrap();
        assert_eq!(script.last().field("prefer"), Some("return=minimal"));
    }

    #[tokio::test]
    async fn report_minimal_prefers_and_minimizes() {
        let (dav, script, base) = start().await;
        script.answer(207, &[], ANSWER);
        let element = Element::new(Name::dav("expand-property"));
        let answer = dav
            .report_minimal(&format!("{base}/c/"), Some(Depth::One), &element)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::REPORT);
        assert_eq!(seen.field("prefer"), Some("return=minimal"));
        assert_eq!(seen.field("depth"), Some("1"));
        let Outcome::PropStat(propstats) = &answer.responses[0].outcome else {
            panic!();
        };
        // The emptied response gets an empty 200 propstat (RFC 8144 §2.1).
        assert_eq!(propstats.len(), 1);
        assert!(propstats[0].properties.is_empty());
    }

    #[tokio::test]
    async fn proppatch_minimal_takes_204_and_207() {
        let (dav, script, base) = start().await;
        let set = [PropPatch::Set(
            Element::new(Name::new("urn:x", "a")).with_text("1"),
        )];
        script.answer(204, &[], "");
        dav.proppatch_minimal(&format!("{base}/f"), &set, None)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::PROPPATCH);
        assert_eq!(seen.field("prefer"), Some("return=minimal"));

        // RFC 8144 §2.2 allows 200 (OK) too, with any body.
        script.answer(200, &[], "");
        dav.proppatch_minimal(&format!("{base}/f"), &set, None)
            .await
            .unwrap();
        script.answer(200, &[("content-type", "text/plain")], "done");
        dav.proppatch_minimal(&format!("{base}/f"), &set, None)
            .await
            .unwrap();

        script.answer(
            207,
            &[],
            r#"<D:multistatus xmlns:D="DAV:" xmlns:X="urn:x"><D:response>
              <D:href>/f</D:href><D:propstat><D:prop><X:a/></D:prop>
              <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
            </D:multistatus>"#,
        );
        dav.proppatch_minimal(&format!("{base}/f"), &set, None)
            .await
            .unwrap();

        script.answer(
            207,
            &[],
            r#"<D:multistatus xmlns:D="DAV:" xmlns:X="urn:x"><D:response>
              <D:href>/f</D:href><D:propstat><D:prop><X:a/></D:prop>
              <D:status>HTTP/1.1 409 Conflict</D:status></D:propstat></D:response>
            </D:multistatus>"#,
        );
        let error = dav
            .proppatch_minimal(&format!("{base}/f"), &set, None)
            .await;
        assert!(matches!(error, Err(DavError::Partial(_))));

        script.answer(423, &[], "");
        let error = dav
            .proppatch_minimal(&format!("{base}/f"), &set, None)
            .await;
        assert!(matches!(error, Err(DavError::Status { .. })));
    }
}
