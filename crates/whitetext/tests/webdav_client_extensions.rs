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

#[cfg(feature = "webdav-mkcol")]
mod mkcol {
    use whitetext::webdav::xml::{Element, Limits, Name};
    use whitetext::webdav::{DavError, property};
    use whitetext::webdav_mkcol::{ExtendedMkcol, VALID_RESOURCETYPE};
    use whitetext::{Method, StatusCode};

    use super::start;

    fn request() -> ExtendedMkcol {
        let resourcetype = Element::new(property::RESOURCETYPE)
            .with_child(Element::new(Name::dav("collection")))
            .with_child(Element::new(Name::new("urn:x", "special")));
        let name = Element::new(property::DISPLAYNAME).with_text("Special");
        ExtendedMkcol {
            properties: vec![resourcetype, name],
        }
    }

    #[tokio::test]
    async fn mkcol_extended_sends_the_properties() {
        let (dav, script, base) = start().await;
        script.answer(201, &[], "");
        dav.mkcol_extended(&format!("{base}/c/"), &request(), None)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::MKCOL);
        let sent = ExtendedMkcol::parse(&seen.body, &Limits::DEFAULT).unwrap();
        assert_eq!(sent, request());
    }

    #[tokio::test]
    async fn mkcol_extended_reports_failed_properties() {
        let (dav, script, base) = start().await;
        script.answer(
            403,
            &[],
            r#"<D:mkcol-response xmlns:D="DAV:">
              <D:propstat><D:prop><D:resourcetype/></D:prop>
                <D:status>HTTP/1.1 403 Forbidden</D:status>
                <D:error><D:valid-resourcetype/></D:error></D:propstat>
              <D:propstat><D:prop><D:displayname/></D:prop>
                <D:status>HTTP/1.1 424 Failed Dependency</D:status></D:propstat>
            </D:mkcol-response>"#,
        );
        let error = dav
            .mkcol_extended(&format!("{base}/c/"), &request(), None)
            .await;
        match error {
            Err(DavError::Properties { status, propstats }) => {
                assert_eq!(status, StatusCode::FORBIDDEN);
                assert_eq!(propstats.len(), 2);
                assert_eq!(propstats[0].error[0].name, VALID_RESOURCETYPE);
                assert_eq!(propstats[1].status, StatusCode::FAILED_DEPENDENCY);
            }
            other => panic!("{other:?}"),
        }
        // A plain error body gives its conditions; any other body none.
        script.answer(
            403,
            &[],
            r#"<D:error xmlns:D="DAV:"><D:valid-resourcetype/></D:error>"#,
        );
        let error = dav
            .mkcol_extended(&format!("{base}/c/"), &request(), None)
            .await;
        assert!(matches!(
            error,
            Err(DavError::Status { conditions, .. }) if conditions[0].name == VALID_RESOURCETYPE
        ));
        script.answer(415, &[], "<html>no</html>");
        let error = dav
            .mkcol_extended(&format!("{base}/c/"), &request(), None)
            .await;
        assert!(matches!(
            error,
            Err(DavError::Status { status, conditions })
                if status == StatusCode::UNSUPPORTED_MEDIA_TYPE && conditions.is_empty()
        ));
    }
}

#[cfg(feature = "webdav-quota")]
mod quota {
    use whitetext::webdav::DavError;
    use whitetext::webdav_quota::Quota;

    use super::start;

    fn answer(props: &str, missing: &str) -> String {
        format!(
            r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/c/</D:href>
              <D:propstat><D:prop>{props}</D:prop>
                <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
              <D:propstat><D:prop>{missing}</D:prop>
                <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
            </D:response></D:multistatus>"#
        )
    }

    #[tokio::test]
    async fn quota_reads_both_properties() {
        let (dav, script, base) = start().await;
        let props = "<D:quota-available-bytes>596</D:quota-available-bytes>\
                     <D:quota-used-bytes>426</D:quota-used-bytes>";
        script.answer(207, &[], &answer(props, ""));
        let quota = dav.quota(&format!("{base}/c/")).await.unwrap();
        assert_eq!(
            quota,
            Some(Quota {
                available: Some(596),
                used: 426
            })
        );
        let seen = script.last();
        let body = String::from_utf8(seen.body).unwrap();
        assert!(body.contains("quota-available-bytes") && body.contains("quota-used-bytes"));

        let props = "<D:quota-used-bytes>7</D:quota-used-bytes>";
        script.answer(207, &[], &answer(props, "<D:quota-available-bytes/>"));
        let quota = dav.quota(&format!("{base}/c/")).await.unwrap();
        assert_eq!(
            quota,
            Some(Quota {
                available: None,
                used: 7
            })
        );

        let missing = "<D:quota-available-bytes/><D:quota-used-bytes/>";
        script.answer(207, &[], &answer("", missing));
        assert_eq!(dav.quota(&format!("{base}/c/")).await.unwrap(), None);

        let props = "<D:quota-used-bytes>-1</D:quota-used-bytes>";
        script.answer(207, &[], &answer(props, ""));
        let error = dav.quota(&format!("{base}/c/")).await;
        assert!(matches!(error, Err(DavError::Body(_))));
    }
}

#[cfg(feature = "webdav-add-member")]
mod add_member {
    use whitetext::webdav::xml::Limits;
    use whitetext::webdav::{DavError, PropFind};
    use whitetext::webdav_add_member::ADD_MEMBER;
    use whitetext::{Body, Method, StatusCode};

    use super::start;

    const ADD_MEMBER_ANSWER: &str = r#"<D:multistatus xmlns:D="DAV:">
      <D:response><D:href>/c/</D:href>
        <D:propstat><D:prop><D:add-member><D:href>/c/;add-member</D:href></D:add-member></D:prop>
          <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
      </D:response></D:multistatus>"#;

    #[tokio::test]
    async fn add_member_discovers_and_posts() {
        let (dav, script, base) = start().await;
        script.answer(207, &[], ADD_MEMBER_ANSWER);
        script.answer(201, &[("location", "/c/new%20note.txt")], "");
        let location = dav
            .add_member(
                &format!("{base}/c/"),
                "text/plain",
                Body::full("hello"),
                Some("new note"),
            )
            .await
            .unwrap();
        assert_eq!(location, format!("{base}/c/new%20note.txt"));
        let post = script.last();
        let propfind = script.last();
        assert_eq!(propfind.method, Method::PROPFIND);
        assert_eq!(
            PropFind::parse(&propfind.body, &Limits::DEFAULT).unwrap(),
            PropFind::Prop(vec![ADD_MEMBER])
        );
        assert_eq!(post.method, Method::POST);
        assert_eq!(post.path, "/c/;add-member");
        assert_eq!(post.field("content-type"), Some("text/plain"));
        assert_eq!(post.field("slug"), Some("new note"));
        assert_eq!(post.body, b"hello");
    }

    #[tokio::test]
    async fn add_member_needs_the_property_and_a_location() {
        let (dav, script, base) = start().await;
        script.answer(
            207,
            &[],
            r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/c/</D:href>
              <D:propstat><D:prop><D:add-member/></D:prop>
                <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
            </D:response></D:multistatus>"#,
        );
        let error = dav
            .add_member(&format!("{base}/c/"), "text/plain", Body::empty(), None)
            .await;
        assert!(matches!(error, Err(DavError::Invalid(_))));
        assert_eq!(script.count(), 1);

        script.answer(201, &[], "");
        let error = dav
            .post_member(
                &format!("{base}/c/;add-member"),
                "text/plain",
                Body::empty(),
                None,
            )
            .await;
        assert!(matches!(error, Err(DavError::Invalid("Location field"))));
        assert_eq!(script.last().field("slug"), None);

        script.answer(
            409,
            &[],
            r#"<D:error xmlns:D="DAV:"><D:allow-client-defined-uri>
              <D:add-member><D:href>/c/;other</D:href></D:add-member>
            </D:allow-client-defined-uri></D:error>"#,
        );
        let error = dav
            .post_member(
                &format!("{base}/c/;add-member"),
                "text/plain",
                Body::empty(),
                Some("ü"),
            )
            .await;
        assert!(matches!(
            error,
            Err(DavError::Status { status, .. }) if status == StatusCode::CONFLICT
        ));
        assert_eq!(script.last().field("slug"), Some("%C3%BC"));

        let sent = script.count();
        for bad in ["", "text", "text/plain; charset"] {
            let error = dav
                .post_member(&format!("{base}/c/;add-member"), bad, Body::empty(), None)
                .await;
            assert!(
                matches!(error, Err(DavError::Invalid("media type"))),
                "{bad:?}"
            );
        }
        assert_eq!(script.count(), sent);
    }
}

#[cfg(feature = "webdav-ordering")]
mod ordering {
    use whitetext::Method;
    use whitetext::webdav::xml::Limits;
    use whitetext::webdav::{DavError, Depth, Transfer};
    use whitetext::webdav_ordering::{CUSTOM, OrderMember, OrderPatch, Position};

    use super::start;

    #[tokio::test]
    async fn ordering_type_reads_the_property() {
        let (dav, script, base) = start().await;
        script.answer(
            207,
            &[],
            r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/c/</D:href>
              <D:propstat><D:prop><D:ordering-type><D:href>DAV:custom</D:href></D:ordering-type>
              </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
            </D:response></D:multistatus>"#,
        );
        let found = dav.ordering_type(&format!("{base}/c/")).await.unwrap();
        assert_eq!(found.as_deref(), Some(CUSTOM));
        script.answer(
            207,
            &[],
            r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/c/</D:href>
              <D:propstat><D:prop><D:ordering-type/></D:prop>
                <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
            </D:response></D:multistatus>"#,
        );
        assert_eq!(
            dav.ordering_type(&format!("{base}/c/")).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn mkcol_ordered_sends_the_fields() {
        let (dav, script, base) = start().await;
        script.answer(201, &[], "");
        let position = Position::After("a%20b".to_owned());
        dav.mkcol_ordered(
            &format!("{base}/c/d/"),
            Some("http://example.com/by-date"),
            Some(&position),
            None,
        )
        .await
        .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::MKCOL);
        assert_eq!(
            seen.field("ordering-type"),
            Some("http://example.com/by-date")
        );
        assert_eq!(seen.field("position"), Some("after a%20b"));

        // Ordering types are absolute URIs; segments are path segments.
        let error = dav
            .mkcol_ordered(&format!("{base}/c/d/"), Some("by-date"), None, None)
            .await;
        assert!(matches!(error, Err(DavError::Invalid("ordering type"))));
        let bad = Position::Before("a/b".to_owned());
        let error = dav
            .mkcol_ordered(&format!("{base}/c/d/"), None, Some(&bad), None)
            .await;
        assert!(matches!(error, Err(DavError::Invalid("position"))));
        assert_eq!(script.count(), 0);
    }

    #[tokio::test]
    async fn orderpatch_sends_the_body() {
        let (dav, script, base) = start().await;
        let patch = OrderPatch {
            ordering_type: Some(CUSTOM.to_owned()),
            members: vec![OrderMember {
                segment: "b".to_owned(),
                position: Position::First,
            }],
        };
        script.answer(200, &[], "");
        dav.orderpatch(&format!("{base}/c/"), &patch, None)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::ORDERPATCH);
        assert_eq!(
            OrderPatch::parse(&seen.body, &Limits::DEFAULT).unwrap(),
            patch
        );

        script.answer(
            207,
            &[],
            r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/c/b</D:href>
              <D:status>HTTP/1.1 403 Forbidden</D:status>
              <D:error><D:segment-must-identify-member/></D:error>
            </D:response></D:multistatus>"#,
        );
        let error = dav.orderpatch(&format!("{base}/c/"), &patch, None).await;
        assert!(matches!(error, Err(DavError::Partial(_))));
        script.last();

        let bad = OrderPatch {
            ordering_type: None,
            members: vec![OrderMember {
                segment: "..".to_owned(),
                position: Position::Last,
            }],
        };
        let error = dav.orderpatch(&format!("{base}/c/"), &bad, None).await;
        assert!(matches!(error, Err(DavError::Invalid("segment"))));
        assert_eq!(script.count(), 0);
    }

    #[tokio::test]
    async fn copy_and_move_take_a_position() {
        let (dav, script, base) = start().await;
        script.answer(201, &[], "");
        let created = dav
            .copy_to_position(
                &format!("{base}/a"),
                &format!("{base}/c/a"),
                Depth::Infinity,
                &Position::First,
                false,
                None,
            )
            .await
            .unwrap();
        assert_eq!(created, Transfer::Created);
        let seen = script.last();
        assert_eq!(seen.method, Method::COPY);
        assert_eq!(seen.field("position"), Some("first"));
        assert_eq!(seen.field("overwrite"), Some("F"));
        assert_eq!(seen.field("depth"), Some("infinity"));

        script.answer(204, &[], "");
        let replaced = dav
            .move_to_position(
                &format!("{base}/a"),
                &format!("{base}/c/a"),
                &Position::Before("z".to_owned()),
                true,
                None,
            )
            .await
            .unwrap();
        assert_eq!(replaced, Transfer::Replaced);
        let seen = script.last();
        assert_eq!(seen.method, Method::MOVE);
        assert_eq!(seen.field("position"), Some("before z"));
        assert_eq!(
            seen.field("destination"),
            Some(format!("{base}/c/a").as_str())
        );
    }
}
