//! The WebDAV client and versioning (RFC 3253) against a scripted server.

#![cfg(all(feature = "h1", feature = "webdav-versioning"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::start;
use whitetext::webdav::report::parse_request;
use whitetext::webdav::xml::Limits;
use whitetext::webdav::{DavError, Depth, PropFind, property};
use whitetext::webdav_versioning::{
    Checkin, Checkout, LabelOp, LabelRequest, LocateByHistory, OptionsRequest, Update,
    UpdateSource, VersionControl, VersionTree,
};
use whitetext::{Method, StatusCode};

#[tokio::test]
async fn version_control_and_checkout_in_place() {
    let (dav, script, base) = start().await;
    script.answer(200, &[], "");
    dav.version_control(&format!("{base}/f"), None, None)
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::VERSION_CONTROL);
    assert!(seen.body.is_empty());

    script.answer(201, &[], "");
    let request = VersionControl {
        version: Some("/his/1/v1".to_owned()),
    };
    dav.version_control(&format!("{base}/ws/f"), Some(&request), None)
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(
        VersionControl::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );

    script.answer(200, &[("cache-control", "no-cache")], "");
    let working = dav
        .checkout(&format!("{base}/f"), None, None)
        .await
        .unwrap();
    assert_eq!(working, None);
    assert_eq!(script.last().method, Method::CHECKOUT);
}

#[tokio::test]
async fn checkout_to_a_working_resource_and_checkin() {
    let (dav, script, base) = start().await;
    let request = Checkout {
        fork_ok: true,
        apply_to_version: true,
        unreserved: false,
        activity_set: None,
    };
    script.answer(201, &[("location", "/wr/17")], "");
    let working = dav
        .checkout(&format!("{base}/f"), Some(&request), None)
        .await
        .unwrap();
    assert_eq!(working, Some(format!("{base}/wr/17")));
    let seen = script.last();
    assert_eq!(
        Checkout::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );

    let request = Checkin {
        keep_checked_out: true,
        fork_ok: false,
    };
    script.answer(201, &[("location", "v2")], "");
    let version = dav
        .checkin(&format!("{base}/his/1/v1"), Some(&request), None)
        .await
        .unwrap();
    assert_eq!(version, format!("{base}/his/1/v2"));
    let seen = script.last();
    assert_eq!(seen.method, Method::CHECKIN);
    assert_eq!(
        Checkin::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );

    script.answer(201, &[], "");
    let error = dav.checkout(&format!("{base}/f"), None, None).await;
    assert!(matches!(error, Err(DavError::Invalid("Location field"))));
    script.last();

    script.answer(201, &[], "");
    let error = dav.checkin(&format!("{base}/f"), None, None).await;
    assert!(matches!(error, Err(DavError::Invalid("Location field"))));
    script.last();

    script.answer(
        409,
        &[],
        r#"<D:error xmlns:D="DAV:"><D:must-be-checked-out/></D:error>"#,
    );
    let error = dav.checkin(&format!("{base}/f"), None, None).await;
    assert!(matches!(
        error,
        Err(DavError::Status { status, .. }) if status == StatusCode::CONFLICT
    ));
    script.last();

    script.answer(200, &[], "");
    dav.uncheckout(&format!("{base}/f"), None).await.unwrap();
    assert_eq!(script.last().method, Method::UNCHECKOUT);
}

#[tokio::test]
async fn update_and_label() {
    let (dav, script, base) = start().await;
    let request = Update {
        source: Some(UpdateSource::Label("stable".to_owned())),
        properties: Some(vec![property::GETETAG]),
    };
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f</D:href>
          <D:propstat><D:prop><D:getetag>"2"</D:getetag></D:prop>
            <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let answer = dav
        .update(&format!("{base}/f"), &request, None)
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 1);
    let seen = script.last();
    assert_eq!(seen.method, Method::UPDATE);
    assert_eq!(
        Update::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );

    let request = LabelRequest {
        op: LabelOp::Set,
        label: "stable".to_owned(),
    };
    script.answer(200, &[], "");
    dav.label(&format!("{base}/c/"), &request, Some(Depth::Infinity), None)
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::LABEL);
    assert_eq!(seen.field("depth"), Some("infinity"));
    assert_eq!(
        LabelRequest::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );
}

#[tokio::test]
async fn labeled_clients_send_the_label() {
    let (dav, script, base) = start().await;
    let labeled = dav.clone().labeled("release B.3").unwrap();
    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    labeled
        .propfind(&format!("{base}/f"), Depth::Zero, &PropFind::PropName)
        .await
        .unwrap();
    assert_eq!(script.last().field("label"), Some("release%20B.3"));

    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    dav.propfind(&format!("{base}/f"), Depth::Zero, &PropFind::PropName)
        .await
        .unwrap();
    assert_eq!(script.last().field("label"), None);

    // Methods RFC 3253 defines no `Label` for are refused, not sent.
    let error = labeled.delete(&format!("{base}/f"), None).await;
    assert!(matches!(
        error,
        Err(DavError::Invalid("method on a labeled client"))
    ));
    let error = labeled.uncheckout(&format!("{base}/f"), None).await;
    assert!(matches!(error, Err(DavError::Invalid(_))));
    // `DAV:must-not-have-label-and-apply-to-version` (§8.8).
    let request = Checkout {
        fork_ok: false,
        apply_to_version: true,
        unreserved: false,
        activity_set: None,
    };
    let error = labeled
        .checkout(&format!("{base}/f"), Some(&request), None)
        .await;
    assert!(matches!(error, Err(DavError::Invalid(_))));
    assert_eq!(script.count(), 0);

    script.answer(200, &[], "");
    labeled
        .checkout(&format!("{base}/f"), None, None)
        .await
        .unwrap();
    assert_eq!(script.last().field("label"), Some("release%20B.3"));

    for bad in ["", "  ", "a\u{7}"] {
        assert!(
            matches!(dav.clone().labeled(bad), Err(DavError::Invalid("label"))),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn version_reports() {
    let (dav, script, base) = start().await;
    let tree = VersionTree {
        properties: vec![property::DISPLAYNAME],
    };
    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    dav.version_tree(&format!("{base}/f"), &tree, None)
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::REPORT);
    let element = parse_request(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(VersionTree::from_element(&element).unwrap(), tree);

    let locate = LocateByHistory {
        version_histories: vec!["/his/1/".to_owned()],
        properties: vec![property::GETETAG],
    };
    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    dav.locate_by_history(&format!("{base}/c/"), &locate, Some(Depth::One))
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.field("depth"), Some("1"));
    let element = parse_request(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(LocateByHistory::from_element(&element).unwrap(), locate);
}

#[tokio::test]
async fn versioning_options_reads_the_collection_sets() {
    let (dav, script, base) = start().await;
    let request = OptionsRequest {
        version_history_collection_set: true,
        workspace_collection_set: false,
        activity_collection_set: false,
    };
    script.answer(
        200,
        &[("dav", "1, version-control")],
        r#"<D:options-response xmlns:D="DAV:">
          <D:version-history-collection-set><D:href>/his/</D:href>
          </D:version-history-collection-set></D:options-response>"#,
    );
    let answer = dav
        .versioning_options(&format!("{base}/"), &request)
        .await
        .unwrap();
    assert_eq!(
        answer.version_history_collection_set,
        Some(vec!["/his/".to_owned()])
    );
    let seen = script.last();
    assert_eq!(seen.method, Method::OPTIONS);
    assert_eq!(
        OptionsRequest::parse(&seen.body, &Limits::DEFAULT).unwrap(),
        request
    );

    // Answers without a `DAV:options-response` body are empty ones.
    for body in ["", "<html><body>OPTIONS</body></html>", "not XML"] {
        script.answer(200, &[], body);
        let answer = dav
            .versioning_options(&format!("{base}/"), &request)
            .await
            .unwrap();
        assert_eq!(answer.version_history_collection_set, None, "{body:?}");
    }
}

#[cfg(feature = "webdav-redirectref")]
#[tokio::test]
async fn labeled_clients_can_apply_to_redirect_refs() {
    let (dav, script, base) = start().await;
    let client = dav.apply_to_redirect_refs().labeled("v1").unwrap();
    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    client
        .propfind(&format!("{base}/f"), Depth::Zero, &PropFind::PropName)
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.field("label"), Some("v1"));
    assert_eq!(seen.field("apply-to-redirect-ref"), Some("T"));
}

mod advanced {
    use whitetext::Method;
    use whitetext::webdav::report::parse_request;
    use whitetext::webdav::xml::{Element, Limits, Name};
    use whitetext::webdav::{DavError, property};
    use whitetext::webdav_versioning::{
        BaselineChange, BaselineControl, Checkout, Merge, MergePreviewEntry,
        parse_compare_baseline, parse_latest_activity_version, parse_merge_preview,
    };

    use super::start;

    #[tokio::test]
    async fn workspaces_and_activities_are_created() {
        let (dav, script, base) = start().await;
        script.answer(201, &[], "");
        dav.mkworkspace(&format!("{base}/ws/a/"), None, None)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::MKWORKSPACE);
        assert!(seen.body.is_empty());

        script.answer(201, &[], "");
        let body = Element::new(Name::dav("mkactivity"));
        dav.mkactivity(&format!("{base}/act/1"), Some(&body), None)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::MKACTIVITY);
        assert!(String::from_utf8(seen.body).unwrap().contains("mkactivity"));

        let error = dav
            .mkworkspace(&format!("{base}/ws/b/"), Some(&body), None)
            .await;
        assert!(matches!(error, Err(DavError::Invalid(_))));
        assert_eq!(script.count(), 0);
    }

    #[tokio::test]
    async fn merge_and_baseline_control() {
        let (dav, script, base) = start().await;
        let request = Merge {
            sources: vec!["/act/1".to_owned()],
            no_auto_merge: true,
            no_checkout: false,
            checkin_activity: true,
            checkout: Checkout::default(),
            properties: Some(vec![property::GETETAG]),
        };
        script.answer(
            207,
            &[],
            r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/ws/a/f</D:href>
              <D:status>HTTP/1.1 200 OK</D:status></D:response></D:multistatus>"#,
        );
        let answer = dav
            .merge(&format!("{base}/ws/a/"), &request, None)
            .await
            .unwrap();
        assert_eq!(answer.responses.len(), 1);
        let seen = script.last();
        assert_eq!(seen.method, Method::MERGE);
        assert_eq!(Merge::parse(&seen.body, &Limits::DEFAULT).unwrap(), request);

        let empty = Merge {
            sources: Vec::new(),
            ..request
        };
        let error = dav.merge(&format!("{base}/ws/a/"), &empty, None).await;
        assert!(matches!(error, Err(DavError::Invalid(_))));

        let request = BaselineControl {
            baseline: Some("/bl/3".to_owned()),
        };
        script.answer(200, &[], "");
        dav.baseline_control(&format!("{base}/ws/a/"), &request, None)
            .await
            .unwrap();
        let seen = script.last();
        assert_eq!(seen.method, Method::BASELINE_CONTROL);
        assert_eq!(
            BaselineControl::parse(&seen.body, &Limits::DEFAULT).unwrap(),
            request
        );
    }

    #[tokio::test]
    async fn advanced_reports_read_their_answers() {
        let (dav, script, base) = start().await;
        script.answer(
            200,
            &[],
            r#"<D:merge-preview-report xmlns:D="DAV:">
              <D:update-preview><D:target><D:href>/ws/a/f</D:href></D:target>
                <D:version><D:href>/his/1/v3</D:href></D:version></D:update-preview>
            </D:merge-preview-report>"#,
        );
        let preview = dav
            .merge_preview(&format!("{base}/ws/a/"), "/act/1")
            .await
            .unwrap();
        assert_eq!(
            preview.0,
            [MergePreviewEntry::Update {
                target: "/ws/a/f".to_owned(),
                version: "/his/1/v3".to_owned(),
            }]
        );
        let seen = script.last();
        assert_eq!(seen.method, Method::REPORT);
        let element = parse_request(&seen.body, &Limits::DEFAULT).unwrap();
        assert_eq!(parse_merge_preview(&element).unwrap(), "/act/1");

        script.answer(
            200,
            &[],
            r#"<D:compare-baseline-report xmlns:D="DAV:">
              <D:added-version><D:href>/his/2/v1</D:href></D:added-version>
            </D:compare-baseline-report>"#,
        );
        let changes = dav
            .compare_baseline(&format!("{base}/bl/3"), "/bl/2")
            .await
            .unwrap();
        assert_eq!(changes.0, [BaselineChange::Added("/his/2/v1".to_owned())]);
        let element = parse_request(&script.last().body, &Limits::DEFAULT).unwrap();
        assert_eq!(parse_compare_baseline(&element).unwrap(), "/bl/2");

        script.answer(
            200,
            &[],
            r#"<D:latest-activity-version-report xmlns:D="DAV:">
              <D:href>/his/1/v4</D:href></D:latest-activity-version-report>"#,
        );
        let version = dav
            .latest_activity_version(&format!("{base}/his/1/"), "/act/1")
            .await
            .unwrap();
        assert_eq!(version, "/his/1/v4");
        let element = parse_request(&script.last().body, &Limits::DEFAULT).unwrap();
        assert_eq!(parse_latest_activity_version(&element).unwrap(), "/act/1");

        script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
        let error = dav.merge_preview(&format!("{base}/ws/a/"), "/act/1").await;
        assert!(matches!(error, Err(DavError::Partial(_))));
    }
}
