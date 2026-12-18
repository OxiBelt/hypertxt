//! The WebDAV client and `SEARCH` (RFC 5323) against a scripted server.

#![cfg(all(feature = "h1", feature = "webdav-search"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::start;
use whitetext::webdav::xml::{Element, Limits};
use whitetext::webdav::{DavError, Depth, property};
use whitetext::webdav_search::{
    BASICSEARCH, BASICSEARCH_URI, BasicSearch, Expr, SEARCH_SCOPE_VALID, Scope, SearchRequest,
    Select,
};
use whitetext::{Method, StatusCode};

fn query() -> BasicSearch {
    BasicSearch {
        select: Select::Prop(vec![property::GETCONTENTLENGTH]),
        from: vec![Scope {
            href: "/docs/".to_owned(),
            depth: Depth::Infinity,
            include_versions: false,
        }],
        condition: Some(Expr::IsCollection),
        order_by: Vec::new(),
        limit: Some(10),
    }
}

#[tokio::test]
async fn search_grammars_reads_dasl() {
    let (dav, script, base) = start().await;
    script.answer(
        200,
        &[
            ("dasl", "<DAV:basicsearch>"),
            ("dasl", "<http://example.com/grammar>"),
        ],
        "",
    );
    let grammars = dav.search_grammars(&format!("{base}/")).await.unwrap();
    assert_eq!(grammars, [BASICSEARCH_URI, "http://example.com/grammar"]);
    assert_eq!(script.last().method, Method::OPTIONS);

    script.answer(200, &[], "");
    assert!(
        dav.search_grammars(&format!("{base}/"))
            .await
            .unwrap()
            .is_empty()
    );
    script.answer(200, &[("dasl", "basicsearch")], "");
    let error = dav.search_grammars(&format!("{base}/")).await;
    assert!(matches!(error, Err(DavError::Invalid("DASL field"))));
}

#[tokio::test]
async fn supported_query_grammars_reads_the_property() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href>
          <D:propstat><D:prop><D:supported-query-grammar-set>
            <D:supported-query-grammar><D:grammar><D:basicsearch/></D:grammar>
            </D:supported-query-grammar>
          </D:supported-query-grammar-set></D:prop>
          <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
        </D:response></D:multistatus>"#,
    );
    let set = dav
        .supported_query_grammars(&format!("{base}/"))
        .await
        .unwrap();
    assert_eq!(set.0, [BASICSEARCH]);
}

#[tokio::test]
async fn basic_search_sends_the_query() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/docs/a/</D:href>
          <D:propstat><D:prop><D:getcontentlength>3</D:getcontentlength></D:prop>
            <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
          <D:response><D:href>/</D:href>
            <D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>
        </D:multistatus>"#,
    );
    let answer = dav
        .basic_search(&format!("{base}/"), &query())
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 2);
    let seen = script.last();
    assert_eq!(seen.method, Method::SEARCH);
    assert!(
        seen.field("content-type")
            .unwrap()
            .starts_with("application/xml")
    );
    let request = SearchRequest::parse(&seen.body, &Limits::DEFAULT).unwrap();
    let SearchRequest::Search(grammar) = request else {
        panic!("{request:?}");
    };
    assert_eq!(BasicSearch::from_element(&grammar).unwrap(), query());

    // An empty answer is a valid one.
    script.answer(207, &[], r#"<D:multistatus xmlns:D="DAV:"/>"#);
    let answer = dav
        .basic_search(&format!("{base}/"), &query())
        .await
        .unwrap();
    assert!(answer.responses.is_empty());
}

#[tokio::test]
async fn search_errors_carry_the_condition() {
    let (dav, script, base) = start().await;
    script.answer(
        409,
        &[],
        r#"<D:error xmlns:D="DAV:"><D:search-scope-valid/></D:error>"#,
    );
    let error = dav.basic_search(&format!("{base}/"), &query()).await;
    match error {
        Err(DavError::Status { status, conditions }) => {
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(conditions[0].name, SEARCH_SCOPE_VALID);
        }
        other => panic!("{other:?}"),
    }
    script.answer(422, &[], "");
    let error = dav.basic_search(&format!("{base}/"), &query()).await;
    assert!(matches!(
        error,
        Err(DavError::Status { status, .. }) if status == StatusCode::UNPROCESSABLE_CONTENT
    ));
}

#[tokio::test]
async fn query_schema_reads_the_schema() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        &[],
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href>
          <D:status>HTTP/1.1 200 OK</D:status>
          <D:query-schema><D:basicsearchschema><D:properties/><D:operators/>
          </D:basicsearchschema></D:query-schema>
        </D:response></D:multistatus>"#,
    );
    let grammar = Element::new(BASICSEARCH);
    let schema = dav
        .query_schema(&format!("{base}/"), &grammar)
        .await
        .unwrap();
    assert_eq!(schema.status, StatusCode::OK);
    assert!(schema.schema.unwrap().name.is_dav("basicsearchschema"));
    let seen = script.last();
    assert_eq!(seen.method, Method::SEARCH);
    let request = SearchRequest::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(
        request,
        SearchRequest::QuerySchemaDiscovery(grammar.clone())
    );

    script.answer(400, &[], "");
    let error = dav.query_schema(&format!("{base}/"), &grammar).await;
    assert!(matches!(error, Err(DavError::Status { .. })));
}
