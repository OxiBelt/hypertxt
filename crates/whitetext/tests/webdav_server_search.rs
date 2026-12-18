//! `SEARCH` (RFC 5323) in the file system server, driven by the WebDAV
//! client.

#![cfg(all(feature = "h1", feature = "webdav-search"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod dav_fs;

use dav_fs::*;
use whitetext::StatusCode;
use whitetext::webdav::xml::{self, Element, Limits, Name};
use whitetext::webdav::{DavError, MultiStatus, PropPatch, property};
use whitetext::webdav_search::{
    BASICSEARCH, BASICSEARCH_URI, BasicSearch, BasicSearchSchema, SEARCH_SCOPE_VALID,
    SUPPORTED_QUERY_GRAMMAR_SET,
};

fn query(scope: &str, depth: &str, condition: &str, rest: &str) -> BasicSearch {
    let text = format!(
        r#"<D:basicsearch xmlns:D="DAV:">
          <D:select><D:prop><D:getcontentlength/></D:prop></D:select>
          <D:from><D:scope><D:href>{scope}</D:href><D:depth>{depth}</D:depth></D:scope></D:from>
          {condition}{rest}</D:basicsearch>"#
    );
    BasicSearch::from_element(&xml::parse(text.as_bytes(), &Limits::DEFAULT).unwrap()).unwrap()
}

async fn tree() -> Fixture {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
    fx.dav.mkcol(&fx.url("/docs/sub/"), None).await.unwrap();
    assert_eq!(fx.put("/docs/a.txt", b"1").await, StatusCode::CREATED);
    assert_eq!(fx.put("/docs/b.txt", b"123").await, StatusCode::CREATED);
    assert_eq!(
        fx.put("/docs/sub/c.txt", b"12345").await,
        StatusCode::CREATED
    );
    assert_eq!(fx.put("/other.txt", b"1234567").await, StatusCode::CREATED);
    fx
}

fn hrefs(answer: &MultiStatus) -> Vec<&str> {
    answer
        .responses
        .iter()
        .map(|r| r.hrefs[0].as_str())
        .collect()
}

#[tokio::test]
async fn searches_the_tree() {
    let fx = tree().await;
    assert_eq!(
        fx.dav.search_grammars(&fx.url("/")).await.unwrap(),
        [BASICSEARCH_URI]
    );
    let grammars = fx
        .dav
        .supported_query_grammars(&fx.url("/docs/"))
        .await
        .unwrap();
    assert!(grammars.0.contains(&BASICSEARCH));
    // On collections only.
    let found = fx
        .dav
        .properties(&fx.url("/other.txt"), &[SUPPORTED_QUERY_GRAMMAR_SET])
        .await
        .unwrap();
    assert!(found.is_empty());

    let bigger = r#"<D:where><D:gt><D:prop><D:getcontentlength/></D:prop>
        <D:literal>1</D:literal></D:gt></D:where>"#;
    let order = r#"<D:orderby><D:order><D:prop><D:getcontentlength/></D:prop>
        <D:descending/></D:order></D:orderby>"#;
    // A relative scope, every depth.
    let answer = fx
        .dav
        .basic_search(&fx.url("/"), &query("docs/", "infinity", bigger, order))
        .await
        .unwrap();
    assert_eq!(hrefs(&answer), ["/docs/sub/c.txt", "/docs/b.txt"]);
    let found = properties(&answer, "/docs/b.txt", 200);
    assert_eq!(found[0].text(), "3");
    let answer = fx
        .dav
        .basic_search(&fx.url("/docs/"), &query("/docs/", "1", bigger, order))
        .await
        .unwrap();
    assert_eq!(hrefs(&answer), ["/docs/b.txt"]);
    // Collections, with a limit.
    let collections = "<D:where><D:is-collection/></D:where>";
    let limit = "<D:limit><D:nresults>1</D:nresults></D:limit>";
    let answer = fx
        .dav
        .basic_search(&fx.url("/"), &query("/", "infinity", collections, limit))
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 1);
    let answer = fx
        .dav
        .basic_search(&fx.url("/"), &query("/", "infinity", collections, ""))
        .await
        .unwrap();
    assert_eq!(hrefs(&answer), ["/", "/docs/", "/docs/sub/"]);
    // Dead properties, with like.
    let color = Element::new(Name::new("urn:x", "color")).with_text("dark blue");
    fx.dav
        .proppatch(&fx.url("/docs/a.txt"), &[PropPatch::Set(color)], None)
        .await
        .unwrap();
    let like = r#"<D:where><D:like xmlns:x="urn:x"><D:prop><x:color/></D:prop>
        <D:literal>%blue</D:literal></D:like></D:where>"#;
    let answer = fx
        .dav
        .basic_search(&fx.url("/"), &query("/", "infinity", like, ""))
        .await
        .unwrap();
    assert_eq!(hrefs(&answer), ["/docs/a.txt"]);
}

#[tokio::test]
async fn refuses_what_it_cannot_search() {
    let fx = tree().await;
    let refused = fx
        .dav
        .basic_search(&fx.url("/"), &query("/missing/", "1", "", ""))
        .await
        .unwrap_err();
    let DavError::Status { status, conditions } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conditions[0].name, SEARCH_SCOPE_VALID);
    let elsewhere = query("http://elsewhere.example/", "1", "", "");
    let refused = fx
        .dav
        .basic_search(&fx.url("/"), &elsewhere)
        .await
        .unwrap_err();
    assert_eq!(status_of(refused), 409);
    let contains = "<D:where><D:contains>x</D:contains></D:where>";
    let refused = fx
        .dav
        .basic_search(&fx.url("/"), &query("/", "1", contains, ""))
        .await
        .unwrap_err();
    assert_eq!(status_of(refused), 422);
    let other = Element::new(Name::new("urn:x", "grammar"));
    let refused = fx.dav.search(&fx.url("/"), &other).await.unwrap_err();
    assert_eq!(status_of(refused), 422);
}

#[tokio::test]
async fn describes_its_schema() {
    let fx = tree().await;
    let schema = fx
        .dav
        .query_schema(&fx.url("/"), &Element::new(BASICSEARCH))
        .await
        .unwrap();
    assert_eq!(schema.status, StatusCode::OK);
    let schema = BasicSearchSchema::from_element(&schema.schema.unwrap()).unwrap();
    assert!(
        schema
            .describe(&property::GETCONTENTLENGTH)
            .unwrap()
            .sortable
    );
    assert!(schema.operator(&Name::dav("like")).is_some());
    assert!(schema.operator(&Name::dav("contains")).is_none());
}

#[tokio::test]
async fn keeps_to_the_listing_limit() {
    let fx = start_with(|fs| fs.with_max_members(2)).await;
    for name in ["/a", "/b", "/c"] {
        assert_eq!(fx.put(name, b"x").await, StatusCode::CREATED);
    }
    let refused = fx
        .dav
        .basic_search(&fx.url("/"), &query("/", "1", "", ""))
        .await
        .unwrap_err();
    assert_eq!(status_of(refused), 507);
}

#[cfg(feature = "webdav-quota")]
#[tokio::test]
async fn selects_costly_properties() {
    let fx = tree().await;
    let text = r#"<D:basicsearch xmlns:D="DAV:">
          <D:select><D:prop><D:quota-used-bytes/></D:prop></D:select>
          <D:from><D:scope><D:href>/</D:href><D:depth>0</D:depth></D:scope></D:from>
        </D:basicsearch>"#;
    let query =
        BasicSearch::from_element(&xml::parse(text.as_bytes(), &Limits::DEFAULT).unwrap()).unwrap();
    let answer = fx.dav.basic_search(&fx.url("/"), &query).await.unwrap();
    let found = properties(&answer, "/", 200);
    assert_eq!(found[0].text(), "16");
}

/// The search waits on the runtime for descriptions that read files
/// through the runtime's blocking threads (the types of collections, with
/// CalDAV): it must not hold one of those threads while it waits.
#[cfg(feature = "caldav")]
#[test]
fn searches_with_one_blocking_thread() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let fx = start_with(whitetext::webdav::FileSystem::with_caldav).await;
        fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
        assert_eq!(fx.put("/docs/a.txt", b"1").await, StatusCode::CREATED);
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            fx.dav
                .basic_search(&fx.url("/"), &query("/", "infinity", "", "")),
        )
        .await
        .expect("the search answered")
        .unwrap();
        assert_eq!(hrefs(&answer), ["/", "/docs/", "/docs/a.txt"]);
    });
}
