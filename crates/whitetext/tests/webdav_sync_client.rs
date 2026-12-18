//! The `DAV:sync-collection` report of the WebDAV client (RFC 6578)
//! against a scripted server, with the examples of RFC 6578 §3.

#![cfg(all(feature = "h1", feature = "webdav-sync"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::{XML, start};
use whitetext::webdav::xml::{Limits, Name};
use whitetext::webdav::{DavError, Outcome, property};
use whitetext::webdav_sync::{
    NUMBER_OF_MATCHES_WITHIN_LIMITS, SyncCollection, SyncLevel, VALID_SYNC_TOKEN,
};
use whitetext::{ErrorKind, Method};

/// The response of RFC 6578 §3.8, shortened to two members.
const INITIAL: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href
>http://webdav.example.com/home/cyrusdaboo/test.doc</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"00001-abcd1"</D:getetag>
        <R:bigbox xmlns:R="urn:ns.example.com:boxschema">
          <R:BoxType>Box type A</R:BoxType>
        </R:bigbox>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href
>http://webdav.example.com/home/cyrusdaboo/vcard.vcf</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"00002-abcd1"</D:getetag>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop>
        <R:bigbox xmlns:R="urn:ns.example.com:boxschema"/>
      </D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status>
    </D:propstat>
  </D:response>
  <D:sync-token>http://example.com/ns/sync/1234</D:sync-token>
</D:multistatus>"#;

/// The truncated response of RFC 6578 §3.11.
const TRUNCATED: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href
>http://webdav.example.com/home/cyrusdaboo/test.doc</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"00001-abcd1"</D:getetag>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href
>http://webdav.example.com/home/cyrusdaboo/</D:href>
    <D:status>HTTP/1.1 507 Insufficient Storage</D:status>
    <D:error><D:number-of-matches-within-limits/></D:error>
  </D:response>
  <D:sync-token>http://example.com/ns/sync/1232</D:sync-token>
</D:multistatus>"#;

fn bigbox() -> Name {
    Name::new("urn:ns.example.com:boxschema", "bigbox")
}

fn request(token: Option<&str>, limit: Option<u32>) -> SyncCollection {
    SyncCollection {
        sync_token: token.map(str::to_owned),
        level: Some(SyncLevel::One),
        limit,
        properties: vec![property::GETETAG, bigbox()],
    }
}

#[tokio::test]
async fn initial_synchronization() {
    let (dav, script, base) = start().await;
    script.answer(207, XML, INITIAL);
    let answer = dav
        .sync_collection(&format!("{base}/home/cyrusdaboo/"), &request(None, None))
        .await
        .unwrap();
    assert_eq!(answer.sync_token, "http://example.com/ns/sync/1234");
    assert!(!answer.truncated());
    let hrefs: Vec<_> = answer
        .multistatus
        .responses
        .iter()
        .map(|r| r.hrefs[0].as_str())
        .collect();
    assert_eq!(
        hrefs,
        [
            "http://webdav.example.com/home/cyrusdaboo/test.doc",
            "http://webdav.example.com/home/cyrusdaboo/vcard.vcf",
        ]
    );

    let seen = script.last();
    assert_eq!(seen.method.as_str(), "REPORT");
    assert_eq!(seen.path, "/home/cyrusdaboo/");
    assert_eq!(seen.field("depth"), Some("0"));
    assert!(
        seen.field("content-type")
            .unwrap()
            .starts_with("application/xml")
    );
    let sent = SyncCollection::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, request(None, None));
}

#[tokio::test]
async fn truncated_result_with_limit() {
    let (dav, script, base) = start().await;
    script.answer(207, XML, TRUNCATED);
    let answer = dav
        .sync_collection(&format!("{base}/home/cyrusdaboo/"), &request(None, Some(1)))
        .await
        .unwrap();
    assert!(answer.truncated());
    assert_eq!(answer.sync_token, "http://example.com/ns/sync/1232");
    let last = answer.multistatus.responses.last().unwrap();
    assert_eq!(last.error[0].name, NUMBER_OF_MATCHES_WITHIN_LIMITS);
    assert!(matches!(last.outcome, Outcome::Status(s) if s.as_u16() == 507));
    let seen = script.last();
    assert!(seen.text().contains("nresults>1</"), "{}", seen.text());
}

#[tokio::test]
async fn invalid_token_is_a_status_with_its_condition() {
    let (dav, script, base) = start().await;
    script.answer(
        403,
        XML,
        r#"<D:error xmlns:D="DAV:"><D:valid-sync-token/></D:error>"#,
    );
    let token = "http://example.com/ns/sync/1";
    let error = dav
        .sync_collection(&format!("{base}/c/"), &request(Some(token), None))
        .await
        .unwrap_err();
    let DavError::Status { status, conditions } = error else {
        panic!("{error:?}");
    };
    assert_eq!(status.as_u16(), 403);
    assert_eq!(conditions[0].name, VALID_SYNC_TOKEN);
    assert!(script.last().text().contains(token));
}

#[tokio::test]
async fn unsupported_limit_is_insufficient_storage() {
    // RFC 6578 §3.12.
    let (dav, script, base) = start().await;
    script.answer(
        507,
        XML,
        r#"<D:error xmlns:D="DAV:"><D:number-of-matches-within-limits/></D:error>"#,
    );
    let error = dav
        .sync_collection(
            &format!("{base}/c/"),
            &request(Some("http://example.com/ns/sync/1232"), Some(100)),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DavError::Status { status, conditions }
            if status.as_u16() == 507 && conditions[0].name == NUMBER_OF_MATCHES_WITHIN_LIMITS
    ));
}

#[tokio::test]
async fn answers_without_a_token_are_refused() {
    let (dav, script, base) = start().await;
    script.answer(207, XML, r#"<D:multistatus xmlns:D="DAV:"/>"#);
    let error = dav
        .sync_collection(&format!("{base}/c/"), &request(None, None))
        .await
        .unwrap_err();
    assert!(matches!(error, DavError::Body(_)), "{error:?}");

    // A 200 is no answer to a report.
    script.answer(200, XML, INITIAL);
    let error = dav
        .sync_collection(&format!("{base}/c/"), &request(None, None))
        .await
        .unwrap_err();
    assert!(matches!(error, DavError::Status { status, .. } if status.as_u16() == 200));
}

#[tokio::test]
async fn requests_need_a_level_and_a_positive_limit() {
    let (dav, script, base) = start().await;
    let mut no_level = request(None, None);
    no_level.level = None;
    let error = dav.sync_collection(&format!("{base}/c/"), &no_level).await;
    assert!(matches!(error, Err(DavError::Invalid("sync level"))));
    let error = dav
        .sync_collection(&format!("{base}/c/"), &request(None, Some(0)))
        .await;
    assert!(matches!(error, Err(DavError::Invalid("sync limit"))));
    assert_eq!(script.count(), 0);
}

#[tokio::test]
async fn bodies_are_limited() {
    let (dav, script, base) = start().await;
    let dav = dav.with_max_body(1024);
    script.answer(207, XML, &INITIAL.repeat(2));
    let error = dav
        .sync_collection(&format!("{base}/c/"), &request(None, None))
        .await
        .unwrap_err();
    let DavError::Http(error) = error else {
        panic!("{error:?}");
    };
    assert!(matches!(error.kind(), ErrorKind::BodyTooLarge));
    assert_eq!(script.last().method, Method::from_bytes(b"REPORT").unwrap());
}
