//! Collection synchronization (RFC 6578) in the WebDAV file system
//! server, driven by the `sync_collection` method of the WebDAV client.

#![cfg(all(feature = "h1", feature = "webdav-sync"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_server;

use dav_server::{Fixture, failure, names, property, start, with_status};
use whitetext::webdav::xml::{Element, Name};
use whitetext::webdav::{Depth, Outcome, PropFind, PropPatch, Transfer, property as dav};
use whitetext::webdav_sync::{
    SYNC_TOKEN, SyncCollection, SyncLevel, SyncResponse, VALID_SYNC_TOKEN,
};

const TEXT: &str = "text/plain";

fn request(token: Option<&str>, level: SyncLevel, limit: Option<u32>) -> SyncCollection {
    SyncCollection {
        sync_token: token.map(str::to_owned),
        level: Some(level),
        limit,
        properties: vec![dav::GETETAG],
    }
}

async fn sync(fx: &Fixture, path: &str, token: Option<&str>, level: SyncLevel) -> SyncResponse {
    fx.dav
        .sync_collection(&fx.url(path), &request(token, level, None))
        .await
        .unwrap()
}

/// A server that synchronizes, with `/c/` holding `a` and `b`.
async fn collection() -> Fixture {
    let fx = start(|fs| fs.with_sync()).await;
    fx.mkcol("/c/").await;
    for name in ["a", "b"] {
        assert_eq!(
            fx.put(&format!("/c/{name}"), TEXT, name)
                .await
                .status
                .as_u16(),
            201
        );
    }
    fx
}

#[tokio::test]
async fn initial_and_incremental() {
    let fx = collection().await;
    let first = sync(&fx, "/c/", None, SyncLevel::One).await;
    assert_eq!(names(&first.multistatus), ["a", "b"]);
    assert!(property(&first.multistatus, &dav::GETETAG).is_some());
    assert!(
        first
            .sync_token
            .starts_with("http://whitetext.invalid/sync/")
    );
    // The property is the same token, and nothing changed since.
    let answer = fx
        .dav
        .propfind(
            &fx.url("/c/"),
            Depth::Zero,
            &PropFind::Prop(vec![SYNC_TOKEN]),
        )
        .await
        .unwrap();
    assert_eq!(
        property(&answer, &SYNC_TOKEN).unwrap().text(),
        first.sync_token
    );
    let same = sync(&fx, "/c/", Some(&first.sync_token), SyncLevel::One).await;
    assert!(same.multistatus.responses.is_empty());
    assert_eq!(same.sync_token, first.sync_token);

    // Changes, a removal and a property change.
    fx.put("/c/c", TEXT, "c").await;
    fx.put("/c/b", TEXT, "b2").await;
    fx.dav.delete(&fx.url("/c/a"), None).await.unwrap();
    let next = sync(&fx, "/c/", Some(&first.sync_token), SyncLevel::One).await;
    assert_eq!(names(&next.multistatus), ["b", "c"]);
    assert_eq!(with_status(&next.multistatus, 404), ["a"]);
    assert_ne!(next.sync_token, first.sync_token);
    let last = sync(&fx, "/c/", Some(&next.sync_token), SyncLevel::One).await;
    assert!(last.multistatus.responses.is_empty());

    // Tokens the server does not know, and those of an earlier run.
    for token in [
        "http://whitetext.invalid/sync/0/1",
        "",
        &format!("{}9", next.sync_token),
    ] {
        let mut request = request(Some(token), SyncLevel::One, None);
        if token.is_empty() {
            request.sync_token = Some("x".into());
        }
        let error = fx
            .dav
            .sync_collection(&fx.url("/c/"), &request)
            .await
            .unwrap_err();
        assert_eq!(failure(error), (403, vec![VALID_SYNC_TOKEN]), "{token}");
    }
    let again = fx.restart(|fs| fs.with_sync()).await;
    let error = again
        .dav
        .sync_collection(
            &again.url("/c/"),
            &request(Some(&next.sync_token), SyncLevel::One, None),
        )
        .await
        .unwrap_err();
    assert_eq!(failure(error), (403, vec![VALID_SYNC_TOKEN]));
    let fresh = sync(&again, "/c/", None, SyncLevel::One).await;
    assert_eq!(names(&fresh.multistatus), ["b", "c"]);
}

#[tokio::test]
async fn limits_truncate() {
    let fx = collection().await;
    // From scratch, more members than the limit.
    let error = fx
        .dav
        .sync_collection(&fx.url("/c/"), &request(None, SyncLevel::One, Some(1)))
        .await
        .unwrap_err();
    assert_eq!(failure(error), (507, vec![dav_server_limit()]));
    let first = sync(&fx, "/c/", None, SyncLevel::One).await;
    for name in ["x", "y", "z"] {
        fx.put(&format!("/c/{name}"), TEXT, name).await;
    }
    let page = fx
        .dav
        .sync_collection(
            &fx.url("/c/"),
            &request(Some(&first.sync_token), SyncLevel::One, Some(2)),
        )
        .await
        .unwrap();
    assert!(page.truncated());
    assert_eq!(names(&page.multistatus), ["x", "y"]);
    let rest = fx
        .dav
        .sync_collection(
            &fx.url("/c/"),
            &request(Some(&page.sync_token), SyncLevel::One, Some(2)),
        )
        .await
        .unwrap();
    assert!(!rest.truncated());
    assert_eq!(names(&rest.multistatus), ["z"]);
}

#[tokio::test]
async fn bytes_truncate() {
    let fx = start(|fs| fs.with_sync().with_max_report_bytes(64 * 1024)).await;
    fx.mkcol("/c/").await;
    let first = sync(&fx, "/c/", None, SyncLevel::One).await;
    let big = Name::new("urn:x", "big");
    for name in ["x", "y", "z"] {
        let url = fx.url(&format!("/c/{name}"));
        fx.put(&format!("/c/{name}"), TEXT, name).await;
        let value = Element::new(big.clone()).with_text("b".repeat(30 * 1024));
        fx.dav
            .proppatch(&url, &[PropPatch::Set(value)], None)
            .await
            .unwrap();
    }
    let ask = |token: Option<&str>| SyncCollection {
        sync_token: token.map(str::to_owned),
        level: Some(SyncLevel::One),
        limit: None,
        properties: vec![big.clone()],
    };
    let url = fx.url("/c/");
    // 90 KiB of properties: too many from scratch, pages from a token.
    let error = fx.dav.sync_collection(&url, &ask(None)).await.unwrap_err();
    assert_eq!(failure(error), (507, vec![dav_server_limit()]));
    let page = fx
        .dav
        .sync_collection(&url, &ask(Some(&first.sync_token)))
        .await
        .unwrap();
    assert!(page.truncated());
    assert_eq!(names(&page.multistatus), ["x", "y"]);
    let rest = fx
        .dav
        .sync_collection(&url, &ask(Some(&page.sync_token)))
        .await
        .unwrap();
    assert!(!rest.truncated());
    assert_eq!(names(&rest.multistatus), ["z"]);
}

#[tokio::test]
async fn removed_collections_keep_their_slash() {
    let fx = start(|fs| fs.with_sync()).await;
    fx.mkcol("/p0/").await;
    fx.mkcol("/p1/").await;
    fx.put("/f", TEXT, "f").await;
    for level in [SyncLevel::One, SyncLevel::Infinite] {
        let token = sync(&fx, "/", None, level).await.sync_token;
        fx.dav.delete(&fx.url("/p0/"), None).await.unwrap();
        let (from, to) = (fx.url("/p1/"), fx.url("/p2/"));
        fx.dav.move_to(&from, &to, false, None).await.unwrap();
        fx.dav.delete(&fx.url("/f"), None).await.unwrap();
        let after = sync(&fx, "/", Some(&token), level).await;
        let gone: Vec<&str> = after
            .multistatus
            .responses
            .iter()
            .filter(|r| matches!(r.outcome, Outcome::Status(s) if s.as_u16() == 404))
            .flat_map(|r| r.hrefs.iter().map(String::as_str))
            .collect();
        assert_eq!(gone, ["/p0/", "/p1/", "/f"], "{level:?}");
        // As they were for the other level.
        fx.mkcol("/p0/").await;
        let (from, to) = (fx.url("/p2/"), fx.url("/p1/"));
        fx.dav.move_to(&from, &to, false, None).await.unwrap();
        fx.put("/f", TEXT, "f").await;
    }
}

fn dav_server_limit() -> Name {
    Name::dav("number-of-matches-within-limits")
}

#[tokio::test]
async fn levels_moves_and_copies() {
    let fx = collection().await;
    fx.mkcol("/c/sub/").await;
    fx.put("/c/sub/x", TEXT, "x").await;
    let deep = sync(&fx, "/c/", None, SyncLevel::Infinite).await;
    assert_eq!(names(&deep.multistatus), ["a", "b", "sub", "x"]);
    let inner = sync(&fx, "/c/sub/", None, SyncLevel::One).await;

    let moved = fx
        .dav
        .move_to(&fx.url("/c/sub/"), &fx.url("/c/moved/"), true, None)
        .await
        .unwrap();
    assert_eq!(moved, Transfer::Created);
    let after = sync(&fx, "/c/", Some(&deep.sync_token), SyncLevel::Infinite).await;
    assert_eq!(names(&after.multistatus), ["moved", "x"]);
    assert_eq!(with_status(&after.multistatus, 404), ["sub"]);
    // The moved collection's token is gone with it.
    fx.mkcol("/c/sub/").await;
    let error = fx
        .dav
        .sync_collection(
            &fx.url("/c/sub/"),
            &request(Some(&inner.sync_token), SyncLevel::One, None),
        )
        .await
        .unwrap_err();
    assert_eq!(failure(error).0, 403);

    // A copy reports what it made; a copy onto a file, the replacement.
    let token = sync(&fx, "/c/", None, SyncLevel::Infinite).await.sync_token;
    fx.dav
        .copy(
            &fx.url("/c/moved/"),
            &fx.url("/c/copy/"),
            Depth::Infinity,
            true,
            None,
        )
        .await
        .unwrap();
    fx.dav
        .copy(
            &fx.url("/c/a"),
            &fx.url("/c/b"),
            Depth::Infinity,
            true,
            None,
        )
        .await
        .unwrap();
    let after = sync(&fx, "/c/", Some(&token), SyncLevel::Infinite).await;
    assert_eq!(names(&after.multistatus), ["b", "copy", "x"]);
    let after = sync(&fx, "/c/", Some(&token), SyncLevel::One).await;
    assert_eq!(names(&after.multistatus), ["b", "copy"]);
}

#[tokio::test]
async fn report_rules_and_state_tokens() {
    let fx = collection().await;
    let body = |level: &str| {
        format!(
            r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token/>{level}
            <D:prop><D:getetag/></D:prop></D:sync-collection>"#
        )
    };
    // The level from `Depth` without `DAV:sync-level` (RFC 6578 Appendix
    // A); with both, only `Depth: 0`.
    let answer = fx
        .send("REPORT", "/c/", &[("depth", "1")], body("").as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 207);
    let level = "<D:sync-level>1</D:sync-level>";
    let answer = fx
        .send("REPORT", "/c/", &[("depth", "1")], body(level).as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 400);
    let answer = fx.send("REPORT", "/c/", &[], body("").as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 400);
    // Not on a file.
    let answer = fx.send("REPORT", "/c/a", &[], body(level).as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 403);

    // The token is a state token for `If` (§5).
    let token = sync(&fx, "/c/", None, SyncLevel::One).await.sync_token;
    let condition = format!("</c/> (<{token}>)");
    let answer = fx
        .send(
            "PUT",
            "/c/n",
            &[("if", &condition), ("content-type", TEXT)],
            b"n",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    let answer = fx
        .send(
            "PUT",
            "/c/m",
            &[("if", &condition), ("content-type", TEXT)],
            b"m",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 412);

    // Without synchronization the server has no sync-collection report,
    // only expand-property (RFC 3253 §3.8).
    let plain = start(|fs| fs).await;
    plain.mkcol("/c/").await;
    let answer = plain
        .send("REPORT", "/c/", &[], body(level).as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [Name::dav("supported-report")]);
}
