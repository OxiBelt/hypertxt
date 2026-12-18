use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::StatusCode;
use crate::webdav::xml::Limits;
use crate::webdav::{BodyError, Depth, MultiStatus, PropStat, Response};

fn parse(body: &str) -> Result<SyncCollection, BodyError> {
    SyncCollection::parse(body.as_bytes(), &Limits::DEFAULT)
}

#[test]
fn parses_the_initial_request_of_rfc_6578() {
    // RFC 6578 §3.8.
    let request = parse(
        r#"<?xml version="1.0" encoding="utf-8" ?>
        <D:sync-collection xmlns:D="DAV:">
          <D:sync-token/>
          <D:sync-level>1</D:sync-level>
          <D:prop xmlns:R="urn:ns.example.com:boxschema">
            <D:getetag/>
            <R:bigbox/>
          </D:prop>
        </D:sync-collection>"#,
    )
    .unwrap();
    assert_eq!(request.sync_token, None);
    assert_eq!(request.level, Some(SyncLevel::One));
    assert_eq!(request.limit, None);
    assert_eq!(request.properties.len(), 2);
    assert_eq!(
        request.properties[1],
        Name::new("urn:ns.example.com:boxschema", "bigbox")
    );
}

#[test]
fn parses_a_token_level_and_limit() {
    let request = parse(
        r#"<sync-collection xmlns="DAV:">
          <sync-token>
            http://example.com/ns/sync/1232
          </sync-token>
          <sync-level>infinite</sync-level>
          <limit><nresults>100</nresults></limit>
          <prop><getetag/></prop>
          <unknown/>
        </sync-collection>"#,
    )
    .unwrap();
    assert_eq!(
        request.sync_token.as_deref(),
        Some("http://example.com/ns/sync/1232")
    );
    assert_eq!(request.level, Some(SyncLevel::Infinite));
    assert_eq!(request.limit, Some(100));
    let again = SyncCollection::from_element(&request.to_element()).unwrap();
    assert_eq!(again, request);
}

#[test]
fn a_missing_level_falls_back_on_depth() {
    let request =
        parse(r#"<sync-collection xmlns="DAV:"><sync-token/><prop/></sync-collection>"#).unwrap();
    assert_eq!(request.level, None);
    assert!(request.properties.is_empty());
    assert_eq!(
        SyncLevel::from_depth(Some(Depth::One)),
        Some(SyncLevel::One)
    );
    assert_eq!(
        SyncLevel::from_depth(Some(Depth::Infinity)),
        Some(SyncLevel::Infinite)
    );
    assert_eq!(SyncLevel::from_depth(Some(Depth::Zero)), None);
    assert_eq!(SyncLevel::from_depth(None), None);
}

#[test]
fn refuses_malformed_requests() {
    for (body, what) in [
        (
            r#"<propfind xmlns="DAV:"><prop/></propfind>"#,
            "sync-collection",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-level>1</sync-level><prop/></sync-collection>"#,
            "sync-token",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-token/><sync-token/><prop/></sync-collection>"#,
            "sync-token",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-token/><sync-level>2</sync-level><prop/></sync-collection>"#,
            "sync-level",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-token/><sync-level>Infinite</sync-level><prop/></sync-collection>"#,
            "sync-level",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-token/><sync-level>1</sync-level></sync-collection>"#,
            "prop",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-token/><limit><nresults>0</nresults></limit><prop/></sync-collection>"#,
            "nresults",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-token/><limit><nresults>-1</nresults></limit><prop/></sync-collection>"#,
            "nresults",
        ),
        (
            r#"<sync-collection xmlns="DAV:"><sync-token/><limit/><prop/></sync-collection>"#,
            "nresults",
        ),
    ] {
        assert_eq!(parse(body), Err(BodyError::Invalid(what)), "{body}");
    }
}

#[test]
fn a_huge_limit_is_no_limit() {
    let request = parse(
        r#"<sync-collection xmlns="DAV:"><sync-token/><limit><nresults>99999999999999999999</nresults></limit><prop/></sync-collection>"#,
    )
    .unwrap();
    assert_eq!(request.limit, Some(u32::MAX));
}

#[test]
fn reads_and_writes_a_response_with_a_token() {
    // RFC 6578 §3.9, shortened.
    let body = r#"<?xml version="1.0" encoding="utf-8" ?>
    <D:multistatus xmlns:D="DAV:">
      <D:response>
        <D:href>http://webdav.example.com/home/cyrusdaboo/file.xml</D:href>
        <D:propstat>
          <D:prop><D:getetag>"00004-0003"</D:getetag></D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
      </D:response>
      <D:response>
        <D:href>http://webdav.example.com/home/cyrusdaboo/removed.xml</D:href>
        <D:status>HTTP/1.1 404 Not Found</D:status>
      </D:response>
      <D:sync-token>http://example.com/ns/sync/1238</D:sync-token>
    </D:multistatus>"#;
    let response = SyncResponse::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(response.sync_token, "http://example.com/ns/sync/1238");
    assert_eq!(response.multistatus.responses.len(), 2);
    assert!(!response.truncated());
    let written = response.to_element().unwrap().to_document().unwrap();
    let again = SyncResponse::parse(written.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(again, response);
}

#[test]
fn a_response_needs_a_token() {
    for body in [
        r#"<multistatus xmlns="DAV:"/>"#,
        r#"<multistatus xmlns="DAV:"><sync-token> </sync-token></multistatus>"#,
        r#"<multistatus xmlns="DAV:"><sync-token>a</sync-token><sync-token>b</sync-token></multistatus>"#,
    ] {
        assert!(
            SyncResponse::parse(body.as_bytes(), &Limits::DEFAULT).is_err(),
            "{body}"
        );
    }
}

#[test]
fn finds_truncation() {
    let mut truncated = Response::status(
        vec![String::from("/home/cyrusdaboo/")],
        StatusCode::INSUFFICIENT_STORAGE,
    );
    truncated.error = vec![crate::webdav::Condition::new(
        NUMBER_OF_MATCHES_WITHIN_LIMITS,
    )];
    let response = SyncResponse {
        multistatus: MultiStatus {
            responses: vec![
                Response::propstat(
                    String::from("/home/cyrusdaboo/a.ics"),
                    vec![PropStat::new(Vec::new(), StatusCode::OK)],
                ),
                truncated,
            ],
            description: None,
        },
        sync_token: String::from("http://example.com/ns/sync/20"),
    };
    assert!(response.truncated());
    let element = response.to_element().unwrap();
    assert!(SyncResponse::from_element(&element).unwrap().truncated());
}

fn paths(changes: &Changes) -> Vec<(&str, Change)> {
    changes
        .members
        .iter()
        .map(|m| (m.path.as_str(), m.change))
        .collect()
}

#[test]
fn reports_each_member_once_with_its_latest_change() {
    let mut log = SyncLog::new("http://example.com/sync/x/", 100);
    let start = log.token("/cal");
    assert_eq!(start, "http://example.com/sync/x/0");
    log.changed("/cal/a.ics");
    log.changed("/cal/b.ics");
    log.changed("/other/c.ics");
    log.changed("/cal/a.ics");
    log.removed("/cal/b.ics");
    // Added then removed: reported removed (§3.5.2).
    log.changed("/cal/d.ics");
    log.removed("/cal/d.ics");
    // Removed then mapped again: reported changed (§3.5.1).
    log.removed("/cal/e.ics");
    log.changed("/cal/e.ics");

    let changes = log.since("/cal", &start, SyncLevel::One, None).unwrap();
    assert_eq!(
        paths(&changes),
        [
            ("/cal/a.ics", Change::Changed),
            ("/cal/b.ics", Change::Removed),
            ("/cal/d.ics", Change::Removed),
            ("/cal/e.ics", Change::Changed),
        ]
    );
    assert!(!changes.truncated);
    assert_eq!(changes.sync_token, log.token("/cal"));
    assert_eq!(changes.sync_token, "http://example.com/sync/x/9");
    // Nothing since then.
    let none = log
        .since("/cal", &changes.sync_token, SyncLevel::One, None)
        .unwrap();
    assert!(none.members.is_empty());
    assert_eq!(none.sync_token, changes.sync_token);
}

#[test]
fn a_collection_token_moves_only_with_its_members() {
    let mut log = SyncLog::new("urn:x-sync:", 100);
    log.changed("/cal/a.ics");
    let token = log.token("/cal");
    log.changed("/other/b.ics");
    assert_eq!(log.token("/cal"), token);
    assert_ne!(log.token("/other"), token);
    log.changed("/cal/deep/c.ics");
    assert_ne!(log.token("/cal"), token);
    assert_eq!(log.token("/"), log.token("/cal"));
    // A token of another collection is still a point in the log.
    let since = log
        .since("/cal", &log.token("/other"), SyncLevel::Infinite, None)
        .unwrap();
    assert_eq!(paths(&since), [("/cal/deep/c.ics", Change::Changed)]);
}

#[test]
fn levels_select_members() {
    let mut log = SyncLog::new("t:", 100);
    let start = log.token("/");
    log.changed("/a");
    log.changed("/a/b");
    log.changed("/a/b/c");
    log.changed("/ab");
    let one = log.since("/a", &start, SyncLevel::One, None).unwrap();
    assert_eq!(paths(&one), [("/a/b", Change::Changed)]);
    let all = log.since("/a", &start, SyncLevel::Infinite, None).unwrap();
    assert_eq!(
        paths(&all),
        [("/a/b", Change::Changed), ("/a/b/c", Change::Changed)]
    );
    let root = log.since("/", &start, SyncLevel::One, None).unwrap();
    assert_eq!(
        paths(&root),
        [("/a", Change::Changed), ("/ab", Change::Changed)]
    );
}

#[test]
fn members_of_a_removed_collection_go_without_saying() {
    let mut log = SyncLog::new("t:", 100);
    let start = log.token("/");
    log.changed("/cal/sub/x.ics");
    log.removed("/cal/sub/y.ics");
    log.collection_removed("/cal/sub");
    log.changed("/cal/z.ics");
    let all = log
        .since("/cal", &start, SyncLevel::Infinite, None)
        .unwrap();
    assert_eq!(
        paths(&all),
        [
            ("/cal/sub", Change::Removed),
            ("/cal/z.ics", Change::Changed)
        ]
    );
    let one = log.since("/cal", &start, SyncLevel::One, None).unwrap();
    assert_eq!(paths(&one), paths(&all));
    // Mapped again: level infinite cannot tell what the old one held,
    // level 1 reports it changed.
    log.changed("/cal/sub");
    assert_eq!(
        log.since("/cal", &start, SyncLevel::Infinite, None),
        Err(InvalidToken)
    );
    let one = log.since("/cal", &start, SyncLevel::One, None).unwrap();
    assert_eq!(
        paths(&one),
        [
            ("/cal/z.ics", Change::Changed),
            ("/cal/sub", Change::Changed)
        ]
    );
    // A token from after the removal still works.
    let after = log.token("/cal");
    log.changed("/cal/sub/w.ics");
    let all = log
        .since("/cal", &after, SyncLevel::Infinite, None)
        .unwrap();
    assert_eq!(paths(&all), [("/cal/sub/w.ics", Change::Changed)]);
}

#[test]
fn a_token_of_a_removed_collection_is_refused() {
    let mut log = SyncLog::new("t:", 100);
    log.changed("/c");
    log.changed("/c/x");
    let token = log.token("/c/");
    log.collection_removed("/c");
    log.changed("/c");
    for collection in ["/c", "/c/"] {
        assert_eq!(
            log.since(collection, &token, SyncLevel::One, None),
            Err(InvalidToken)
        );
    }
    // Below a removed collection too.
    let mut log = SyncLog::new("t:", 100);
    log.changed("/p/c/d/x");
    let token = log.token("/p/c/d");
    log.collection_removed("/p");
    log.changed("/p");
    assert_eq!(
        log.since("/p/c/d", &token, SyncLevel::One, None),
        Err(InvalidToken)
    );
    // The parent of a removed collection still has its changes.
    let mut log = SyncLog::new("t:", 100);
    log.changed("/p/c/x");
    let token = log.token("/p");
    log.collection_removed("/p/c");
    let changes = log.since("/p/", &token, SyncLevel::One, None).unwrap();
    assert_eq!(paths(&changes), [("/p/c", Change::Removed)]);
}

#[test]
fn a_collection_mapped_again_gets_a_new_token() {
    let mut log = SyncLog::new("t:", 100);
    log.changed("/c");
    log.changed("/c/x");
    let old = log.token("/c");
    log.collection_removed("/c");
    log.changed("/c");
    let new = log.token("/c");
    assert_ne!(new, old);
    let changes = log.since("/c", &new, SyncLevel::Infinite, None).unwrap();
    assert!(changes.members.is_empty());
    assert_eq!(changes.sync_token, new);
    // Without any change kept, and below a removed ancestor.
    let mut log = SyncLog::new("t:", 100);
    log.changed("/e");
    log.collection_removed("/e");
    log.changed("/e");
    let token = log.token("/e");
    assert!(log.since("/e", &token, SyncLevel::One, None).is_ok());
    let mut log = SyncLog::new("t:", 100);
    log.changed("/p/c/d/x");
    log.collection_removed("/p");
    log.changed("/p");
    log.changed("/p/c");
    log.changed("/p/c/d");
    let token = log.token("/p/c/d");
    assert!(log.since("/p/c/d", &token, SyncLevel::One, None).is_ok());
}

#[test]
fn paging_does_not_step_past_a_removal() {
    let mut log = SyncLog::new("t:", 100);
    log.changed("/p/c/old");
    let start = log.token("/p");
    log.changed("/p/y");
    log.collection_removed("/p/c");
    log.changed("/p/z");
    log.changed("/p/w");
    log.changed("/p/c");
    assert_eq!(
        log.since("/p", &start, SyncLevel::Infinite, Some(1)),
        Err(InvalidToken)
    );
}

#[test]
fn trailing_slashes_name_the_same_collection() {
    let mut log = SyncLog::new("t:", 100);
    let start = log.token("/a/");
    log.changed("/a/x");
    log.changed("/a/y/");
    assert_eq!(log.token("/a/"), log.token("/a"));
    let changes = log.since("/a/", &start, SyncLevel::One, None).unwrap();
    assert_eq!(
        paths(&changes),
        [("/a/x", Change::Changed), ("/a/y", Change::Changed)]
    );
    assert_eq!(log.token("//"), log.token("/"));
}

#[test]
fn a_zero_limit_still_moves_on() {
    let mut log = SyncLog::new("t:", 100);
    let start = log.token("/");
    log.changed("/a");
    log.changed("/b");
    let first = log.since("/", &start, SyncLevel::One, Some(0)).unwrap();
    assert_eq!(paths(&first), [("/a", Change::Changed)]);
    assert!(first.truncated);
}

#[test]
fn truncates_and_pages_through_changes() {
    let mut log = SyncLog::new("t:", 100);
    let start = log.token("/c");
    for name in ["/c/1", "/c/2", "/x/3", "/c/4", "/c/5"] {
        log.changed(name);
    }
    let first = log.since("/c", &start, SyncLevel::One, Some(2)).unwrap();
    assert!(first.truncated);
    assert_eq!(
        paths(&first),
        [("/c/1", Change::Changed), ("/c/2", Change::Changed)]
    );
    assert_eq!(first.sync_token, "t:2");
    let second = log
        .since("/c", &first.sync_token, SyncLevel::One, Some(2))
        .unwrap();
    assert!(!second.truncated);
    assert_eq!(
        paths(&second),
        [("/c/4", Change::Changed), ("/c/5", Change::Changed)]
    );
    assert_eq!(second.sync_token, "t:5");
    // Exactly the limit is not truncated.
    let exact = log.since("/c", &start, SyncLevel::One, Some(4)).unwrap();
    assert!(!exact.truncated);
}

#[test]
fn refuses_foreign_future_and_forgotten_tokens() {
    let mut log = SyncLog::new("http://example.com/sync/run1/", 2);
    let start = log.token("/");
    log.changed("/a");
    assert!(log.since("/", &start, SyncLevel::One, None).is_ok());
    for token in [
        "http://example.com/sync/run0/0",
        "http://example.com/sync/run1/",
        "http://example.com/sync/run1/2",
        "http://example.com/sync/run1/01",
        "http://example.com/sync/run1/+1",
        "http://example.com/sync/run1/99999999999999999999999",
    ] {
        assert_eq!(
            log.since("/", token, SyncLevel::One, None),
            Err(InvalidToken),
            "{token}"
        );
    }
    log.changed("/b");
    // A third path makes the log forget the change to /a.
    log.changed("/c");
    assert_eq!(
        log.since("/", &start, SyncLevel::One, None),
        Err(InvalidToken)
    );
    let since_a = log
        .since("/", "http://example.com/sync/run1/1", SyncLevel::One, None)
        .unwrap();
    assert_eq!(
        paths(&since_a),
        [("/b", Change::Changed), ("/c", Change::Changed)]
    );
    // The tokens of collections whose changes were forgotten stay valid.
    let token = log.token("/a");
    assert_eq!(token, "http://example.com/sync/run1/1");
    assert!(log.since("/a", &token, SyncLevel::One, None).is_ok());
}
