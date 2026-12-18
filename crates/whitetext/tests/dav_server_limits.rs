//! Hostile requests to the calendar and address book collections of the
//! WebDAV file system server: reports that name many objects, properties
//! the server could not read back, and writes that race with moves of
//! calendars.

#![cfg(all(feature = "h1", feature = "caldav", feature = "carddav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_server;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dav_server::{Answer, Fixture, start};

const ICS: &str = "text/calendar; charset=utf-8";
const METADATA: &str = ".~whitetext-collection";

const MKCALENDAR: &str = r#"<?xml version="1.0"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><D:displayname>W</D:displayname></D:prop></D:set></C:mkcalendar>"#;

fn event(uid: &str, padding: usize) -> String {
    let mut data = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//y//EN\r\nBEGIN:VEVENT\r\n\
         UID:{uid}\r\nDTSTAMP:20060206T001102Z\r\nDTSTART:20060102T100000Z\r\n\
         DURATION:PT1H\r\n"
    );
    while data.len() < padding {
        data.push_str("X-A:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    data.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
    data
}

async fn calendar(
    configure: impl FnOnce(dav_server::FileSystem) -> dav_server::FileSystem,
) -> Fixture {
    let fx = start(|fs| configure(fs.with_caldav().with_carddav())).await;
    let answer = fx
        .send("MKCALENDAR", "/cal/", &[], MKCALENDAR.as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    fx
}

fn multiget(hrefs: &[&str]) -> String {
    let mut body = String::from(
        r#"<?xml version="1.0"?><C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>"#,
    );
    for href in hrefs {
        body.push_str(&format!("<D:href>{href}</D:href>"));
    }
    body.push_str("</C:calendar-multiget>");
    body
}

fn responses(answer: &Answer) -> usize {
    answer.text().matches("<D:response>").count()
}

#[tokio::test]
async fn multigets_are_bounded() {
    let fx = calendar(|fs| fs.with_max_report_input(64 * 1024)).await;
    for i in 0..8 {
        let answer = fx
            .put(
                &format!("/cal/{i}.ics"),
                ICS,
                &event(&format!("u{i}"), 16 * 1024),
            )
            .await;
        assert_eq!(answer.status.as_u16(), 201);
    }
    // One object named many times, in several spellings, is read and
    // answered once.
    let mut hrefs = vec!["/cal/0.ics"; 5000];
    hrefs.extend(["/cal/%30.ics", "/cal/0.ics", "/nowhere", "/nowhere"]);
    let answer = fx
        .send("REPORT", "/cal/", &[], multiget(&hrefs).as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 207, "{}", answer.text());
    assert_eq!(responses(&answer), 2, "{}", answer.text());
    // More bytes of objects than a report reads.
    let all: Vec<String> = (0..8).map(|i| format!("/cal/{i}.ics")).collect();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let answer = fx
        .send("REPORT", "/cal/", &[], multiget(&all).as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 507);
    // A query is truncated, with a 507 response for the request URI.
    let query = r#"<?xml version="1.0"?><C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>"#;
    let answer = fx
        .send("REPORT", "/cal/", &[("depth", "1")], query.as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 207);
    let text = answer.text();
    assert!(text.contains("507") && responses(&answer) < 9, "{text}");
    let busy = r#"<?xml version="1.0"?><C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20060101T000000Z" end="20070101T000000Z"/></C:free-busy-query>"#;
    let answer = fx
        .send("REPORT", "/cal/", &[("depth", "1")], busy.as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 507);
}

#[tokio::test]
async fn multigets_stay_in_scope() {
    let fx = calendar(|fs| fs).await;
    fx.put("/cal/a.ics", ICS, &event("a", 0)).await;
    fx.send("MKCALENDAR", "/other/", &[], MKCALENDAR.as_bytes())
        .await;
    fx.put("/other/b.ics", ICS, &event("b", 0)).await;
    fx.mkcol("/plain/").await;
    // Only a calendar or one of its objects answers it.
    let body = multiget(&["/cal/a.ics"]);
    let answer = fx.send("REPORT", "/plain/", &[], body.as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 403);
    assert!(answer.text().contains("supported-report"));
    let answer = fx.send("REPORT", "/", &[], body.as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 403);
    // Resources outside the request URI are refused one by one.
    let body = multiget(&["/cal/a.ics", "/other/b.ics"]);
    let answer = fx.send("REPORT", "/cal/", &[], body.as_bytes()).await;
    let text = answer.text();
    assert_eq!(answer.status.as_u16(), 207);
    assert!(
        text.contains("BEGIN:VCALENDAR") && text.contains("403 Forbidden"),
        "{text}"
    );
    assert!(!text.contains("UID:b"), "{text}");
    let answer = fx.send("REPORT", "/cal/a.ics", &[], body.as_bytes()).await;
    let text = answer.text();
    assert!(text.contains("UID:a") && !text.contains("UID:b"), "{text}");
    // Objects advertise the reports (RFC 4791 §7).
    let propfind = r#"<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>"#;
    let answer = fx
        .send("PROPFIND", "/cal/", &[("depth", "1")], propfind.as_bytes())
        .await;
    let text = answer.text();
    assert_eq!(text.matches("calendar-multiget").count(), 2, "{text}");
}

#[tokio::test]
async fn properties_the_server_could_not_read_are_refused() {
    let fx = calendar(|fs| fs.with_max_xml_body(4 * 1024 * 1024)).await;
    let before = std::fs::read(fx.dir.0.join("cal").join(METADATA)).unwrap();
    // Each fits the type file alone, both do not.
    let big = "x".repeat(40 * 1024);
    let namespaces = |i: usize| {
        let mut value = String::new();
        for k in 0..700 {
            value.push_str(&format!(r#"<n{k}:a xmlns:n{k}="urn:x{i}:{k}"/>"#));
        }
        value
    };
    for values in [[big.clone(), big.clone()], [namespaces(0), namespaces(1)]] {
        let mut refused = 0;
        for (property, value) in ["D:displayname", "C:calendar-description"]
            .into_iter()
            .zip(&values)
        {
            let body = format!(
                r#"<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><{property}>{value}</{property}></D:prop></D:set></D:propertyupdate>"#
            );
            let answer = fx.send("PROPPATCH", "/cal/", &[], body.as_bytes()).await;
            assert_eq!(answer.status.as_u16(), 207);
            refused += usize::from(answer.text().contains("507"));
        }
        assert!(refused >= 1);
        let answer = fx.send("PROPFIND", "/cal/", &[("depth", "0")], b"").await;
        assert_eq!(answer.status.as_u16(), 207);
        let answer = fx.put("/cal/x.ics", ICS, &event("x", 0)).await;
        assert!(answer.status.is_success(), "{}", answer.status);
        fx.send("DELETE", "/cal/x.ics", &[], b"").await;
        // Back as it was for the next round.
        let body = r#"<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:remove><D:prop><C:calendar-description/></D:prop></D:remove><D:set><D:prop><D:displayname>W</D:displayname></D:prop></D:set></D:propertyupdate>"#;
        fx.send("PROPPATCH", "/cal/", &[], body.as_bytes()).await;
    }
    assert_eq!(
        std::fs::read(fx.dir.0.join("cal").join(METADATA)).unwrap(),
        before
    );
    // MKCALENDAR with such properties makes nothing.
    let body = format!(
        r#"<?xml version="1.0"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><D:displayname>{big}</D:displayname><C:calendar-description>{big}</C:calendar-description></D:prop></D:set></C:mkcalendar>"#
    );
    let answer = fx.send("MKCALENDAR", "/big/", &[], body.as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 207);
    assert!(answer.text().contains("507"));
    assert!(!fx.dir.0.join("big").exists());
}

#[tokio::test]
async fn listings_are_bounded() {
    let fx = calendar(|fs| fs.with_max_propfind_bytes(64 * 1024)).await;
    fx.mkcol("/home/").await;
    let description = "d".repeat(30 * 1024);
    for i in 0..3 {
        let body = format!(
            r#"<?xml version="1.0"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><C:calendar-description>{description}</C:calendar-description></D:prop></D:set></C:mkcalendar>"#
        );
        let path = format!("/home/c{i}/");
        let answer = fx.send("MKCALENDAR", &path, &[], body.as_bytes()).await;
        assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    }
    // 90 KiB of descriptions: past the limit, the listing is refused.
    let answer = fx.send("PROPFIND", "/home/", &[("depth", "1")], b"").await;
    assert_eq!(answer.status.as_u16(), 507);
    let named = r#"<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#;
    let answer = fx
        .send("PROPFIND", "/home/", &[("depth", "1")], named.as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 207);
    assert_eq!(responses(&answer), 4);
    let answer = fx
        .send("PROPFIND", "/home/c0/", &[("depth", "0")], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 207);
    assert!(answer.text().contains(&description));
    // A type file holds at most 64 KiB.
    let body = format!(
        r#"<?xml version="1.0"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><C:calendar-description>{}</C:calendar-description></D:prop></D:set></C:mkcalendar>"#,
        "d".repeat(65 * 1024)
    );
    let answer = fx
        .send("MKCALENDAR", "/home/big/", &[], body.as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 207);
    assert!(answer.text().contains("507"));
    assert!(!fx.dir.0.join("home/big").exists());
}

/// A lock granted while writes wait for a long one holds for them: each
/// write that answers after the `LOCK` did honours the lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locks_are_ordered_with_waiting_writes() {
    let fx = Arc::new(calendar(|fs| fs).await);
    // A copy of many files holds the writes up.
    let tree = fx.dir.0.join("tree");
    std::fs::create_dir(&tree).unwrap();
    for i in 0..2000 {
        std::fs::write(tree.join(format!("f{i}")), b"x").unwrap();
    }
    fx.put("/src.txt", "text/plain", "NEW").await;
    fx.put("/dst.txt", "text/plain", "OLD").await;
    fx.mkcol("/coll/").await;
    fx.put("/coll/x.txt", "text/plain", "OLD").await;
    let answered = Arc::new(AtomicUsize::new(0));
    let send = |method: &'static str, path: &'static str, headers: Vec<(&'static str, String)>| {
        let (fx, answered) = (fx.clone(), answered.clone());
        tokio::spawn(async move {
            let headers: Vec<(&str, &str)> =
                headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
            let body: &[u8] = match method {
                "LOCK" => br#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#,
                _ => b"",
            };
            let status = fx.send(method, path, &headers, body).await.status.as_u16();
            (status, answered.fetch_add(1, Ordering::SeqCst))
        })
    };
    let slow = send("COPY", "/tree/", vec![("destination", fx.url("/tree2/"))]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let destination = vec![("destination", fx.url("/dst.txt"))];
    let copy = send("COPY", "/src.txt", destination);
    let delete = send("DELETE", "/coll/", Vec::new());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let lock_file = send("LOCK", "/dst.txt", Vec::new());
    let lock_member = send("LOCK", "/coll/x.txt", Vec::new());
    assert_eq!(slow.await.unwrap().0, 201);
    let (copy, delete) = (copy.await.unwrap(), delete.await.unwrap());
    let (lock_file, lock_member) = (lock_file.await.unwrap(), lock_member.await.unwrap());
    let content = std::fs::read_to_string(fx.dir.0.join("dst.txt")).unwrap();
    if lock_file.0 == 200 && lock_file.1 < copy.1 {
        assert_eq!((copy.0, content.as_str()), (423, "OLD"));
    } else {
        assert_eq!((copy.0, content.as_str()), (204, "NEW"));
    }
    let kept = fx.dir.0.join("coll/x.txt").exists();
    if lock_member.0 == 200 && lock_member.1 < delete.1 {
        assert_eq!((delete.0, kept), (423, true));
    } else {
        assert_eq!((delete.0, kept), (204, false));
    }
}

#[tokio::test]
async fn a_listing_survives_a_broken_member() {
    let fx = calendar(|fs| fs).await;
    fx.send("MKCALENDAR", "/ok/", &[], MKCALENDAR.as_bytes())
        .await;
    std::fs::write(fx.dir.0.join("cal").join(METADATA), b"<not xml").unwrap();
    let answer = fx.send("PROPFIND", "/", &[("depth", "1")], b"").await;
    assert_eq!(answer.status.as_u16(), 207);
    let text = answer.text();
    assert!(text.contains("500 Internal Server Error"), "{text}");
    assert!(text.contains("/ok/</D:href><D:propstat>"), "{text}");
    // The collection itself is not taken for a plain one.
    let answer = fx.put("/cal/x.ics", "text/plain", "x").await;
    assert_eq!(answer.status.as_u16(), 500);
}

#[tokio::test]
async fn mkcalendar_details() {
    let fx = calendar(|fs| fs).await;
    let body = r#"<?xml version="1.0"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><D:displayname>first</D:displayname><C:calendar-description>d</C:calendar-description><D:displayname>really last</D:displayname></D:prop></D:set></C:mkcalendar>"#;
    let answer = fx.send("MKCALENDAR", "/twice/", &[], body.as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    // RFC 4791 §5.3.1.
    assert_eq!(answer.field("cache-control").as_deref(), Some("no-cache"));
    let stored = std::fs::read_to_string(fx.dir.0.join("twice").join(METADATA)).unwrap();
    assert_eq!(stored.matches("displayname>").count(), 2, "{stored}");
    assert!(stored.contains("really last"), "{stored}");
    let answer = fx.send("MKCALENDAR", "/twice/", &[], b"").await;
    assert_eq!(answer.field("cache-control").as_deref(), Some("no-cache"));
    // No temporary directory stays behind.
    let names: Vec<String> = std::fs::read_dir(&fx.dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(names.iter().all(|n| !n.starts_with(".~")), "{names:?}");
    // A UID longer than the index holds is refused.
    let answer = fx
        .put("/cal/long.ics", ICS, &event(&"U".repeat(5000), 0))
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    assert!(answer.text().contains("valid-calendar-object-resource"));
}

/// Writes into a plain collection, and `UID`s of a calendar, raced with a
/// `MOVE` or `COPY` of a calendar onto them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_race_with_calendar_moves() {
    let fx = Arc::new(calendar(|fs| fs).await);
    fx.put("/cal/a.ics", ICS, &event("A", 0)).await;
    let root = fx.dir.0.clone();
    let (mut unchecked, mut duplicates, mut nested) = (0, 0, 0);
    for _ in 0..120 {
        fx.send("DELETE", "/p/", &[], b"").await;
        fx.mkcol("/p/").await;
        fx.send("DELETE", "/c/", &[], b"").await;
        let copy = [("destination", fx.url("/c/")), ("depth", "infinity".into())];
        let copy: Vec<(&str, &str)> = copy.iter().map(|(n, v)| (*n, v.as_str())).collect();
        fx.send("COPY", "/cal/", &copy, b"").await;
        let (a, b) = (fx.clone(), fx.clone());
        let put = tokio::spawn(async move { a.put("/p/evil.ics", "text/plain", "NOT ICS").await });
        let moved = tokio::spawn(async move {
            let to = b.url("/p/");
            b.send(
                "MOVE",
                "/c/",
                &[("destination", &to), ("overwrite", "T")],
                b"",
            )
            .await
        });
        let _ = (put.await.unwrap(), moved.await.unwrap());
        if root.join("p").join(METADATA).exists() && root.join("p/evil.ics").exists() {
            unchecked += 1;
        }

        fx.send("DELETE", "/e/", &[], b"").await;
        fx.send("MKCALENDAR", "/e/", &[], MKCALENDAR.as_bytes())
            .await;
        let (a, b) = (fx.clone(), fx.clone());
        let put = tokio::spawn(async move { a.put("/e/x.ics", ICS, &event("A", 0)).await });
        let copied = tokio::spawn(async move {
            let to = b.url("/e/");
            b.send(
                "COPY",
                "/cal/",
                &[("destination", &to), ("overwrite", "T")],
                b"",
            )
            .await
        });
        let _ = (put.await.unwrap(), copied.await.unwrap());
        if root.join("e/x.ics").exists() && root.join("e/a.ics").exists() {
            duplicates += 1;
        }

        fx.send("DELETE", "/q/", &[], b"").await;
        fx.mkcol("/q/").await;
        fx.send("DELETE", "/d/", &[], b"").await;
        fx.send("MKCALENDAR", "/d/", &[], b"").await;
        let (a, b) = (fx.clone(), fx.clone());
        let made = tokio::spawn(async move { a.send("MKCALENDAR", "/q/inner/", &[], b"").await });
        let moved = tokio::spawn(async move {
            let to = b.url("/q/");
            b.send(
                "MOVE",
                "/d/",
                &[("destination", &to), ("overwrite", "T")],
                b"",
            )
            .await
        });
        let _ = (made.await.unwrap(), moved.await.unwrap());
        if root.join("q").join(METADATA).exists() && root.join("q/inner").join(METADATA).exists() {
            nested += 1;
        }
    }
    assert_eq!((unchecked, duplicates, nested), (0, 0, 0));
}

#[tokio::test]
async fn address_book_multigets_are_bounded() {
    let fx = start(|fs| fs.with_carddav().with_max_report_input(4 * 1024)).await;
    let body = r#"<?xml version="1.0"?><D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:set><D:prop><D:resourcetype><D:collection/><C:addressbook/></D:resourcetype></D:prop></D:set></D:mkcol>"#;
    let answer = fx.send("MKCOL", "/book/", &[], body.as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    let note = "n".repeat(1500);
    for i in 0..4 {
        let card = format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c{i}\r\nFN:C\r\nN:C;;;;\r\nNOTE:{note}\r\nEND:VCARD\r\n"
        );
        let answer = fx.put(&format!("/book/{i}.vcf"), "text/vcard", &card).await;
        assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    }
    let multiget = |hrefs: &[&str]| {
        let mut body = String::from(
            r#"<?xml version="1.0"?><C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/><C:address-data/></D:prop>"#,
        );
        for href in hrefs {
            body.push_str(&format!("<D:href>{href}</D:href>"));
        }
        body.push_str("</C:addressbook-multiget>");
        body
    };
    let answer = fx
        .send(
            "REPORT",
            "/book/",
            &[],
            multiget(&["/book/0.vcf"; 3000]).as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 207);
    assert_eq!(responses(&answer), 1);
    let all = ["/book/0.vcf", "/book/1.vcf", "/book/2.vcf", "/book/3.vcf"];
    let answer = fx
        .send("REPORT", "/book/", &[], multiget(&all).as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 507);
    let answer = fx.send("REPORT", "/", &[], multiget(&all).as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 403);
}
