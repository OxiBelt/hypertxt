//! The WebDAV client against a scripted server: the requests it sends and
//! how it reads the answers.

#![cfg(all(feature = "h1", feature = "webdav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::xml::{Limits, Name};
use whitetext::webdav::{
    Bind, ComplianceClass, DavClient, DavError, Depth, LockInfo, LockScope, PropFind, PropPatch,
    Timeout, Transfer, parse_unbind,
};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode,
};

const TOKEN: &str = "urn:uuid:e71d4fae-5dec-22d6-fea5-00a0c91e6be4";

/// A request as the server saw it.
#[derive(Debug)]
struct Seen {
    method: Method,
    path: String,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A canned answer: status, fields and body.
type Answer = (u16, Vec<(&'static str, String)>, String);

/// Canned answers, given in order, and the requests seen.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<Answer>>,
    seen: Mutex<Vec<Seen>>,
}

impl Script {
    fn answer(&self, status: u16, fields: &[(&'static str, &str)], body: &str) {
        let fields = fields.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
        self.answers
            .lock()
            .unwrap()
            .push_back((status, fields, body.to_owned()));
    }

    fn last(&self) -> Seen {
        self.seen.lock().unwrap().pop().unwrap()
    }
}

async fn start() -> (DavClient, Arc<Script>, String) {
    let script = Arc::new(Script::default());
    let shared = script.clone();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let script = shared.clone();
        async move {
            let (head, body) = request.into_parts();
            let body = body.collect().await.unwrap();
            script.seen.lock().unwrap().push(Seen {
                method: head.method.clone(),
                path: head.path.unwrap().as_str().to_owned(),
                fields: head
                    .headers
                    .iter()
                    .map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap().to_owned()))
                    .collect(),
                body,
            });
            let (status, fields, body) = script.answers.lock().unwrap().pop_front().unwrap();
            let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
            for (name, value) in fields {
                head.headers.append(
                    HeaderName::from_static(name),
                    HeaderValue::from_vec(value.into_bytes()).unwrap(),
                );
            }
            Response::new(head, Body::full(body))
        }
    }));
    (DavClient::new(Client::new()), script, base)
}

const MULTISTATUS: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/docs/</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/docs/a.txt</D:href>
    <D:propstat>
      <D:prop><D:getcontentlength>12</D:getcontentlength><D:resourcetype/></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

const LOCK_RESPONSE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>
  <D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>
  <D:depth>infinity</D:depth><D:timeout>Second-604800</D:timeout>
  <D:locktoken><D:href>urn:uuid:e71d4fae-5dec-22d6-fea5-00a0c91e6be4</D:href></D:locktoken>
  <D:lockroot><D:href>http://example.com/docs/</D:href></D:lockroot>
</D:activelock></D:lockdiscovery></D:prop>"#;

#[tokio::test]
async fn options_reads_compliance_classes() {
    let (dav, script, base) = start().await;
    script.answer(
        200,
        &[("dav", "1, 2"), ("dav", "<http://example.com/ext>, bind")],
        "",
    );
    let classes = dav.options(&format!("{base}/")).await.unwrap();
    assert_eq!(
        classes,
        [
            ComplianceClass::ONE,
            ComplianceClass::TWO,
            ComplianceClass::CodedUrl("http://example.com/ext".into()),
            ComplianceClass::BIND,
        ]
    );
    assert_eq!(script.last().method, Method::OPTIONS);
}

#[tokio::test]
async fn propfind_sends_depth_and_body() {
    let (dav, script, base) = start().await;
    script.answer(207, &[("content-type", "application/xml")], MULTISTATUS);
    let resources = dav
        .resources(&format!("{base}/docs/"), Depth::One)
        .await
        .unwrap();
    assert_eq!(resources.len(), 2);
    assert!(resources[0].is_collection);
    assert_eq!(resources[1].content_length, Some(12));
    let seen = script.last();
    assert_eq!(seen.method, Method::PROPFIND);
    assert_eq!(seen.path, "/docs/");
    assert_eq!(seen.field("depth"), Some("1"));
    assert_eq!(
        seen.field("content-type"),
        Some("application/xml; charset=\"utf-8\"")
    );
    let request = PropFind::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(request, whitetext::webdav::Resource::propfind());

    // Anything but 207 is an error.
    script.answer(404, &[], "not found");
    let error = dav
        .propfind(&format!("{base}/x"), Depth::Zero, &PropFind::PropName)
        .await
        .unwrap_err();
    assert!(matches!(error, DavError::Status { status, .. } if status.as_u16() == 404));
}

#[tokio::test]
async fn proppatch_sends_if_and_instructions() {
    let (dav, script, base) = start().await;
    script.answer(207, &[], MULTISTATUS);
    let name = Name::new("http://ns.example.com/", "author");
    let instructions = [PropPatch::Remove(name.clone())];
    let condition = DavClient::lock_if(TOKEN).unwrap();
    dav.proppatch(&format!("{base}/a"), &instructions, Some(&condition))
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::PROPPATCH);
    assert_eq!(seen.field("if"), Some(format!("(<{TOKEN}>)").as_str()));
    let sent = PropPatch::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, instructions);
}

#[tokio::test]
async fn errors_carry_conditions() {
    let (dav, script, base) = start().await;
    script.answer(201, &[], "");
    dav.mkcol(&format!("{base}/new/"), None).await.unwrap();
    assert_eq!(script.last().method, Method::MKCOL);

    let body = r#"<D:error xmlns:D="DAV:"><D:lock-token-submitted><D:href>/locked/</D:href></D:lock-token-submitted></D:error>"#;
    script.answer(423, &[("content-type", "application/xml")], body);
    let error = dav
        .mkcol(&format!("{base}/locked/x/"), None)
        .await
        .unwrap_err();
    let DavError::Status { status, conditions } = error else {
        panic!("{error:?}");
    };
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(conditions.len(), 1);
    assert_eq!(conditions[0].name, Name::dav("lock-token-submitted"));
    assert_eq!(conditions[0].hrefs, ["/locked/"]);

    // An error body that is not XML has no conditions.
    script.answer(403, &[], "<html>no</html>");
    let error = dav.delete(&format!("{base}/a"), None).await.unwrap_err();
    assert!(matches!(error, DavError::Status { conditions, .. } if conditions.is_empty()));

    // 207 to DELETE lists the members that failed.
    let partial = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/c/locked</D:href><D:status>HTTP/1.1 423 Locked</D:status></D:response></D:multistatus>"#;
    script.answer(207, &[], partial);
    let error = dav.delete(&format!("{base}/c/"), None).await.unwrap_err();
    let DavError::Partial(answer) = error else {
        panic!("{error:?}");
    };
    assert_eq!(answer.responses[0].hrefs, ["/c/locked"]);
}

#[tokio::test]
async fn copy_and_move_send_destination() {
    let (dav, script, base) = start().await;
    let destination = format!("{base}/b");
    script.answer(201, &[], "");
    let outcome = dav
        .copy(&format!("{base}/a"), &destination, Depth::Zero, false, None)
        .await
        .unwrap();
    assert_eq!(outcome, Transfer::Created);
    let seen = script.last();
    assert_eq!(seen.method, Method::COPY);
    assert_eq!(seen.field("destination"), Some(destination.as_str()));
    assert_eq!(seen.field("overwrite"), Some("F"));
    assert_eq!(seen.field("depth"), Some("0"));

    script.answer(204, &[], "");
    let outcome = dav
        .move_to(&format!("{base}/a"), &destination, true, None)
        .await
        .unwrap();
    assert_eq!(outcome, Transfer::Replaced);
    let seen = script.last();
    assert_eq!(seen.method, Method::MOVE);
    assert_eq!(seen.field("overwrite"), Some("T"));
    assert_eq!(seen.field("depth"), None);

    for bad in ["relative", "http://h/a#f", "/a/../b"] {
        let error = dav
            .copy(&format!("{base}/a"), bad, Depth::Infinity, true, None)
            .await
            .unwrap_err();
        assert!(matches!(error, DavError::Invalid("destination")), "{bad}");
    }
    let error = dav
        .copy(&format!("{base}/a"), &destination, Depth::One, true, None)
        .await
        .unwrap_err();
    assert!(matches!(error, DavError::Invalid(_)));
}

#[tokio::test]
async fn locks() {
    let (dav, script, base) = start().await;
    let info = LockInfo {
        scope: LockScope::Exclusive,
        owner: None,
    };
    let token_field = format!("<{TOKEN}>");
    script.answer(201, &[("lock-token", &token_field)], LOCK_RESPONSE);
    let granted = dav
        .lock(
            &format!("{base}/docs/"),
            &info,
            Depth::Infinity,
            &[Timeout::Infinite, Timeout::Seconds(4_100_000_000)],
            None,
        )
        .await
        .unwrap();
    assert_eq!(granted.token, TOKEN);
    assert!(granted.created);
    assert_eq!(granted.discovery.0.len(), 1);
    let seen = script.last();
    assert_eq!(seen.method, Method::LOCK);
    assert_eq!(seen.field("depth"), Some("infinity"));
    assert_eq!(seen.field("timeout"), Some("Infinite, Second-4100000000"));
    assert_eq!(LockInfo::parse(&seen.body, &Limits::DEFAULT).unwrap(), info);

    // A refresh has no body and submits the token.
    script.answer(200, &[], LOCK_RESPONSE);
    dav.refresh_lock(&format!("{base}/docs/"), TOKEN, &[Timeout::Seconds(60)])
        .await
        .unwrap();
    let seen = script.last();
    assert!(seen.body.is_empty());
    assert_eq!(seen.field("if"), Some(format!("(<{TOKEN}>)").as_str()));
    assert_eq!(seen.field("timeout"), Some("Second-60"));

    script.answer(204, &[], "");
    dav.unlock(&format!("{base}/docs/"), TOKEN).await.unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::UNLOCK);
    assert_eq!(seen.field("lock-token"), Some(token_field.as_str()));

    // A grant without a Lock-Token field is refused.
    script.answer(200, &[], LOCK_RESPONSE);
    let error = dav
        .lock(&format!("{base}/x"), &info, Depth::Zero, &[], None)
        .await
        .unwrap_err();
    assert!(matches!(error, DavError::Invalid("Lock-Token field")));
    assert!(matches!(
        dav.unlock(&format!("{base}/x"), "not a uri").await,
        Err(DavError::Invalid(_))
    ));
}

#[tokio::test]
async fn bindings() {
    let (dav, script, base) = start().await;
    let bind = Bind {
        segment: "b".into(),
        href: "http://example.com/a".into(),
    };
    script.answer(201, &[], "");
    let outcome = dav.bind(&format!("{base}/c/"), &bind, false, None).await;
    assert_eq!(outcome.unwrap(), Transfer::Created);
    let seen = script.last();
    assert_eq!(seen.method, Method::BIND);
    assert_eq!(seen.field("overwrite"), Some("F"));
    assert_eq!(
        Bind::parse_bind(&seen.body, &Limits::DEFAULT).unwrap(),
        bind
    );

    script.answer(200, &[], "");
    let outcome = dav.rebind(&format!("{base}/c/"), &bind, true, None).await;
    assert_eq!(outcome.unwrap(), Transfer::Replaced);
    assert_eq!(
        Bind::parse_rebind(&script.last().body, &Limits::DEFAULT).unwrap(),
        bind
    );

    script.answer(200, &[], "");
    dav.unbind(&format!("{base}/c/"), "b", None).await.unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::UNBIND);
    assert_eq!(parse_unbind(&seen.body, &Limits::DEFAULT).unwrap(), "b");

    // Segments are checked before anything is sent.
    let bad = Bind {
        segment: "../x".into(),
        href: "http://example.com/a".into(),
    };
    let error = dav.bind(&format!("{base}/c/"), &bad, false, None).await;
    assert!(matches!(error, Err(DavError::Invalid("segment"))));
    for segment in ["../x/y", "a/b", "", ".."] {
        let error = dav.unbind(&format!("{base}/c/"), segment, None).await;
        assert!(
            matches!(error, Err(DavError::Invalid("segment"))),
            "{segment}"
        );
    }
    assert!(script.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn lock_tokens_cannot_change_the_if_field() {
    for bad in ["urn:a>) (Not <urn:b", "relative", "urn:a b", ""] {
        assert!(DavClient::lock_if(bad).is_err(), "{bad}");
    }
    let condition = DavClient::lock_if(TOKEN).unwrap();
    assert_eq!(condition.to_string(), format!("(<{TOKEN}>)"));
}

#[tokio::test]
async fn failed_proppatch_is_an_error() {
    let (dav, script, base) = start().await;
    let failed = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/a</D:href>
      <D:propstat><D:prop><D:getetag/></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>
      </D:response></D:multistatus>"#;
    script.answer(207, &[], failed);
    let name = Name::new("http://ns.example.com/", "author");
    let error = dav
        .proppatch(&format!("{base}/a"), &[PropPatch::Remove(name)], None)
        .await
        .unwrap_err();
    assert!(matches!(error, DavError::Partial(answer) if answer.responses.len() == 1));
}

#[tokio::test]
async fn large_error_bodies_keep_the_status() {
    let (dav, script, base) = start().await;
    let dav = dav.with_max_body(64);
    script.answer(404, &[], &"x".repeat(1000));
    let error = dav.delete(&format!("{base}/a"), None).await.unwrap_err();
    assert!(matches!(error, DavError::Status { status, .. } if status.as_u16() == 404));
}

#[tokio::test]
async fn destinations_are_sent_without_whitespace() {
    let (dav, script, base) = start().await;
    script.answer(201, &[], "");
    let destination = format!(" {base}/b\t");
    dav.move_to(&format!("{base}/a"), &destination, false, None)
        .await
        .unwrap();
    assert_eq!(
        script.last().field("destination"),
        Some(format!("{base}/b").as_str())
    );
}

#[tokio::test]
async fn bodies_are_limited() {
    let (dav, script, base) = start().await;
    let dav = dav.with_max_body(64);
    script.answer(207, &[], MULTISTATUS);
    let error = dav
        .propfind(&format!("{base}/docs/"), Depth::One, &PropFind::PropName)
        .await
        .unwrap_err();
    let DavError::Http(error) = error else {
        panic!("{error:?}");
    };
    assert!(matches!(error.kind(), ErrorKind::BodyTooLarge));
}
