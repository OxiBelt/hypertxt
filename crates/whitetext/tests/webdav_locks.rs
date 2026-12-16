//! Locks of the WebDAV file system server (RFC 4918 class 2), driven by
//! the WebDAV client.

#![cfg(all(feature = "h1", feature = "webdav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::{
    ComplianceClass, Condition, DavClient, DavError, Depth, FileSystem, IfHeader, LockInfo,
    LockScope, PropFind, Resource, Timeout, Transfer, condition,
};
use whitetext::{Body, Method, Request, RequestHead, StatusCode, Uri};

/// A directory that is removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "whitetext-webdav-locks-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    dav: DavClient,
    client: Client,
    base: String,
    dir: Scratch,
}

async fn start_with(configure: impl FnOnce(FileSystem) -> FileSystem) -> Fixture {
    let dir = Scratch::new();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(configure(FileSystem::new(&dir.0))));
    let client = Client::new();
    Fixture {
        dav: DavClient::new(client.clone()),
        client,
        base: format!("http://{addr}"),
        dir,
    }
}

async fn start() -> Fixture {
    start_with(|fs| fs).await
}

impl Fixture {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// `PUT` with an optional `If` field.
    async fn put(&self, path: &str, condition: Option<&IfHeader>) -> StatusCode {
        let uri = Uri::from_bytes(self.url(path).as_bytes()).unwrap();
        let mut head = RequestHead::from_uri(Method::PUT, uri);
        if let Some(condition) = condition {
            let value = whitetext::HeaderValue::from_vec(condition.to_string().into_bytes());
            head.headers
                .insert(whitetext::HeaderName::IF, value.unwrap());
        }
        let request = Request::new(head, Body::full(&b"data"[..]));
        self.client.request(request).await.unwrap().status()
    }

    /// Sends `method` with `fields` and no body; returns the status.
    async fn send(&self, method: Method, path: &str, fields: &[(&str, &str)]) -> u16 {
        let uri = Uri::from_bytes(self.url(path).as_bytes()).unwrap();
        let mut head = RequestHead::from_uri(method, uri);
        for (name, value) in fields {
            head.headers.insert(
                whitetext::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                whitetext::HeaderValue::from_vec(value.as_bytes().to_vec()).unwrap(),
            );
        }
        let request = Request::new(head, Body::empty());
        self.client
            .request(request)
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    async fn lock(&self, path: &str, scope: LockScope, depth: Depth) -> Result<String, DavError> {
        let info = LockInfo { scope, owner: None };
        let granted = self
            .dav
            .lock(&self.url(path), &info, depth, &[Timeout::Infinite], None)
            .await?;
        Ok(granted.token)
    }
}

fn submit(token: &str) -> IfHeader {
    DavClient::lock_if(token).unwrap()
}

/// The status code and conditions of an error.
fn refused(error: DavError) -> (u16, Vec<Condition>) {
    match error {
        DavError::Status { status, conditions } => (status.as_u16(), conditions),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn exclusive_locks_need_their_token() {
    let fx = start().await;
    assert_eq!(fx.put("/f", None).await, StatusCode::CREATED);
    let classes = fx.dav.options(&fx.url("/f")).await.unwrap();
    assert!(classes.contains(&ComplianceClass::TWO));

    let token = fx
        .lock("/f", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap();
    assert!(token.starts_with("urn:uuid:"));
    assert_eq!(fx.put("/f", None).await, StatusCode::LOCKED);
    assert_eq!(
        fx.put("/f", Some(&submit(&token))).await,
        StatusCode::NO_CONTENT
    );
    // A stale token fails the `If` field itself.
    let stale = submit("urn:uuid:00000000-0000-4000-8000-000000000000");
    assert_eq!(
        fx.put("/f", Some(&stale)).await,
        StatusCode::PRECONDITION_FAILED
    );

    // The lock is in `DAV:lockdiscovery`.
    let answer = fx
        .dav
        .propfind(
            &fx.url("/f"),
            Depth::Zero,
            &PropFind::AllProp {
                include: Vec::new(),
            },
        )
        .await
        .unwrap();
    let resource = Resource::from_response(&answer.responses[0]).unwrap();
    let discovery = resource
        .property(&whitetext::webdav::property::LOCKDISCOVERY)
        .unwrap();
    let discovery = whitetext::webdav::LockDiscovery::from_element(discovery).unwrap();
    assert_eq!(discovery.0.len(), 1);
    assert_eq!(discovery.0[0].token.as_deref(), Some(token.as_str()));
    assert_eq!(discovery.0[0].root.as_deref(), Some("/f"));
    assert!(
        resource
            .property(&whitetext::webdav::property::SUPPORTEDLOCK)
            .is_some()
    );

    // A conflicting lock names the lock's root.
    let error = fx
        .lock("/f", LockScope::Shared, Depth::Zero)
        .await
        .unwrap_err();
    let (code, conditions) = refused(error);
    assert_eq!(code, 423);
    assert_eq!(conditions[0].name, condition::NO_CONFLICTING_LOCK);
    assert_eq!(conditions[0].hrefs, ["/f"]);

    // A refresh grants at most the server's longest timeout.
    let discovery = fx
        .dav
        .refresh_lock(&fx.url("/f"), &token, &[Timeout::Infinite])
        .await
        .unwrap();
    assert_eq!(discovery.0[0].timeout, Some(Timeout::Seconds(3600)));
    let error = fx
        .dav
        .refresh_lock(&fx.url("/f"), "urn:uuid:x", &[])
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 412);

    // UNLOCK needs a token of a lock on the target.
    let error = fx
        .dav
        .unlock(&fx.url("/f"), "urn:uuid:x")
        .await
        .unwrap_err();
    let (code, conditions) = refused(error);
    assert_eq!(code, 409);
    assert_eq!(
        conditions[0].name,
        condition::LOCK_TOKEN_MATCHES_REQUEST_URI
    );
    fx.dav.unlock(&fx.url("/f"), &token).await.unwrap();
    assert_eq!(fx.put("/f", None).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn shared_locks_and_unmapped_paths() {
    let fx = start().await;
    let one = fx
        .lock("/new", LockScope::Shared, Depth::Zero)
        .await
        .unwrap();
    // The lock created an empty file.
    assert_eq!(std::fs::read(fx.dir.0.join("new")).unwrap(), b"");
    let two = fx
        .lock("/new", LockScope::Shared, Depth::Zero)
        .await
        .unwrap();
    assert_ne!(one, two);
    let error = fx
        .lock("/new", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 423);
    // One of the shared locks' tokens is enough.
    assert_eq!(
        fx.put("/new", Some(&submit(&two))).await,
        StatusCode::NO_CONTENT
    );
    // A path whose parent is missing.
    let error = fx
        .lock("/no/x", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 409);
}

#[tokio::test]
async fn depth_infinity_covers_members() {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/c/"), None).await.unwrap();
    assert_eq!(fx.put("/c/a", None).await, StatusCode::CREATED);
    let token = fx
        .lock("/c/", LockScope::Exclusive, Depth::Infinity)
        .await
        .unwrap();
    let lock = submit(&token);

    // New members change the locked collection.
    assert_eq!(fx.put("/c/b", None).await, StatusCode::LOCKED);
    assert_eq!(fx.put("/c/b", Some(&lock)).await, StatusCode::CREATED);
    let error = fx.dav.delete(&fx.url("/c/a"), None).await.unwrap_err();
    let (code, conditions) = refused(error);
    assert_eq!(code, 423);
    assert_eq!(conditions[0].name, condition::LOCK_TOKEN_SUBMITTED);
    assert_eq!(conditions[0].hrefs, ["/c/"]);

    // Out of the collection: the source needs the token, the
    // destination does not.
    let error = fx
        .dav
        .move_to(&fx.url("/c/a"), &fx.url("/a"), false, None)
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 423);
    let copied = fx
        .dav
        .copy(&fx.url("/c/a"), &fx.url("/a"), Depth::Infinity, false, None)
        .await
        .unwrap();
    assert_eq!(copied, Transfer::Created);
    // Into it, the destination needs it.
    let error = fx
        .dav
        .copy(&fx.url("/a"), &fx.url("/c/z"), Depth::Infinity, false, None)
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 423);
    // An untagged list is about the source, which the lock does not
    // cover; a tagged one names the destination.
    let error = fx
        .dav
        .move_to(&fx.url("/a"), &fx.url("/c/z"), false, Some(&lock))
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 412);
    let tagged = format!("<{}> (<{token}>)", fx.url("/c/z"));
    let tagged = IfHeader::parse(tagged.as_bytes()).unwrap();
    fx.dav
        .move_to(&fx.url("/a"), &fx.url("/c/z"), false, Some(&tagged))
        .await
        .unwrap();

    // Deleting the collection drops its lock.
    fx.dav.delete(&fx.url("/c/"), Some(&lock)).await.unwrap();
    fx.dav.mkcol(&fx.url("/c/"), None).await.unwrap();
    assert_eq!(fx.put("/c/a", None).await, StatusCode::CREATED);
}

#[tokio::test]
async fn limits_and_expiry() {
    let fx = start_with(|fs| {
        fs.with_max_locks(1)
            .with_max_lock_timeout(Duration::from_secs(1))
    })
    .await;
    fx.put("/f", None).await;
    fx.put("/g", None).await;
    fx.lock("/f", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap();
    let error = fx
        .lock("/g", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 503);
    assert_eq!(fx.put("/f", None).await, StatusCode::LOCKED);
    // The lock clock counts whole seconds.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(fx.put("/f", None).await, StatusCode::NO_CONTENT);
    fx.lock("/g", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap();
}

#[tokio::test]
async fn requests_the_rules_refuse() {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/c/"), None).await.unwrap();
    fx.put("/c/f", None).await;
    let token = fx
        .lock("/c/", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap();
    // The root of a collection's lock ends with `/`.
    let answer = fx
        .dav
        .propfind(
            &fx.url("/c/"),
            Depth::Zero,
            &PropFind::AllProp {
                include: Vec::new(),
            },
        )
        .await
        .unwrap();
    let resource = Resource::from_response(&answer.responses[0]).unwrap();
    let discovery = resource
        .property(&whitetext::webdav::property::LOCKDISCOVERY)
        .unwrap();
    let discovery = whitetext::webdav::LockDiscovery::from_element(discovery).unwrap();
    assert_eq!(discovery.0[0].root.as_deref(), Some("/c/"));

    // A depth 0 lock protects the membership and the properties of the
    // collection, not its members' content.
    assert_eq!(fx.send(Method::MKCOL, "/c/d/", &[]).await, 423);
    let name = whitetext::webdav::xml::Name::new("urn:x", "p");
    let set = [whitetext::webdav::PropPatch::Set(
        whitetext::webdav::xml::Element::new(name).with_text("1"),
    )];
    let error = fx
        .dav
        .proppatch(&fx.url("/c/"), &set, None)
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 423);
    assert_eq!(fx.put("/c/f", None).await, StatusCode::NO_CONTENT);

    // A refresh needs `If`, and a lock on the target.
    assert_eq!(fx.send(Method::LOCK, "/c/", &[]).await, 400);
    let submitted = format!("(<{token}>)");
    assert_eq!(
        fx.send(Method::LOCK, "/none", &[("if", &submitted)]).await,
        412
    );
    assert_eq!(
        fx.send(Method::LOCK, "/c/", &[("if", &submitted)]).await,
        200
    );
    // Depth 1 locks do not exist; a `Lock-Token` must be a Coded-URL.
    let info = LockInfo {
        scope: LockScope::Shared,
        owner: None,
    };
    let uri = Uri::from_bytes(fx.url("/c/f").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::LOCK, uri);
    head.headers.insert(
        whitetext::HeaderName::DEPTH,
        whitetext::HeaderValue::from_static("1"),
    );
    let body = info.to_element().to_document().unwrap();
    let response = fx
        .client
        .request(Request::new(head, Body::full(body)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        fx.send(Method::UNLOCK, "/c/", &[("lock-token", &token)])
            .await,
        400
    );
    assert_eq!(fx.send(Method::UNLOCK, "/c/", &[]).await, 400);
}

#[tokio::test]
async fn replaced_destinations_lose_their_locks() {
    let fx = start().await;
    fx.put("/a", None).await;
    fx.put("/b", None).await;
    let token = fx
        .lock("/b", LockScope::Exclusive, Depth::Zero)
        .await
        .unwrap();
    let tagged = format!("<{}> (<{token}>)", fx.url("/b"));
    let tagged = IfHeader::parse(tagged.as_bytes()).unwrap();
    let error = fx
        .dav
        .copy(&fx.url("/a"), &fx.url("/b"), Depth::Infinity, true, None)
        .await
        .unwrap_err();
    assert_eq!(refused(error).0, 423);
    let copied = fx
        .dav
        .copy(
            &fx.url("/a"),
            &fx.url("/b"),
            Depth::Infinity,
            true,
            Some(&tagged),
        )
        .await
        .unwrap();
    assert_eq!(copied, Transfer::Replaced);
    // The new `/b` is not locked.
    assert_eq!(fx.put("/b", None).await, StatusCode::NO_CONTENT);
    let error = fx.dav.unlock(&fx.url("/b"), &token).await.unwrap_err();
    assert_eq!(refused(error).0, 409);
}
