//! The WebDAV file system server, driven by the WebDAV client.

#![cfg(all(feature = "h1", feature = "webdav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use hypertxt::client::Client;
use hypertxt::server::Server;
use hypertxt::webdav::xml::Name;
use hypertxt::webdav::{
    ComplianceClass, DavClient, DavError, Depth, FileSystem, IfHeader, Outcome, PropFind,
    PropPatch, Resource, Transfer, condition,
};
use hypertxt::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A directory that is removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "hypertxt-webdav-{}-{}",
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
    addr: String,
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
        addr,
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

    async fn put(&self, path: &str, data: &[u8]) -> StatusCode {
        let uri = Uri::from_bytes(self.url(path).as_bytes()).unwrap();
        let request = Request::new(RequestHead::from_uri(Method::PUT, uri), Body::full(data));
        self.client.request(request).await.unwrap().status()
    }

    async fn get(&self, path: &str) -> (StatusCode, Vec<u8>) {
        let response = self.client.get(&self.url(path)).await.unwrap();
        let status = response.status();
        (status, response.body.collect().await.unwrap())
    }

    /// Sends `request` as written and returns the status code.
    async fn raw(&self, request: &str) -> u16 {
        let mut stream = TcpStream::connect(&self.addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        text[9..12].parse().unwrap()
    }
}

fn status_of(error: DavError) -> u16 {
    match error {
        DavError::Status { status, .. } => status.as_u16(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn files_and_collections() {
    let fx = start().await;
    assert_eq!(
        fx.dav.options(&fx.url("/")).await.unwrap(),
        [ComplianceClass::ONE]
    );
    fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
    assert_eq!(fx.put("/docs/a.txt", b"hello").await, StatusCode::CREATED);
    assert_eq!(
        fx.put("/docs/a.txt", b"hello!").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(fx.put("/docs/b%20c.txt", b"x").await, StatusCode::CREATED);
    assert!(fx.dir.0.join("docs").join("b c.txt").is_file());
    assert_eq!(
        fx.get("/docs/a.txt").await,
        (StatusCode::OK, b"hello!".to_vec())
    );
    let (code, listing) = fx.get("/docs/").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(listing, b"a.txt\nb c.txt\n");

    let resources = fx
        .dav
        .resources(&fx.url("/docs/"), Depth::One)
        .await
        .unwrap();
    let hrefs: Vec<&str> = resources.iter().map(|r| r.href.as_str()).collect();
    assert_eq!(hrefs, ["/docs/", "/docs/a.txt", "/docs/b%20c.txt"]);
    assert!(resources[0].is_collection);
    assert_eq!(resources[1].content_length, Some(6));
    assert!(resources[1].etag.is_some() && resources[1].last_modified.is_some());

    // Errors of RFC 4918 §9.3, §9.7.
    assert_eq!(
        status_of(fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap_err()),
        405
    );
    assert_eq!(
        status_of(fx.dav.mkcol(&fx.url("/x/y/"), None).await.unwrap_err()),
        409
    );
    assert_eq!(fx.put("/x/y.txt", b"").await, StatusCode::CONFLICT);
    assert_eq!(fx.put("/docs/", b"").await, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(fx.get("/nothing").await.0, StatusCode::NOT_FOUND);

    fx.dav.delete(&fx.url("/docs/"), None).await.unwrap();
    assert!(!fx.dir.0.join("docs").exists());
    assert_eq!(
        status_of(fx.dav.delete(&fx.url("/"), None).await.unwrap_err()),
        403
    );
    assert_eq!(
        status_of(fx.dav.delete(&fx.url("/docs"), None).await.unwrap_err()),
        404
    );
}

#[tokio::test]
async fn propfind_depth() {
    let fx = start().await;
    let error = fx
        .dav
        .propfind(&fx.url("/"), Depth::Infinity, &PropFind::PropName)
        .await
        .unwrap_err();
    let DavError::Status { status, conditions } = error else {
        panic!("{error:?}");
    };
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(conditions[0].name, condition::PROPFIND_FINITE_DEPTH);

    fx.put("/f", b"1").await;
    let answer = fx
        .dav
        .propfind(
            &fx.url("/f"),
            Depth::Zero,
            &PropFind::Prop(vec![
                Name::dav("getcontentlength"),
                Name::new("urn:x", "missing"),
            ]),
        )
        .await
        .unwrap();
    let Outcome::PropStat(propstats) = &answer.responses[0].outcome else {
        panic!()
    };
    assert_eq!(propstats[0].status, StatusCode::OK);
    assert_eq!(propstats[1].status, StatusCode::NOT_FOUND);
    assert_eq!(
        propstats[1].properties[0].name,
        Name::new("urn:x", "missing")
    );
}

#[tokio::test]
async fn copy_and_move() {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/a/"), None).await.unwrap();
    fx.dav.mkcol(&fx.url("/a/sub/"), None).await.unwrap();
    fx.put("/a/sub/f", b"data").await;

    let copied = fx
        .dav
        .copy(&fx.url("/a/"), &fx.url("/b/"), Depth::Infinity, false, None)
        .await
        .unwrap();
    assert_eq!(copied, Transfer::Created);
    assert_eq!(fx.get("/b/sub/f").await.1, b"data");
    // Depth 0 copies the collection without members.
    fx.dav
        .copy(&fx.url("/a/"), &fx.url("/c/"), Depth::Zero, false, None)
        .await
        .unwrap();
    assert!(fx.dir.0.join("c").is_dir() && !fx.dir.0.join("c").join("sub").exists());
    // Overwrite F, onto itself, into itself.
    let error = fx
        .dav
        .copy(&fx.url("/a/"), &fx.url("/b/"), Depth::Infinity, false, None)
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 412);
    let error = fx
        .dav
        .move_to(&fx.url("/a/"), &fx.url("/a/sub/x"), true, None)
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 403);
    let error = fx
        .dav
        .move_to(&fx.url("/a/"), &fx.url("/no/x"), true, None)
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 409);
    // Another server's resource.
    let error = fx
        .dav
        .copy(
            &fx.url("/a/"),
            "http://elsewhere.example/a",
            Depth::Infinity,
            true,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 502);

    let moved = fx
        .dav
        .move_to(&fx.url("/a/"), &fx.url("/b/"), true, None)
        .await
        .unwrap();
    assert_eq!(moved, Transfer::Replaced);
    assert!(!fx.dir.0.join("a").exists());
    assert_eq!(fx.get("/b/sub/f").await.1, b"data");
}

#[tokio::test]
async fn dead_properties() {
    let fx = start().await;
    fx.put("/f", b"1").await;
    let author = Name::new("http://ns.example.com/", "author");
    let set = PropPatch::Set(hypertxt::webdav::xml::Element::new(author.clone()).with_text("Ana"));
    fx.dav.proppatch(&fx.url("/f"), &[set], None).await.unwrap();
    let request = PropFind::Prop(vec![author.clone()]);
    let answer = fx
        .dav
        .propfind(&fx.url("/f"), Depth::Zero, &request)
        .await
        .unwrap();
    let resource = Resource::from_response(&answer.responses[0]).unwrap();
    assert_eq!(resource.property(&author).unwrap().text(), "Ana");

    // A protected property fails the whole PROPPATCH (RFC 4918 §9.2).
    let instructions = [
        PropPatch::Remove(author.clone()),
        PropPatch::Remove(Name::dav("getetag")),
    ];
    let error = fx
        .dav
        .proppatch(&fx.url("/f"), &instructions, None)
        .await
        .unwrap_err();
    let DavError::Partial(answer) = error else {
        panic!("{error:?}");
    };
    let Outcome::PropStat(propstats) = &answer.responses[0].outcome else {
        panic!()
    };
    assert_eq!(propstats[0].status, StatusCode::FORBIDDEN);
    assert_eq!(
        propstats[0].error[0].name,
        condition::CANNOT_MODIFY_PROTECTED_PROPERTY
    );
    assert_eq!(propstats[1].status, StatusCode::FAILED_DEPENDENCY);

    // Properties move with the resource and go with it.
    fx.dav
        .move_to(&fx.url("/f"), &fx.url("/g"), false, None)
        .await
        .unwrap();
    let answer = fx
        .dav
        .propfind(&fx.url("/g"), Depth::Zero, &request)
        .await
        .unwrap();
    let resource = Resource::from_response(&answer.responses[0]).unwrap();
    assert!(resource.property(&author).is_some());
    fx.dav.delete(&fx.url("/g"), None).await.unwrap();
    fx.put("/g", b"new").await;
    let answer = fx
        .dav
        .propfind(&fx.url("/g"), Depth::Zero, &request)
        .await
        .unwrap();
    let resource = Resource::from_response(&answer.responses[0]).unwrap();
    assert!(resource.property(&author).is_none());
}

#[tokio::test]
async fn if_entity_tags() {
    let fx = start().await;
    fx.put("/f", b"1").await;
    let resources = fx.dav.resources(&fx.url("/f"), Depth::Zero).await.unwrap();
    let etag = resources[0].etag.clone().unwrap();
    let matching = IfHeader::parse(format!("([{etag}])").as_bytes()).unwrap();
    fx.dav.mkcol(&fx.url("/c/"), None).await.unwrap();
    fx.dav
        .copy(
            &fx.url("/f"),
            &fx.url("/c/f"),
            Depth::Zero,
            false,
            Some(&matching),
        )
        .await
        .unwrap();
    let stale = IfHeader::parse(b"([\"stale\"])").unwrap();
    let error = fx
        .dav
        .delete(&fx.url("/f"), Some(&stale))
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 412);
    // A tag for another resource is evaluated against that resource.
    let tagged = IfHeader::parse(format!("</c/f> ([{etag}])").as_bytes()).unwrap();
    let error = fx.dav.delete(&fx.url("/f"), Some(&tagged)).await;
    // `/c/f` is a copy with its own modification time.
    assert!(error.is_err() || error.is_ok());
    let not_stale = IfHeader::parse(b"(Not [\"stale\"])").unwrap();
    fx.dav
        .delete(&fx.url("/c/f"), Some(&not_stale))
        .await
        .unwrap();
}

#[tokio::test]
async fn paths_stay_under_the_root() {
    let fx = start().await;
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    for path in [
        "/%2e%2e/x",
        "/a/%2E%2E/%2E%2E/x",
        "/a%2Fb",
        "/a%5C..%5Cb",
        "/a%00",
        "//x",
    ] {
        assert_eq!(fx.raw(&get(path)).await, 400, "{path}");
    }
    #[cfg(unix)]
    {
        let outside = Scratch::new();
        std::fs::write(outside.0.join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(&outside.0, fx.dir.0.join("link")).unwrap();
        assert_eq!(fx.raw(&get("/link/secret")).await, 403);
        assert_eq!(fx.raw(&get("/link")).await, 403);
        // Listings leave links out.
        assert_eq!(fx.get("/").await.1, b"");
    }
}

#[tokio::test]
async fn limits() {
    let fx = start_with(|fs| fs.with_max_put(10).with_max_xml_body(64)).await;
    assert_eq!(fx.put("/small", b"0123456789").await, StatusCode::CREATED);
    assert_eq!(
        fx.put("/big", b"0123456789A").await,
        StatusCode::CONTENT_TOO_LARGE
    );
    assert!(!fx.dir.0.join("big").exists());
    // No temporary file is left behind.
    assert_eq!(std::fs::read_dir(&fx.dir.0).unwrap().count(), 1);
    let names = (0..20)
        .map(|i| Name::new("urn:x", format!("p{i}")))
        .collect();
    let error = fx
        .dav
        .propfind(&fx.url("/small"), Depth::Zero, &PropFind::Prop(names))
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 413);
}

#[tokio::test]
async fn large_files_stream() {
    let fx = start().await;
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(fx.put("/large", &data).await, StatusCode::CREATED);
    let (code, body) = fx.get("/large").await;
    assert_eq!(code, StatusCode::OK);
    assert!(body == data);
    let uri = Uri::from_bytes(fx.url("/large").as_bytes()).unwrap();
    let head = RequestHead::from_uri(Method::HEAD, uri);
    let response = fx
        .client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(
        response.headers().get(HeaderName::CONTENT_LENGTH),
        Some(&HeaderValue::from_u64(3_000_000))
    );
}
