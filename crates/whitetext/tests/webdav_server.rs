//! The WebDAV file system server, driven by the WebDAV client.

#![cfg(all(feature = "h1", feature = "webdav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::xml::Name;
use whitetext::webdav::{
    ComplianceClass, DavClient, DavError, Depth, FileSystem, IfHeader, Outcome, PropFind,
    PropPatch, Resource, Transfer, condition,
};
use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri};

/// A directory that is removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "whitetext-webdav-{}-{}",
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
    // The classes of RFC 4918 first; extensions may add theirs.
    let classes = fx.dav.options(&fx.url("/")).await.unwrap();
    assert_eq!(classes[..2], [ComplianceClass::ONE, ComplianceClass::TWO]);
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
    let set = PropPatch::Set(whitetext::webdav::xml::Element::new(author.clone()).with_text("Ana"));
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
    let tagged = IfHeader::parse(format!("</none> ([{etag}])").as_bytes()).unwrap();
    let error = fx
        .dav
        .delete(&fx.url("/f"), Some(&tagged))
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 412);
    // `If` applies to reading methods too (RFC 4918 §10.4).
    let uri = Uri::from_bytes(fx.url("/f").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers
        .insert(HeaderName::IF, HeaderValue::from_static("([\"stale\"])"));
    let response = fx
        .client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    // Lists are alternatives, and a weak tag matches (§10.4.4).
    let weak = format!("([\"stale\"]) ([W/{etag}])");
    let weak = IfHeader::parse(weak.as_bytes()).unwrap();
    fx.dav.delete(&fx.url("/f"), Some(&weak)).await.unwrap();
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

/// The directory where the server writes the content of a `PUT` before
/// it renames it into place.
const STAGING: &str = ".~whitetext-staging";

/// The entries of `dir` but the staging directory; none if it is
/// missing.
fn entries(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .filter(|e| e.as_ref().unwrap().file_name() != STAGING)
            .count()
    })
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
    assert_eq!(entries(&fx.dir.0), 1);
    assert_eq!(entries(&fx.dir.0.join(STAGING)), 0);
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

#[tokio::test]
async fn copies_never_delete_their_source() {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/a/"), None).await.unwrap();
    fx.dav.mkcol(&fx.url("/a/b/"), None).await.unwrap();
    fx.put("/a/keep", b"k").await;
    fx.put("/a/b/f", b"f").await;
    // Onto a collection that holds the source, which would be deleted
    // first.
    for (method, depth) in [
        (Method::COPY, Depth::Infinity),
        (Method::MOVE, Depth::Infinity),
    ] {
        let error = if method == Method::COPY {
            fx.dav
                .copy(&fx.url("/a/b/"), &fx.url("/a/"), depth, true, None)
                .await
        } else {
            fx.dav
                .move_to(&fx.url("/a/b/"), &fx.url("/a/"), true, None)
                .await
        }
        .unwrap_err();
        assert_eq!(status_of(error), 403, "{method:?}");
    }
    assert_eq!(fx.get("/a/keep").await.1, b"k");
    assert_eq!(fx.get("/a/b/f").await.1, b"f");
}

#[tokio::test]
async fn absolute_destinations() {
    let fx = start().await;
    fx.put("/f", b"1").await;
    let copy = |destination: &str, host: &str| {
        format!(
            "COPY /f HTTP/1.1\r\nhost: {host}\r\ndestination: {destination}\r\n\
             connection: close\r\ncontent-length: 0\r\n\r\n"
        )
    };
    // Behind a TLS proxy, with the default port spelled out or left out.
    assert_eq!(
        fx.raw(&copy("https://dav.example/g1", "dav.example")).await,
        201
    );
    assert_eq!(
        fx.raw(&copy("http://dav.example:80/g2", "dav.example"))
            .await,
        201
    );
    assert_eq!(
        fx.raw(&copy("http://DAV.example/g3", "dav.example:80"))
            .await,
        201
    );
    assert_eq!(
        fx.raw(&copy("http://dav.example:81/g4", "dav.example"))
            .await,
        502
    );
    assert_eq!(
        fx.raw(&copy("http://other.example/g5", "dav.example"))
            .await,
        502
    );
    for name in ["g1", "g2", "g3"] {
        assert!(fx.dir.0.join(name).is_file(), "{name}");
    }
}

#[tokio::test]
async fn names_windows_refuses() {
    let fx = start().await;
    let put = |path: &str| {
        format!("PUT {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 1\r\n\r\nx")
    };
    assert_eq!(fx.raw(&put("/.~WHITETEXT-x")).await, 400);
    // Device names on Windows; common file names elsewhere.
    for path in ["/CON", "/nul.txt", "/com1", "/aux.c"] {
        let code = if cfg!(windows) { 400 } else { 201 };
        assert_eq!(fx.raw(&put(path)).await, code, "{path}");
    }
}

#[tokio::test]
async fn other_names_of_the_source() {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/a/"), None).await.unwrap();
    fx.put("/a/f", b"f").await;
    std::fs::write(fx.dir.0.join("probe"), b"").unwrap();
    let ignores_case = fx.dir.0.join("PROBE").exists();
    std::fs::remove_file(fx.dir.0.join("probe")).unwrap();
    // `/A` is `/a` where the file system ignores case: copying `/a/f`
    // onto it would delete the source first.
    let copied = fx
        .dav
        .copy(&fx.url("/a/f"), &fx.url("/A"), Depth::Infinity, true, None)
        .await;
    let moved = fx
        .dav
        .move_to(&fx.url("/a/"), &fx.url("/A/x"), true, None)
        .await;
    if ignores_case {
        assert_eq!(status_of(copied.unwrap_err()), 403);
        assert_eq!(status_of(moved.unwrap_err()), 403);
    } else {
        assert_eq!(copied.unwrap(), Transfer::Created);
        // `/A` is missing, so `/A/x` has no parent.
        assert_eq!(status_of(moved.unwrap_err()), 409);
    }
    assert_eq!(fx.get("/a/f").await.1, b"f");

    // A hard link is another file: replacing it leaves the source.
    #[cfg(unix)]
    {
        std::fs::hard_link(fx.dir.0.join("a").join("f"), fx.dir.0.join("link")).unwrap();
        let copied = fx
            .dav
            .copy(
                &fx.url("/a/f"),
                &fx.url("/link"),
                Depth::Infinity,
                true,
                None,
            )
            .await
            .unwrap();
        assert_eq!(copied, Transfer::Replaced);
        let moved = fx
            .dav
            .move_to(&fx.url("/link"), &fx.url("/a/f"), true, None)
            .await
            .unwrap();
        assert_eq!(moved, Transfer::Replaced);
        assert_eq!(fx.get("/a/f").await.1, b"f");
    }
}

#[tokio::test]
async fn cancelled_uploads_leave_nothing() {
    let fx = start().await;
    let mut stream = TcpStream::connect(&fx.addr).await.unwrap();
    let head = "PUT /f HTTP/1.1\r\nhost: x\r\ncontent-length: 1000\r\n\r\n";
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&[b'x'; 100]).await.unwrap();
    // The temporary file exists while the body arrives, in the staging
    // directory.
    let staging = fx.dir.0.join(STAGING);
    let mut seen = false;
    for _ in 0..100 {
        if entries(&staging) > 0 {
            seen = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(seen);
    drop(stream);
    for _ in 0..200 {
        if entries(&staging) == 0 && entries(&fx.dir.0) == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the temporary file stayed");
}

/// Every name below `dir` that starts like the server's temporary files.
fn temporaries(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".~whitetext-")
            {
                found.push(entry.path());
            }
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            }
        }
    }
    found
}

#[tokio::test]
async fn uploads_into_a_moved_collection_leave_nothing() {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/c/"), None).await.unwrap();
    let mut stream = TcpStream::connect(&fx.addr).await.unwrap();
    let head = "PUT /c/f HTTP/1.1\r\nhost: x\r\ncontent-length: 200\r\n\r\n";
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&[b'x'; 100]).await.unwrap();
    let staging = fx.dir.0.join(STAGING);
    for _ in 0..200 {
        if entries(&staging) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // The collection goes while the body arrives.
    let (from, to) = (fx.url("/c/"), fx.url("/d/"));
    let moved = fx.dav.move_to(&from, &to, false, None).await.unwrap();
    assert_eq!(moved, Transfer::Created);
    stream.write_all(&[b'x'; 100]).await.unwrap();
    let mut answer = Vec::new();
    let mut buffer = [0; 1024];
    while !answer.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut buffer).await.unwrap();
        assert!(n > 0);
        answer.extend_from_slice(&buffer[..n]);
    }
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    assert!(!fx.dir.0.join("d/f").exists());
    // The staged file did not move with the collection, and went.
    assert_eq!(entries(&staging), 0);
    assert_eq!(temporaries(&fx.dir.0), std::slice::from_ref(&staging));
    // Without the staging directory, writes go on, and make it again.
    std::fs::remove_dir(&staging).unwrap();
    assert_eq!(fx.put("/d/g", b"1").await, StatusCode::CREATED);
    assert_eq!(fx.put("/d/g", b"2").await, StatusCode::NO_CONTENT);
    assert_eq!(fx.get("/d/g").await.1, b"2");
    assert_eq!(temporaries(&fx.dir.0), [staging]);
}

#[tokio::test]
async fn member_and_property_limits() {
    let fx = start_with(|fs| fs.with_max_members(2).with_max_dead_properties(200)).await;
    fx.dav.mkcol(&fx.url("/c/"), None).await.unwrap();
    for name in ["/c/1", "/c/2", "/c/3"] {
        fx.put(name, b"x").await;
    }
    assert_eq!(fx.get("/c/").await.0, StatusCode::INSUFFICIENT_STORAGE);
    let error = fx
        .dav
        .propfind(&fx.url("/c/"), Depth::One, &PropFind::PropName)
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 507);
    fx.dav
        .propfind(&fx.url("/c/"), Depth::Zero, &PropFind::PropName)
        .await
        .unwrap();

    // Repeated names are answered once.
    let name = Name::new("urn:x", "p");
    let element = whitetext::webdav::xml::Element::new(name.clone());
    let value = element.clone().with_text("x".repeat(40));
    let instructions = [
        PropPatch::Set(value.clone()),
        PropPatch::Remove(name.clone()),
        PropPatch::Set(value),
    ];
    let answer = fx
        .dav
        .proppatch(&fx.url("/c/1"), &instructions, None)
        .await
        .unwrap();
    let Outcome::PropStat(propstats) = &answer.responses[0].outcome else {
        panic!()
    };
    assert_eq!(propstats[0].properties.len(), 1);
    // A copy that would pass the property limit is refused whole.
    fx.dav
        .copy(&fx.url("/c/1"), &fx.url("/d"), Depth::Zero, true, None)
        .await
        .unwrap();
    let error = fx
        .dav
        .copy(&fx.url("/c/1"), &fx.url("/e"), Depth::Zero, true, None)
        .await
        .unwrap_err();
    assert_eq!(status_of(error), 507);
    assert!(!fx.dir.0.join("e").exists());
    let big = [PropPatch::Set(element.with_text("x".repeat(300)))];
    let error = fx
        .dav
        .proppatch(&fx.url("/c/2"), &big, None)
        .await
        .unwrap_err();
    let DavError::Partial(answer) = error else {
        panic!("{error:?}");
    };
    let Outcome::PropStat(propstats) = &answer.responses[0].outcome else {
        panic!()
    };
    assert_eq!(propstats[0].status, StatusCode::INSUFFICIENT_STORAGE);
}

#[cfg(unix)]
#[tokio::test]
async fn a_linked_root() {
    let target = Scratch::new();
    let links = Scratch::new();
    let link = links.0.join("root");
    std::os::unix::fs::symlink(&target.0, &link).unwrap();
    let fx = start_with(|_| FileSystem::new(&link)).await;
    assert_eq!(fx.put("/f", b"1").await, StatusCode::CREATED);
    assert_eq!(fx.get("/f").await.1, b"1");
    assert_eq!(fx.get("/").await.1, b"f\n");
    assert!(target.0.join("f").is_file());
}
