//! The WebDAV extensions of the file system server, driven by the WebDAV
//! client.

#![cfg(all(feature = "h1", feature = "webdav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::report::{
    EXPAND_PROPERTY, ExpandItem, ExpandProperty, SUPPORTED_REPORT, SUPPORTED_REPORT_SET,
};
use whitetext::webdav::xml::{Element, Name};
use whitetext::webdav::{
    DavClient, DavError, Depth, FileSystem, MultiStatus, Outcome, PropFind, PropPatch, property,
};
use whitetext::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri,
};

/// A directory that is removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "whitetext-webdav-ext-{}-{}",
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
    _dir: Scratch,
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
        _dir: dir,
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

    /// Sets the dead property `name` of `path` to a `DAV:href` of `href`.
    async fn link(&self, path: &str, name: &Name, href: &str) {
        let value = Element::new(name.clone())
            .with_child(Element::new(Name::dav("href")).with_text(href.to_owned()));
        self.dav
            .proppatch(&self.url(path), &[PropPatch::Set(value)], None)
            .await
            .unwrap();
    }
}

fn status_of(error: DavError) -> u16 {
    match error {
        DavError::Status { status, .. } => status.as_u16(),
        other => panic!("{other:?}"),
    }
}

/// The properties of the first propstat with `code` of the response for
/// `href`.
fn properties<'a>(answer: &'a MultiStatus, href: &str, code: u16) -> &'a [Element] {
    let response = answer
        .responses
        .iter()
        .find(|r| r.hrefs.first().is_some_and(|h| h == href))
        .unwrap_or_else(|| panic!("no response for {href}: {answer:?}"));
    let Outcome::PropStat(propstats) = &response.outcome else {
        panic!("{response:?}");
    };
    propstats
        .iter()
        .find(|p| p.status.as_u16() == code)
        .map_or(&[], |p| p.properties.as_slice())
}

/// The text of the first descendant of `element` named `name`.
fn find_text(element: &Element, name: &Name) -> Option<String> {
    if element.name == *name {
        return Some(element.text());
    }
    element.elements().find_map(|e| find_text(e, name))
}

fn owner_of() -> Name {
    Name::new("urn:x", "owner-of")
}

#[tokio::test]
async fn reports_supported_reports_on_request() {
    let fx = start().await;
    assert_eq!(fx.put("/a.txt", b"a").await, StatusCode::CREATED);
    let reports = fx.dav.supported_reports(&fx.url("/a.txt")).await.unwrap();
    assert!(reports.contains(&EXPAND_PROPERTY));

    // Left out of allprop, listed by propname, protected.
    let all = fx
        .dav
        .propfind(
            &fx.url("/a.txt"),
            Depth::Zero,
            &PropFind::AllProp { include: vec![] },
        )
        .await
        .unwrap();
    let found = properties(&all, "/a.txt", 200);
    assert!(found.iter().all(|p| p.name != SUPPORTED_REPORT_SET));
    let names = fx
        .dav
        .propfind(&fx.url("/a.txt"), Depth::Zero, &PropFind::PropName)
        .await
        .unwrap();
    let found = properties(&names, "/a.txt", 200);
    assert!(found.iter().any(|p| p.name == SUPPORTED_REPORT_SET));
    let include = PropFind::AllProp {
        include: vec![SUPPORTED_REPORT_SET],
    };
    let all = fx
        .dav
        .propfind(&fx.url("/a.txt"), Depth::Zero, &include)
        .await
        .unwrap();
    assert!(
        properties(&all, "/a.txt", 200)
            .iter()
            .any(|p| p.name == SUPPORTED_REPORT_SET)
    );
    let change = PropPatch::Set(Element::new(SUPPORTED_REPORT_SET));
    let refused = fx
        .dav
        .proppatch(&fx.url("/a.txt"), &[change], None)
        .await
        .unwrap_err();
    let DavError::Partial(answer) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(properties(&answer, "/a.txt", 403).len(), 1);
}

#[tokio::test]
async fn expands_properties() {
    let fx = start().await;
    fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
    assert_eq!(fx.put("/docs/a.txt", b"a").await, StatusCode::CREATED);
    assert_eq!(fx.put("/docs/b.txt", b"bb").await, StatusCode::CREATED);
    // A relative reference, one with dot segments, a cycle, another
    // server's resource.
    fx.link("/docs/a.txt", &owner_of(), "b.txt").await;
    fx.link("/docs/b.txt", &owner_of(), "/x/../docs/a.txt")
        .await;
    fx.link("/docs/", &owner_of(), "http://elsewhere.example/docs/a.txt")
        .await;

    let request = ExpandProperty(vec![ExpandItem::expanding(
        owner_of(),
        vec![
            ExpandItem::new(property::GETCONTENTLENGTH),
            ExpandItem::expanding(
                owner_of(),
                vec![ExpandItem::new(property::GETCONTENTLENGTH)],
            ),
        ],
    )]);
    let answer = fx
        .dav
        .expand_property(&fx.url("/docs/a.txt"), None, &request)
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 1);
    let owner = &properties(&answer, "/docs/a.txt", 200)[0];
    assert_eq!(owner.name, owner_of());
    let nested = owner.dav_child("response").unwrap();
    assert_eq!(find_text(nested, &Name::dav("href")).unwrap(), "b.txt");
    assert_eq!(find_text(nested, &property::GETCONTENTLENGTH).unwrap(), "2");
    // b.txt's owner-of names a.txt again, one level down.
    let inner = nested
        .elements()
        .find_map(|e| find_inner_response(e))
        .unwrap();
    assert_eq!(find_text(inner, &property::GETCONTENTLENGTH).unwrap(), "1");

    // Depth 1: the collection and its members; another server's resource
    // is not found.
    let answer = fx
        .dav
        .expand_property(&fx.url("/docs/"), Some(Depth::One), &request)
        .await
        .unwrap();
    let hrefs: Vec<&str> = answer
        .responses
        .iter()
        .map(|r| r.hrefs[0].as_str())
        .collect();
    assert_eq!(hrefs, ["/docs/", "/docs/a.txt", "/docs/b.txt"]);
    let owner = &properties(&answer, "/docs/", 200)[0];
    let nested = owner.dav_child("response").unwrap();
    assert!(
        find_text(nested, &Name::dav("status"))
            .unwrap()
            .contains("404")
    );
}

/// The `DAV:response` nested in a property value below `element`.
fn find_inner_response(element: &Element) -> Option<&Element> {
    if element.name == Name::dav("response") {
        return Some(element);
    }
    element.elements().find_map(find_inner_response)
}

#[tokio::test]
async fn bounds_the_size_of_expansions() {
    let fx = start().await;
    assert_eq!(fx.put("/a.txt", b"a").await, StatusCode::CREATED);
    // A value that names its resource 2000 times: each expansion copies
    // it 2000 times.
    let mut value = Element::new(owner_of());
    for _ in 0..2000 {
        value = value.with_child(Element::new(Name::dav("href")).with_text("/a.txt"));
    }
    fx.dav
        .proppatch(&fx.url("/a.txt"), &[PropPatch::Set(value)], None)
        .await
        .unwrap();
    let request = ExpandProperty(vec![ExpandItem::expanding(
        owner_of(),
        vec![ExpandItem::new(owner_of())],
    )]);
    let refused = fx
        .dav
        .expand_property(&fx.url("/a.txt"), None, &request)
        .await
        .unwrap_err();
    assert_eq!(status_of(refused), 507);
    // One level is small enough.
    let request = ExpandProperty(vec![ExpandItem::expanding(
        owner_of(),
        vec![ExpandItem::new(property::GETETAG)],
    )]);
    let answer = fx
        .dav
        .expand_property(&fx.url("/a.txt"), None, &request)
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 1);
}

#[tokio::test]
async fn refuses_other_reports_and_infinite_depth() {
    let fx = start().await;
    let other = Element::new(Name::dav("version-tree"));
    let refused = fx.dav.report(&fx.url("/"), None, &other).await.unwrap_err();
    let DavError::Status { status, conditions } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(conditions[0].name, SUPPORTED_REPORT);

    let request = ExpandProperty(vec![ExpandItem::new(property::GETETAG)]);
    let refused = fx
        .dav
        .expand_property(&fx.url("/"), Some(Depth::Infinity), &request)
        .await
        .unwrap_err();
    assert_eq!(status_of(refused), 403);
    let missing = fx
        .dav
        .expand_property(&fx.url("/nothing"), None, &request)
        .await
        .unwrap_err();
    assert_eq!(status_of(missing), 404);
}

impl Fixture {
    /// Sends `method` to `path` with `fields` and `body`; returns the
    /// status, the response's fields and the body.
    async fn send(
        &self,
        method: Method,
        path: &str,
        fields: &[(&'static str, &str)],
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let uri = Uri::from_bytes(self.url(path).as_bytes()).unwrap();
        let mut request = Request::new(
            RequestHead::from_uri(method, uri),
            Body::full(body.as_bytes().to_vec()),
        );
        for (name, value) in fields {
            request.headers_mut().append(
                HeaderName::from_static(name),
                HeaderValue::from_vec(value.as_bytes().to_vec()).unwrap(),
            );
        }
        let response = self.client.request(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.body.collect().await.unwrap();
        (status, headers, String::from_utf8(body).unwrap())
    }
}

/// The value of the field `name`, if any.
fn field(headers: &HeaderMap, name: &'static str) -> Option<String> {
    headers
        .get(HeaderName::from_static(name))
        .map(|v| v.to_str().unwrap().to_owned())
}

#[tokio::test]
async fn options_lists_report() {
    let fx = start().await;
    let (code, headers, _) = fx.send(Method::OPTIONS, "/", &[], "").await;
    assert_eq!(code, StatusCode::OK);
    assert!(field(&headers, "allow").unwrap().contains("REPORT"));
}

#[cfg(feature = "webdav-prefer")]
mod prefer {
    use whitetext::webdav::xml::Limits;

    use super::*;

    /// The first `href` of each response of a 207 body.
    fn hrefs(body: &str) -> Vec<String> {
        let answer = MultiStatus::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        answer
            .responses
            .into_iter()
            .map(|r| r.hrefs[0].clone())
            .collect()
    }

    const PROPFIND: &str = r#"<D:propfind xmlns:D="DAV:"><D:prop>
        <D:getcontentlength/><D:displayname/></D:prop></D:propfind>"#;

    #[tokio::test]
    async fn propfind_minimal_and_noroot() {
        let fx = start().await;
        fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
        assert_eq!(fx.put("/docs/a.txt", b"a").await, StatusCode::CREATED);

        let (code, headers, body) = fx
            .send(Method::PROPFIND, "/docs/", &[("depth", "1")], PROPFIND)
            .await;

        let applied = field(&headers, "preference-applied");
        assert_eq!(code, StatusCode::MULTI_STATUS);
        assert_eq!(applied, None);
        assert!(body.contains("404"));

        let fields = [("depth", "1"), ("prefer", "return=minimal, depth-noroot")];
        let (code, headers, body) = fx.send(Method::PROPFIND, "/docs/", &fields, PROPFIND).await;
        let applied = field(&headers, "preference-applied");
        assert_eq!(code, StatusCode::MULTI_STATUS);
        assert_eq!(applied.as_deref(), Some("return=minimal, depth-noroot"));
        assert!(!body.contains("404"), "{body}");
        assert_eq!(hrefs(&body), ["/docs/a.txt"]);

        // depth-noroot does not apply at depth 0; an emptied response
        // keeps an empty 200 propstat.
        let fields = [
            ("depth", "0"),
            ("prefer", "return=minimal; x=1, depth-noroot"),
        ];
        let only_missing =
            r#"<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>"#;
        let (_, headers, body) = fx
            .send(Method::PROPFIND, "/docs/", &fields, only_missing)
            .await;
        let applied = field(&headers, "preference-applied");
        assert_eq!(applied.as_deref(), Some("return=minimal"));
        assert!(body.contains("/docs/") && body.contains("200 OK"), "{body}");
        assert!(!body.contains("404"), "{body}");
    }

    #[tokio::test]
    async fn report_minimal_and_noroot() {
        let fx = start().await;
        fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
        assert_eq!(fx.put("/docs/a.txt", b"a").await, StatusCode::CREATED);
        let request = r#"<D:expand-property xmlns:D="DAV:">
            <D:property name="getcontentlength"/></D:expand-property>"#;
        let fields = [("depth", "1"), ("prefer", "return=minimal, depth-noroot")];
        let (code, headers, body) = fx.send(Method::REPORT, "/docs/", &fields, request).await;
        let applied = field(&headers, "preference-applied");
        assert_eq!(code, StatusCode::MULTI_STATUS);
        assert_eq!(applied.as_deref(), Some("return=minimal, depth-noroot"));
        assert!(
            !body.contains("404") && body.contains("/docs/a.txt"),
            "{body}"
        );
        assert!(!body.contains("<D:href>/docs/</D:href>"), "{body}");
    }

    #[tokio::test]
    async fn proppatch_minimal() {
        let fx = start().await;
        assert_eq!(fx.put("/a.txt", b"a").await, StatusCode::CREATED);
        let set = r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>
            <D:displayname>A</D:displayname></D:prop></D:set></D:propertyupdate>"#;
        let minimal = [("prefer", "return=minimal")];
        let (code, headers, body) = fx.send(Method::PROPPATCH, "/a.txt", &minimal, set).await;
        let applied = field(&headers, "preference-applied");
        assert_eq!(code, StatusCode::NO_CONTENT);
        assert_eq!(applied.as_deref(), Some("return=minimal"));
        assert!(body.is_empty());
        // A failure still answers 207.
        let protected = r#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>
            <D:getetag>x</D:getetag></D:prop></D:set></D:propertyupdate>"#;
        let (code, headers, _) = fx
            .send(Method::PROPPATCH, "/a.txt", &minimal, protected)
            .await;
        let applied = field(&headers, "preference-applied");
        assert_eq!(code, StatusCode::MULTI_STATUS);
        assert_eq!(applied, None);
        // The client accepts both.
        let name = Element::new(property::DISPLAYNAME).with_text("B");
        fx.dav
            .proppatch_minimal(&fx.url("/a.txt"), &[PropPatch::Set(name)], None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn put_returns_the_representation() {
        let fx = start().await;
        let fields = [("prefer", "return=representation")];
        let (code, headers, body) = fx.send(Method::PUT, "/a.txt", &fields, "first").await;
        let applied = field(&headers, "preference-applied");
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(applied.as_deref(), Some("return=representation"));
        assert_eq!(body, "first");
        let (code, _, body) = fx.send(Method::PUT, "/a.txt", &fields, "second").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body, "second");
        let (code, headers, body) = fx.send(Method::PUT, "/a.txt", &[], "third").await;
        let applied = field(&headers, "preference-applied");
        assert_eq!(code, StatusCode::NO_CONTENT);
        assert_eq!((applied, body.as_str()), (None, ""));
    }
}

#[cfg(feature = "webdav-mkcol")]
mod mkcol {
    use whitetext::webdav::ComplianceClass;
    use whitetext::webdav_mkcol::{EXTENDED_MKCOL, ExtendedMkcol, VALID_RESOURCETYPE};

    use super::*;

    fn resourcetype(extra: Option<Name>) -> Element {
        let mut element =
            Element::new(property::RESOURCETYPE).with_child(Element::new(Name::dav("collection")));
        if let Some(extra) = extra {
            element = element.with_child(Element::new(extra));
        }
        element
    }

    #[tokio::test]
    async fn creates_collections_with_properties() {
        let fx = start().await;
        let classes = fx.dav.options(&fx.url("/")).await.unwrap();
        assert!(classes.contains(&EXTENDED_MKCOL));
        assert!(classes.contains(&ComplianceClass::TWO));

        let request = ExtendedMkcol {
            properties: vec![
                resourcetype(None),
                Element::new(property::DISPLAYNAME).with_text("Docs"),
                Element::new(Name::new("urn:x", "color")).with_text("blue"),
            ],
        };
        fx.dav
            .mkcol_extended(&fx.url("/docs/"), &request, None)
            .await
            .unwrap();
        let found = fx
            .dav
            .properties(
                &fx.url("/docs/"),
                &[property::DISPLAYNAME, Name::new("urn:x", "color")],
            )
            .await
            .unwrap();
        let texts: Vec<String> = found.iter().map(Element::text).collect();
        assert_eq!(texts, ["Docs", "blue"]);
        // The collection exists, and a plain MKCOL still works.
        fx.dav.mkcol(&fx.url("/docs/sub/"), None).await.unwrap();
        assert_eq!(fx.put("/docs/sub/a.txt", b"a").await, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn refuses_unknown_types_and_live_properties() {
        let fx = start().await;
        let special = ExtendedMkcol {
            properties: vec![
                resourcetype(Some(Name::new("urn:x", "special"))),
                Element::new(property::DISPLAYNAME).with_text("S"),
            ],
        };
        let refused = fx
            .dav
            .mkcol_extended(&fx.url("/special/"), &special, None)
            .await
            .unwrap_err();
        let DavError::Properties { status, propstats } = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(propstats[0].properties[0].name, property::RESOURCETYPE);
        assert_eq!(propstats[0].error[0].name, VALID_RESOURCETYPE);
        assert_eq!(propstats[1].status, StatusCode::FAILED_DEPENDENCY);
        assert_eq!(fx.put("/special/a", b"a").await, StatusCode::CONFLICT);

        let live = ExtendedMkcol {
            properties: vec![Element::new(property::GETETAG).with_text("\"x\"")],
        };
        let refused = fx
            .dav
            .mkcol_extended(&fx.url("/live/"), &live, None)
            .await
            .unwrap_err();
        let DavError::Properties { status, .. } = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Other XML bodies, and bodies that are not XML.
        let (code, _, _) = fx
            .send(Method::MKCOL, "/other/", &[], r#"<x:mk xmlns:x="urn:x"/>"#)
            .await;
        assert_eq!(code, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let fields = [("content-type", "text/plain")];
        let (code, _, _) = fx
            .send(
                Method::MKCOL,
                "/other/",
                &fields,
                "<D:mkcol xmlns:D=\"DAV:\"/>",
            )
            .await;
        assert_eq!(code, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (code, _, _) = fx
            .send(
                Method::MKCOL,
                "/other/",
                &[],
                r#"<D:mkcol xmlns:D="DAV:"/>"#,
            )
            .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let (code, _, _) = fx.send(Method::MKCOL, "/other/", &[], "plain text").await;
        assert_eq!(code, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let xml_type = [("content-type", "application/xml")];
        let (code, _, _) = fx
            .send(Method::MKCOL, "/other/", &xml_type, "<D:mkcol")
            .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let (code, _, _) = fx.send(Method::PUT, "/other/a", &[], "a").await;
        assert_eq!(code, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn removes_the_collection_when_properties_do_not_fit() {
        let fx = start_with(|fs| fs.with_max_dead_properties(64)).await;
        let request = ExtendedMkcol {
            properties: vec![Element::new(Name::new("urn:x", "big")).with_text("x".repeat(200))],
        };
        let refused = fx
            .dav
            .mkcol_extended(&fx.url("/big/"), &request, None)
            .await
            .unwrap_err();
        let DavError::Properties { status, .. } = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(fx.put("/big/a", b"a").await, StatusCode::CONFLICT);
    }
}

#[cfg(feature = "webdav-quota")]
mod quota {
    use whitetext::webdav_quota::{QUOTA_AVAILABLE_BYTES, QUOTA_NOT_EXCEEDED, QUOTA_USED_BYTES};

    use super::*;

    fn refused_by_quota(answer: (StatusCode, HeaderMap, String)) -> bool {
        answer.0 == StatusCode::INSUFFICIENT_STORAGE
            && answer.2.contains(QUOTA_NOT_EXCEEDED.local.as_ref())
    }

    #[tokio::test]
    async fn reports_usage_without_a_quota() {
        let fx = start().await;
        fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
        assert_eq!(fx.put("/docs/a", b"12345").await, StatusCode::CREATED);
        assert_eq!(fx.put("/b", b"123").await, StatusCode::CREATED);
        let quota = fx.dav.quota(&fx.url("/docs/")).await.unwrap().unwrap();
        assert_eq!((quota.available, quota.used), (None, 8));
        // Files have no quota properties.
        assert_eq!(fx.dav.quota(&fx.url("/b")).await.unwrap(), None);
        let names = fx
            .dav
            .propfind(&fx.url("/"), Depth::Zero, &PropFind::PropName)
            .await
            .unwrap();
        let found = properties(&names, "/", 200);
        assert!(found.iter().any(|p| p.name == QUOTA_USED_BYTES));
        assert!(found.iter().all(|p| p.name != QUOTA_AVAILABLE_BYTES));
    }

    #[tokio::test]
    async fn enforces_the_quota() {
        let fx = start_with(|fs| fs.with_quota(100)).await;
        fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
        assert_eq!(fx.put("/docs/a", &[b'a'; 60]).await, StatusCode::CREATED);
        let quota = fx.dav.quota(&fx.url("/")).await.unwrap().unwrap();
        assert_eq!((quota.available, quota.used), (Some(40), 60));

        // Declared lengths and streamed bodies beyond the quota.
        let too_much = "b".repeat(41);
        assert!(refused_by_quota(
            fx.send(Method::PUT, "/docs/b", &[], &too_much).await
        ));
        let uri = Uri::from_bytes(fx.url("/docs/b").as_bytes()).unwrap();
        let (mut sender, body) = Body::channel(4);
        let request = Request::new(RequestHead::from_uri(Method::PUT, uri), body);
        let sent = tokio::spawn(async move {
            for _ in 0..5 {
                if sender.send_data(vec![b'b'; 10]).await.is_err() {
                    return;
                }
            }
            sender.finish();
        });
        let response = fx.client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
        sent.await.unwrap();
        assert_eq!(fx.dav.quota(&fx.url("/")).await.unwrap().unwrap().used, 60);

        // Replacing counts the old content as freed.
        assert_eq!(
            fx.put("/docs/a", &[b'a'; 100]).await,
            StatusCode::NO_CONTENT
        );
        assert!(refused_by_quota(
            fx.send(Method::PUT, "/docs/c", &[], "c").await
        ));
        let fields = [("destination", "/copy")];
        assert!(refused_by_quota(
            fx.send(Method::COPY, "/docs/a", &fields, "").await
        ));
        let fields = [("destination", "/copy/")];
        assert!(refused_by_quota(
            fx.send(Method::COPY, "/docs/", &fields, "").await
        ));
        // A move adds nothing.
        let fields = [("destination", "/moved")];
        let (code, _, _) = fx.send(Method::MOVE, "/docs/a", &fields, "").await;
        assert_eq!(code, StatusCode::CREATED);
        let quota = fx.dav.quota(&fx.url("/docs/")).await.unwrap().unwrap();
        assert_eq!((quota.available, quota.used), (Some(0), 100));

        // The properties are protected.
        let change = PropPatch::Set(Element::new(QUOTA_USED_BYTES).with_text("0"));
        let refused = fx
            .dav
            .proppatch(&fx.url("/docs/"), &[change], None)
            .await
            .unwrap_err();
        assert!(matches!(refused, DavError::Partial(_)));
    }
}

#[cfg(feature = "webdav-add-member")]
mod add_member {
    use whitetext::webdav_add_member::ADD_MEMBER;
    use whitetext::{HeaderName, HeaderValue, Request, RequestHead, Uri};

    use super::*;

    async fn content(fx: &Fixture, uri: &str) -> String {
        let response = fx.client.get(uri).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        String::from_utf8(response.body.collect().await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn adds_members_by_post() {
        let fx = start().await;
        fx.dav.mkcol(&fx.url("/inbox/"), None).await.unwrap();
        let target = fx.dav.add_member_uri(&fx.url("/inbox/")).await.unwrap();
        assert_eq!(target.as_deref(), Some(fx.url("/inbox/").as_str()));

        // Named after the slug, then numbered, then made up.
        let first = fx
            .dav
            .add_member(
                &fx.url("/inbox/"),
                "text/plain",
                Body::full("one"),
                Some("Note 1.txt"),
            )
            .await
            .unwrap();
        assert_eq!(first, fx.url("/inbox/Note%201.txt"));
        assert_eq!(content(&fx, &first).await, "one");
        let second = fx
            .dav
            .add_member(
                &fx.url("/inbox/"),
                "text/plain",
                Body::full("two"),
                Some("Note 1.txt"),
            )
            .await
            .unwrap();
        assert_eq!(second, fx.url("/inbox/Note%201-2.txt"));
        let third = fx
            .dav
            .add_member(
                &fx.url("/inbox/"),
                "text/plain",
                Body::full("three"),
                Some("../x"),
            )
            .await
            .unwrap();
        assert!(third.starts_with(&fx.url("/inbox/")) && !third.contains(".."));
        assert_eq!(content(&fx, &third).await, "three");
        let fourth = fx
            .dav
            .post_member(&fx.url("/inbox/"), "text/plain", Body::full("4"), None)
            .await
            .unwrap();
        assert_ne!(fourth, third);

        // POST to a file, or to nothing.
        let (code, headers, _) = fx.send(Method::POST, "/inbox/Note%201.txt", &[], "x").await;
        assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
        // The file allows what the server answers but `POST`.
        let allow = field(&headers, "allow").unwrap();
        assert!(allow.contains("PUT") && !allow.contains("POST"), "{allow}");
        let (code, _, _) = fx.send(Method::POST, "/none/", &[], "x").await;
        assert_eq!(code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn reports_the_live_properties() {
        let fx = start().await;
        assert_eq!(fx.put("/a.txt", b"a").await, StatusCode::CREATED);
        let set = Name::dav("supported-live-property-set");
        let found = fx
            .dav
            .properties(&fx.url("/"), &[ADD_MEMBER, set.clone()])
            .await
            .unwrap();
        assert_eq!(found.len(), 2);
        let listed = |name: &'static str| find_text(&found[1], &Name::dav(name)).is_some();
        assert!(listed("add-member") && listed("getetag") && listed("lockdiscovery"));
        // Files have no Add-Member URI.
        let found = fx
            .dav
            .properties(&fx.url("/a.txt"), &[ADD_MEMBER, set])
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        let all = fx
            .dav
            .propfind(
                &fx.url("/"),
                Depth::Zero,
                &PropFind::AllProp { include: vec![] },
            )
            .await
            .unwrap();
        assert!(
            properties(&all, "/", 200)
                .iter()
                .all(|p| p.name != ADD_MEMBER)
        );
    }

    /// POSTs `chunks` as a body of unknown length.
    async fn post_streamed(fx: &Fixture, path: &str, slug: &str, chunks: usize) -> StatusCode {
        let uri = Uri::from_bytes(fx.url(path).as_bytes()).unwrap();
        let (mut sender, body) = Body::channel(4);
        let mut request = Request::new(RequestHead::from_uri(Method::POST, uri), body);
        request.headers_mut().insert(
            HeaderName::SLUG,
            HeaderValue::from_vec(slug.as_bytes().to_vec()).unwrap(),
        );
        let sent = tokio::spawn(async move {
            for _ in 0..chunks {
                if sender.send_data(vec![b'x'; 10]).await.is_err() {
                    return;
                }
            }
            sender.finish();
        });
        let status = fx.client.request(request).await.unwrap().status();
        sent.await.unwrap();
        status
    }

    #[tokio::test]
    async fn never_replaces_or_leaves_files() {
        let fx = start_with(|fs| fs.with_max_put(25)).await;
        assert_eq!(fx.put("/victim.txt", b"mine").await, StatusCode::CREATED);
        // A taken name is passed over.
        assert_eq!(
            post_streamed(&fx, "/", "victim.txt", 1).await,
            StatusCode::CREATED
        );
        assert_eq!(content(&fx, &fx.url("/victim.txt")).await, "mine");
        assert_eq!(content(&fx, &fx.url("/victim-2.txt")).await, "x".repeat(10));
        // A failed POST leaves nothing, and takes nothing.
        assert_eq!(
            post_streamed(&fx, "/", "big.txt", 5).await,
            StatusCode::CONTENT_TOO_LARGE
        );
        let resources = fx.dav.resources(&fx.url("/"), Depth::One).await.unwrap();
        assert_eq!(resources.len(), 3, "{resources:?}");
        // A slug too long for a file name falls back to a name of the
        // server's.
        let long = "n".repeat(300);
        let made_up = fx
            .dav
            .post_member(&fx.url("/"), "text/plain", Body::full("x"), Some(&long))
            .await
            .unwrap();
        assert!(!made_up.contains(&long));
    }

    #[cfg(feature = "webdav-quota")]
    #[tokio::test]
    async fn keeps_to_the_quota() {
        let fx = start_with(|fs| fs.with_quota(4)).await;
        let refused = fx
            .dav
            .post_member(&fx.url("/"), "text/plain", Body::full("12345"), Some("a"))
            .await
            .unwrap_err();
        assert_eq!(status_of(refused), 507);
        // Bodies of unknown length too, and nothing stays behind.
        assert_eq!(
            post_streamed(&fx, "/", "a", 1).await,
            StatusCode::INSUFFICIENT_STORAGE
        );
        let resources = fx.dav.resources(&fx.url("/"), Depth::One).await.unwrap();
        assert_eq!(resources.len(), 1);
    }
}

/// The expansion waits on the runtime for descriptions that read files
/// through the runtime's blocking threads (the types of collections, with
/// CalDAV): it must not hold one of those threads while it waits, or a
/// runtime with one blocking thread would never answer.
#[cfg(feature = "caldav")]
#[test]
fn expands_with_one_blocking_thread() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let fx = start_with(whitetext::webdav::FileSystem::with_caldav).await;
        fx.dav.mkcol(&fx.url("/docs/"), None).await.unwrap();
        assert_eq!(fx.put("/docs/a.txt", b"a").await, StatusCode::CREATED);
        fx.link("/docs/", &owner_of(), "a.txt").await;
        let request = ExpandProperty(vec![ExpandItem::expanding(
            owner_of(),
            vec![ExpandItem::new(property::GETCONTENTLENGTH)],
        )]);
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            fx.dav
                .expand_property(&fx.url("/docs/"), Some(Depth::One), &request),
        )
        .await
        .expect("the expansion answered")
        .unwrap();
        assert_eq!(answer.responses.len(), 2);
    });
}
