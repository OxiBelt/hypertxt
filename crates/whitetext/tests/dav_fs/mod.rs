//! A WebDAV file system server in a scratch directory and the WebDAV
//! client that drives it, for the tests of the server's extensions.

// Each test crate that includes this module uses a part of it.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::xml::{Element, Name};
use whitetext::webdav::{DavClient, DavError, FileSystem, MultiStatus, Outcome, PropPatch};
use whitetext::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri,
};

/// A directory that is removed when dropped.
pub(crate) struct Scratch(pub(crate) PathBuf);

impl Scratch {
    pub(crate) fn new() -> Self {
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

pub(crate) struct Fixture {
    pub(crate) dav: DavClient,
    pub(crate) client: Client,
    pub(crate) base: String,
    pub(crate) _dir: Scratch,
}

pub(crate) async fn start_with(configure: impl FnOnce(FileSystem) -> FileSystem) -> Fixture {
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

pub(crate) async fn start() -> Fixture {
    start_with(|fs| fs).await
}

impl Fixture {
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub(crate) async fn put(&self, path: &str, data: &[u8]) -> StatusCode {
        let uri = Uri::from_bytes(self.url(path).as_bytes()).unwrap();
        let request = Request::new(RequestHead::from_uri(Method::PUT, uri), Body::full(data));
        self.client.request(request).await.unwrap().status()
    }

    /// Sets the dead property `name` of `path` to a `DAV:href` of `href`.
    pub(crate) async fn link(&self, path: &str, name: &Name, href: &str) {
        let value = Element::new(name.clone())
            .with_child(Element::new(Name::dav("href")).with_text(href.to_owned()));
        self.dav
            .proppatch(&self.url(path), &[PropPatch::Set(value)], None)
            .await
            .unwrap();
    }
}

pub(crate) fn status_of(error: DavError) -> u16 {
    match error {
        DavError::Status { status, .. } => status.as_u16(),
        other => panic!("{other:?}"),
    }
}

/// The properties of the first propstat with `code` of the response for
/// `href`.
pub(crate) fn properties<'a>(answer: &'a MultiStatus, href: &str, code: u16) -> &'a [Element] {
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
pub(crate) fn find_text(element: &Element, name: &Name) -> Option<String> {
    if element.name == *name {
        return Some(element.text());
    }
    element.elements().find_map(|e| find_text(e, name))
}

impl Fixture {
    /// Sends `method` to `path` with `fields` and `body`; returns the
    /// status, the response's fields and the body.
    pub(crate) async fn send(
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
pub(crate) fn field(headers: &HeaderMap, name: &'static str) -> Option<String> {
    headers
        .get(HeaderName::from_static(name))
        .map(|v| v.to_str().unwrap().to_owned())
}
