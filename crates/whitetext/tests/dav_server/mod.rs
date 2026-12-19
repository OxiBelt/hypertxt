//! A `FileSystem` server on 127.0.0.1 over a temporary directory, for
//! the tests of its WebDAV extensions with the WebDAV client.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::xml::{Limits, Name};
use whitetext::webdav::{Condition, DavClient, DavError, MultiStatus, Outcome};
use whitetext::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri,
};

pub(crate) use whitetext::webdav::FileSystem;

/// A directory that is removed when dropped.
pub(crate) struct Scratch(pub(crate) PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "whitetext-dav-ext-{}-{}",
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

/// A server and a client of it.
pub(crate) struct Fixture {
    pub(crate) dav: DavClient,
    pub(crate) client: Client,
    pub(crate) base: String,
    pub(crate) dir: Arc<Scratch>,
}

/// A server of a new directory, configured by `configure`.
pub(crate) async fn start(configure: impl FnOnce(FileSystem) -> FileSystem) -> Fixture {
    serve(Arc::new(Scratch::new()), configure).await
}

async fn serve(dir: Arc<Scratch>, configure: impl FnOnce(FileSystem) -> FileSystem) -> Fixture {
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

/// A response: status, fields and body.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
}

impl Answer {
    /// The conditions of a `DAV:error` body.
    pub(crate) fn conditions(&self) -> Vec<Name> {
        Condition::parse_error(&self.body, &Limits::DEFAULT)
            .map(|conditions| conditions.into_iter().map(|c| c.name).collect())
            .unwrap_or_default()
    }

    /// The body as text.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The field `name`.
    pub(crate) fn field(&self, name: &str) -> Option<String> {
        let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
    }
}

impl Fixture {
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// Another server of the same directory, as after a restart.
    pub(crate) async fn restart(&self, configure: impl FnOnce(FileSystem) -> FileSystem) -> Self {
        serve(self.dir.clone(), configure).await
    }

    /// Sends `method` to `path` with `fields` and `body`.
    pub(crate) async fn send(
        &self,
        method: &str,
        path: &str,
        fields: &[(&str, &str)],
        body: &[u8],
    ) -> Answer {
        let uri = Uri::from_bytes(self.url(path).as_bytes()).unwrap();
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let mut request = Request::new(
            RequestHead::from_uri(method, uri),
            Body::full(body.to_vec()),
        );
        for (name, value) in fields {
            request.headers_mut().append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        let response = self.client.request(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.body.collect().await.unwrap();
        Answer {
            status,
            headers,
            body,
        }
    }

    /// `PUT` of `body` with the media type `content_type`.
    pub(crate) async fn put(&self, path: &str, content_type: &str, body: &str) -> Answer {
        self.send(
            "PUT",
            path,
            &[("content-type", content_type)],
            body.as_bytes(),
        )
        .await
    }

    /// `MKCOL` of a plain collection.
    pub(crate) async fn mkcol(&self, path: &str) {
        self.dav.mkcol(&self.url(path), None).await.unwrap();
    }
}

/// The status and conditions of a failed request.
pub(crate) fn failure(error: DavError) -> (u16, Vec<Name>) {
    match error {
        DavError::Status { status, conditions } => (
            status.as_u16(),
            conditions.into_iter().map(|c| c.name).collect(),
        ),
        other => panic!("{other:?}"),
    }
}

/// The last segment of the href of each response that has properties,
/// sorted.
pub(crate) fn names(answer: &MultiStatus) -> Vec<String> {
    let mut names: Vec<String> = answer
        .responses
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::PropStat(_)))
        .map(|r| last_segment(&r.hrefs[0]))
        .collect();
    names.sort();
    names
}

/// The responses that have `status`, by the last segment of their href.
pub(crate) fn with_status(answer: &MultiStatus, status: u16) -> Vec<String> {
    answer
        .responses
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::Status(s) if s.as_u16() == status))
        .map(|r| last_segment(&r.hrefs[0]))
        .collect()
}

/// The last segment of `href`, without a trailing `/`.
pub(crate) fn last_segment(href: &str) -> String {
    href.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned()
}

/// The property `name` of the first response with properties, if it is
/// in a 200 propstat.
pub(crate) fn property(
    answer: &MultiStatus,
    name: &Name,
) -> Option<whitetext::webdav::xml::Element> {
    answer.responses.iter().find_map(|r| match &r.outcome {
        Outcome::PropStat(stats) => stats
            .iter()
            .filter(|s| s.status == StatusCode::OK)
            .flat_map(|s| &s.properties)
            .find(|p| p.name == *name)
            .cloned(),
        Outcome::Status(_) => None,
    })
}
