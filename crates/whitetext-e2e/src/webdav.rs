//! The WebDAV commands of the peer (RFC 4918).
//!
//! - `dav-server <protocol> <port> <root>` serves the directory `root`
//!   with [`FileSystem`], classes 1 and 2;
//! - `dav-client <protocol> <url> <profile>` runs the steps of `profile`
//!   with [`DavClient`] in the collection `url`, which must not exist,
//!   and prints the name of each step that passed, one per line. It stops
//!   at the first step that fails.
//!
//! The steps are the harness's (`STEPS` in `tests/e2e/extensions.py`),
//! which runs them with curl as well. Profile `extensions` runs all of
//! them, the WebDAV extensions the whitetext server serves too ([`ext`]);
//! `class2` all but those; `basic` also leaves out `OPTIONS`, the
//! properties and the locks, for servers that only have the methods that
//! change the namespace (the WebDAV module of nginx), and accepts 204 for
//! a new `COPY` or `MOVE` destination, as nginx answers.

mod ext;

use std::fmt;
use std::time::Duration;

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::FileSystem;
use whitetext::webdav::xml::{Element, Name};
use whitetext::webdav::{
    ComplianceClass, DavClient, DavError, Depth, LockInfo, LockScope, PropFind, PropPatch,
    Resource, Timeout, Transfer,
};
use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri};

/// The namespace of the dead property the steps set.
const NAMESPACE: &str = "urn:whitetext-e2e";

/// The body of the file the steps write, the same as the plain scenarios'.
const CONTENT: &str = "whitetext-e2e\n";

/// The longest response body the client reads.
const MAX_BODY: usize = 1 << 20;

/// The quota of the server: half of its tmpfs (`WHITETEXT_DAV_TMPFS` in
/// `tests/e2e/extensions.py`).
const QUOTA: u64 = 8 << 20;

/// How long the whole sequence may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Which steps a server supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    /// `PUT`, `GET`, `MKCOL`, `COPY`, `MOVE` and `DELETE`.
    Basic,
    /// Also `OPTIONS`, properties and locks (compliance class 2).
    Class2,
    /// All steps: also the WebDAV extensions.
    Extensions,
}

impl Profile {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "basic" => Some(Self::Basic),
            "class2" => Some(Self::Class2),
            "extensions" => Some(Self::Extensions),
            _ => None,
        }
    }
}

/// Why a step failed.
#[derive(Debug)]
pub(crate) struct Failure {
    step: &'static str,
    message: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "step {} failed: {}", self.step, self.message)
    }
}

fn fail(step: &'static str, message: impl fmt::Display) -> Failure {
    Failure {
        step,
        message: message.to_string(),
    }
}

/// Serves `root` on `port` until the server stops.
pub(crate) async fn server(http2: bool, port: u16, root: &str) -> std::io::Result<()> {
    let server = Server::builder()
        .http2(http2)
        .bind(("0.0.0.0", port))
        .await?;
    eprintln!("serving {root} with WebDAV on port {port}");
    server.serve(FileSystem::new(root).with_quota(QUOTA)).await
}

/// Runs the steps of `profile` in the collection `url`, writing the name
/// of each step that passed to `out`.
pub(crate) async fn client(
    http2: bool,
    url: &str,
    profile: Profile,
    out: &mut Vec<&'static str>,
) -> Result<(), Failure> {
    let client = Client::builder().http2_prior_knowledge(http2).build();
    let steps = Steps {
        dav: DavClient::new(client.clone()).with_max_body(MAX_BODY),
        client,
        base: url.trim_end_matches('/').to_owned() + "/",
        profile,
        version: if http2 { "HTTP/2" } else { "HTTP/1.1" },
    };
    match tokio::time::timeout(TIMEOUT, steps.run(out)).await {
        Ok(result) => result,
        Err(_) => Err(fail("all", format!("not done within {TIMEOUT:?}"))),
    }
}

struct Steps {
    dav: DavClient,
    client: Client,
    /// The collection, with a final `/`.
    base: String,
    profile: Profile,
    /// The HTTP version of every answer the steps check themselves.
    version: &'static str,
}

impl Steps {
    fn url(&self, name: &str) -> String {
        format!("{}{name}", self.base)
    }

    async fn run(&self, out: &mut Vec<&'static str>) -> Result<(), Failure> {
        let class2 = self.profile != Profile::Basic;
        self.dav
            .mkcol(&self.base, None)
            .await
            .map_err(|error| fail("mkcol", error))?;
        out.push("mkcol");
        if class2 {
            let classes = self
                .dav
                .options(&self.base)
                .await
                .map_err(|error| fail("options", error))?;
            for class in [ComplianceClass::ONE, ComplianceClass::TWO] {
                if !classes.contains(&class) {
                    return Err(fail(
                        "options",
                        format!("no class {class:?} in {classes:?}"),
                    ));
                }
            }
            out.push("options");
        }
        self.expect("put", Method::PUT, "a.txt", None, StatusCode::CREATED)
            .await?;
        out.push("put");
        self.expect_content("get", "a.txt").await?;
        out.push("get");
        if class2 {
            self.properties().await?;
            out.push("propfind");
            self.set_property().await?;
            out.push("proppatch");
            self.get_property().await?;
            out.push("propfind-dead");
        }
        if self.profile == Profile::Extensions {
            self.extensions(out).await?;
        }
        let copied = self
            .dav
            .copy(
                &self.url("a.txt"),
                &self.url("b.txt"),
                Depth::Infinity,
                false,
                None,
            )
            .await
            .map_err(|error| fail("copy", error))?;
        if !self.created(copied) {
            return Err(fail("copy", format!("{copied:?}")));
        }
        out.push("copy");
        let moved = self
            .dav
            .move_to(&self.url("b.txt"), &self.url("c.txt"), false, None)
            .await
            .map_err(|error| fail("move", error))?;
        if !self.created(moved) {
            return Err(fail("move", format!("{moved:?}")));
        }
        out.push("move");
        self.expect_content("get-moved", "c.txt").await?;
        out.push("get-moved");
        self.expect(
            "get-source",
            Method::GET,
            "b.txt",
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;
        out.push("get-source");
        if class2 {
            self.locks(out).await?;
        }
        self.dav
            .delete(&self.base, None)
            .await
            .map_err(|error| fail("delete", error))?;
        out.push("delete");
        self.expect(
            "get-deleted",
            Method::GET,
            "c.txt",
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;
        out.push("get-deleted");
        Ok(())
    }

    /// Whether a `COPY` or `MOVE` to a new destination answered as it
    /// should. nginx answers 204 (No Content) for files, which reads as
    /// [`Transfer::Replaced`], where RFC 4918 §9.8.5 asks for 201
    /// (Created); profile `basic`, nginx's, accepts both (the client
    /// reads no other status as success).
    fn created(&self, transfer: Transfer) -> bool {
        transfer == Transfer::Created || self.profile == Profile::Basic
    }

    /// `PROPFIND` with depth 1: the collection and `a.txt`, its length.
    async fn properties(&self) -> Result<(), Failure> {
        let step = "propfind";
        let resources = self
            .dav
            .resources(&self.base, Depth::One)
            .await
            .map_err(|error| fail(step, error))?;
        if resources.len() != 2 {
            return Err(fail(step, format!("{} resources", resources.len())));
        }
        if !resources.iter().any(|resource| resource.is_collection) {
            return Err(fail(step, format!("no collection in {resources:?}")));
        }
        let file = resources
            .iter()
            .find(|resource| resource.href.ends_with("/a.txt"))
            .ok_or_else(|| fail(step, format!("no a.txt in {resources:?}")))?;
        if file.content_length != Some(CONTENT.len() as u64) || file.is_collection {
            return Err(fail(step, format!("{file:?}")));
        }
        Ok(())
    }

    fn color() -> Name {
        Name::new(NAMESPACE, "color")
    }

    /// `PROPPATCH`: sets the dead property `color` of `a.txt`.
    async fn set_property(&self) -> Result<(), Failure> {
        let set = PropPatch::Set(Element::new(Self::color()).with_text("blue"));
        self.dav
            .proppatch(&self.url("a.txt"), &[set], None)
            .await
            .map(drop)
            .map_err(|error| fail("proppatch", error))
    }

    /// `PROPFIND` of `color`: the value `set_property` gave it.
    async fn get_property(&self) -> Result<(), Failure> {
        let step = "propfind-dead";
        let request = PropFind::Prop(vec![Self::color()]);
        let answer = self
            .dav
            .propfind(&self.url("a.txt"), Depth::Zero, &request)
            .await
            .map_err(|error| fail(step, error))?;
        let value = Resource::list(&answer)
            .iter()
            .find_map(|resource| resource.property(&Self::color()).map(Element::text));
        match value.as_deref() {
            Some("blue") => Ok(()),
            other => Err(fail(step, format!("color {other:?}"))),
        }
    }

    /// Locks `a.txt`: a `PUT` without the token fails with 423 (Locked),
    /// one with it succeeds, then `UNLOCK`.
    async fn locks(&self, out: &mut Vec<&'static str>) -> Result<(), Failure> {
        let file = self.url("a.txt");
        let info = LockInfo {
            scope: LockScope::Exclusive,
            owner: None,
        };
        let granted = self
            .dav
            .lock(&file, &info, Depth::Zero, &[Timeout::Seconds(60)], None)
            .await
            .map_err(|error| fail("lock", error))?;
        let reported = granted
            .discovery
            .0
            .iter()
            .any(|lock| lock.token.as_deref() == Some(granted.token.as_str()));
        if granted.created || !reported {
            return Err(fail("lock", format!("{granted:?}")));
        }
        out.push("lock");
        self.expect("put-locked", Method::PUT, "a.txt", None, StatusCode::LOCKED)
            .await?;
        out.push("put-locked");
        let condition =
            DavClient::lock_if(&granted.token).map_err(|error| fail("put-token", error))?;
        let value = HeaderValue::try_from(condition.to_string())
            .map_err(|_| fail("put-token", "invalid If field"))?;
        self.expect(
            "put-token",
            Method::PUT,
            "a.txt",
            Some(value),
            StatusCode::NO_CONTENT,
        )
        .await?;
        out.push("put-token");
        self.dav
            .unlock(&file, &granted.token)
            .await
            .map_err(|error| fail("unlock", error))?;
        out.push("unlock");
        Ok(())
    }

    /// Sends `method` to the member `name`, with [`CONTENT`] for `PUT`
    /// and `condition` as its `If` field, and checks the status.
    async fn expect(
        &self,
        step: &'static str,
        method: Method,
        name: &str,
        condition: Option<HeaderValue>,
        status: StatusCode,
    ) -> Result<Vec<u8>, Failure> {
        let uri =
            Uri::from_bytes(self.url(name).as_bytes()).map_err(|_| fail(step, "invalid URL"))?;
        let body = if method == Method::PUT {
            Body::full(CONTENT)
        } else {
            Body::empty()
        };
        let mut head = RequestHead::from_uri(method, uri);
        if let Some(condition) = condition {
            head.headers.insert(HeaderName::IF, condition);
        }
        let response = self
            .client
            .request(Request::new(head, body))
            .await
            .map_err(|error| fail(step, DavError::Http(error)))?;
        let answered = response.status();
        let version = response.head.version;
        let body = response
            .body
            .collect_limited(MAX_BODY)
            .await
            .map_err(|error| fail(step, error))?;
        if answered != status {
            return Err(fail(step, format!("{answered}, expected {status}")));
        }
        if version.as_str() != self.version {
            return Err(fail(step, format!("{version}, expected {}", self.version)));
        }
        Ok(body.to_vec())
    }

    /// `GET` of the member `name` answers 200 with [`CONTENT`].
    async fn expect_content(&self, step: &'static str, name: &str) -> Result<(), Failure> {
        let body = self
            .expect(step, Method::GET, name, None, StatusCode::OK)
            .await?;
        if body != CONTENT.as_bytes() {
            return Err(fail(
                step,
                format!("body {:?}", String::from_utf8_lossy(&body)),
            ));
        }
        Ok(())
    }
}
