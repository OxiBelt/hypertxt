//! The groupware server of the peer and what its clients share: CalDAV
//! (RFC 4791) with scheduling (RFC 6638), CardDAV (RFC 6352) and
//! collection synchronization (RFC 6578).
//!
//! `caldav-server <protocol> <port> <root>` serves `root` with
//! [`FileSystem`] and every extension on: the principal [`PRINCIPAL`]
//! with the calendar home [`ALICE_HOME`] and the address book home
//! [`ADDRESSBOOK_HOME`], and scheduling between its calendar user
//! [`ALICE`] and a second one, [`BOB`], whose home is [`BOB_HOME`]. It
//! makes the homes, Inboxes and Outboxes as plain collections first, as
//! [`FileSystem`] asks of the application. The clients
//! ([`crate::caldav`], [`crate::carddav`], [`crate::schedule`]) start
//! from the server's root and find the rest by discovery.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use whitetext::client::{BasicAuthenticator, Client, ProtectionSpace};
use whitetext::server::Server;
use whitetext::webdav::{DavClient, DavError, FileSystem, MultiStatus, Outcome};
use whitetext::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, StatusCode, Uri,
};

use crate::webdav::{Failure, fail};

/// The principal of the server, which every request acts as.
pub(crate) const PRINCIPAL: &str = "/principals/alice/";
/// The calendar home of the principal.
pub(crate) const ALICE_HOME: &str = "/calendars/alice/";
/// The address book home of the principal.
pub(crate) const ADDRESSBOOK_HOME: &str = "/addressbooks/alice/";
/// The calendar home of the second calendar user, who has no principal.
pub(crate) const BOB_HOME: &str = "/calendars/bob/";
/// The calendar user address of the principal.
pub(crate) const ALICE: &str = "mailto:alice@example.com";
/// The calendar user address of the second calendar user.
pub(crate) const BOB: &str = "mailto:bob@example.com";

/// The user and password of the Basic authentication of the Radicale
/// peer (`tests/e2e/peer/radicale.htpasswd`), test values.
const RADICALE_USER: &str = "e2e-user";
const RADICALE_PASSWORD: &str = "e2e-pencil";

/// The longest response body the clients read.
const MAX_BODY: usize = 1 << 20;

/// How long a client command may take.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(60);

/// Serves `root` on `port` with every groupware extension on, after
/// making the collections that the server expects to find.
pub(crate) async fn server(http2: bool, port: u16, root: &str) -> std::io::Result<()> {
    for path in [
        PRINCIPAL,
        "/calendars/alice/inbox/",
        "/calendars/alice/outbox/",
        "/calendars/bob/inbox/",
        "/calendars/bob/outbox/",
        ADDRESSBOOK_HOME,
    ] {
        std::fs::create_dir_all(Path::new(root).join(path.trim_matches('/')))?;
    }
    let files = FileSystem::new(root)
        .with_sync()
        .with_caldav()
        .with_carddav()
        .with_principal(PRINCIPAL)
        .with_calendar_home(ALICE_HOME)
        .with_addressbook_home(ADDRESSBOOK_HOME)
        .with_scheduling(&[ALICE])
        .with_calendar_user(BOB_HOME, &[BOB]);
    let server = Server::builder()
        .http2(http2)
        .bind(("0.0.0.0", port))
        .await?;
    eprintln!("serving {root} with CalDAV and CardDAV on port {port}");
    server.serve(files).await
}

/// The server a client runs against, which decides what it may expect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Peer {
    /// `caldav-server`: no authentication.
    Whitetext,
    /// Radicale, with Basic authentication.
    Radicale,
}

impl Peer {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "whitetext" => Some(Self::Whitetext),
            "radicale" => Some(Self::Radicale),
            _ => None,
        }
    }
}

/// A response read whole.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
}

impl Answer {
    /// The value of the field `name`, as text.
    pub(crate) fn field(&self, name: &str) -> Option<String> {
        let name = HeaderName::try_from(name).ok()?;
        let value = self.headers.get(name)?;
        value.to_str().ok().map(str::to_owned)
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// What the client commands share: the clients, the server's origin and
/// the steps that passed.
pub(crate) struct Session {
    pub(crate) dav: DavClient,
    client: Client,
    /// `http://host:port`, without a final `/`.
    origin: String,
    /// The HTTP version every response must have.
    version: &'static str,
    pub(crate) passed: Vec<&'static str>,
}

impl Session {
    /// A session with the server at `base`, an origin with an optional
    /// final `/`.
    pub(crate) fn new(http2: bool, base: &str, peer: Peer) -> Result<Self, Failure> {
        let origin = base.trim_end_matches('/').to_owned();
        let mut builder = Client::builder().http2_prior_knowledge(http2);
        if peer == Peer::Radicale {
            let space = ProtectionSpace::new(&origin).map_err(|error| fail("setup", error))?;
            let authenticator = BasicAuthenticator::new(space, RADICALE_USER, RADICALE_PASSWORD)
                .map_err(|error| fail("setup", error))?
                .allow_insecure_http(true);
            builder = builder.authenticator(authenticator);
        }
        let client = builder.build();
        Ok(Self {
            dav: DavClient::new(client.clone()).with_max_body(MAX_BODY),
            client,
            origin,
            version: if http2 { "HTTP/2" } else { "HTTP/1.1" },
            passed: Vec::new(),
        })
    }

    /// The URL of `href`, an absolute path or URL as servers write them.
    pub(crate) fn url(&self, href: &str) -> String {
        if href.starts_with('/') {
            format!("{}{href}", self.origin)
        } else {
            href.to_owned()
        }
    }

    /// The absolute path of `url`, a URL of the server.
    pub(crate) fn path<'a>(&self, url: &'a str) -> &'a str {
        url.strip_prefix(self.origin.as_str()).unwrap_or(url)
    }

    /// Records that `step` passed.
    pub(crate) fn pass(&mut self, step: &'static str) {
        self.passed.push(step);
    }

    /// Sends `method` to `url` with `fields` and `body` and reads the
    /// whole answer, which must come in the session's HTTP version.
    pub(crate) async fn send(
        &self,
        step: &'static str,
        method: &str,
        url: &str,
        fields: &[(&str, &str)],
        body: Option<String>,
    ) -> Result<Answer, Failure> {
        let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| fail(step, "invalid URL"))?;
        let method =
            Method::from_bytes(method.as_bytes()).map_err(|_| fail(step, "invalid method"))?;
        let mut head = RequestHead::from_uri(method, uri);
        for (name, value) in fields {
            let name = HeaderName::try_from(*name).map_err(|_| fail(step, "invalid field"))?;
            let value = HeaderValue::try_from(*value).map_err(|_| fail(step, "invalid field"))?;
            head.headers.insert(name, value);
        }
        let body = body.map_or_else(Body::empty, Body::full);
        let response = self
            .client
            .request(Request::new(head, body))
            .await
            .map_err(|error| fail(step, DavError::Http(error)))?;
        let status = response.status();
        let version = response.head.version;
        let headers = response.head.headers.clone();
        let body = response
            .body
            .collect_limited(MAX_BODY)
            .await
            .map_err(|error| fail(step, error))?;
        if version.as_str() != self.version {
            return Err(fail(step, format!("{version}, expected {}", self.version)));
        }
        Ok(Answer {
            status,
            headers,
            body: body.to_vec(),
        })
    }

    /// As [`send`](Self::send), and the answer must have one of
    /// `statuses`.
    pub(crate) async fn expect(
        &self,
        step: &'static str,
        method: &str,
        url: &str,
        fields: &[(&str, &str)],
        body: Option<String>,
        statuses: &[u16],
    ) -> Result<Answer, Failure> {
        let answer = self.send(step, method, url, fields, body).await?;
        if !statuses.contains(&answer.status.as_u16()) {
            return Err(fail(
                step,
                format!(
                    "{}, expected {statuses:?}: {}",
                    answer.status,
                    answer.text()
                ),
            ));
        }
        Ok(answer)
    }

    /// Finds the principal from the server's root, then the first home
    /// that `home` reads from it.
    pub(crate) async fn discover<F, Fut>(&mut self, home: F) -> Result<String, Failure>
    where
        F: FnOnce(DavClient, String) -> Fut,
        Fut: Future<Output = Result<Vec<String>, DavError>>,
    {
        let root = self.url("/");
        let principal = self
            .dav
            .current_user_principal(&root)
            .await
            .map_err(|error| fail("principal", error))?
            .ok_or_else(|| fail("principal", "no DAV:current-user-principal"))?;
        self.pass("principal");
        let principal = self.url(&principal);
        let homes = home(self.dav.clone(), principal)
            .await
            .map_err(|error| fail("home", error))?;
        let home = homes.first().ok_or_else(|| fail("home", "no home set"))?;
        self.pass("home");
        Ok(self.url(home))
    }
}

/// The failure of `step` unless `error` is the status `status`.
pub(crate) fn expect_status(
    step: &'static str,
    result: Result<impl fmt::Debug, DavError>,
    status: u16,
) -> Result<(), Failure> {
    match result {
        Err(DavError::Status { status: got, .. }) if got.as_u16() == status => Ok(()),
        Err(error) => Err(fail(step, format!("{error}, expected {status}"))),
        Ok(value) => Err(fail(step, format!("{value:?}, expected {status}"))),
    }
}

/// The last segment of `href`, the name of a member.
pub(crate) fn member_name(href: &str) -> &str {
    href.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(href)
}

/// The responses of `answer` by member name: the status of each, 200 for
/// a response whose properties all succeeded.
pub(crate) fn statuses(answer: &MultiStatus) -> Vec<(String, u16)> {
    let mut result = Vec::new();
    for response in &answer.responses {
        let status = match &response.outcome {
            Outcome::Status(status) => status.as_u16(),
            Outcome::PropStat(propstats) => propstats
                .iter()
                .map(|propstat| propstat.status.as_u16())
                .find(|status| !(200..300).contains(status))
                .unwrap_or(200),
        };
        for href in &response.hrefs {
            result.push((member_name(href).to_owned(), status));
        }
    }
    result.sort();
    result
}

/// `statuses` of the members of `collection` only, leaving out the
/// response for the collection itself.
pub(crate) fn member_statuses(answer: &MultiStatus, collection: &str) -> Vec<(String, u16)> {
    let own = member_name(collection);
    statuses(answer)
        .into_iter()
        .filter(|(name, _)| name != own)
        .collect()
}

/// The expected statuses, sorted as [`statuses`] returns them.
pub(crate) fn expected(members: &[(&str, u16)]) -> Vec<(String, u16)> {
    let mut result: Vec<_> = members
        .iter()
        .map(|(name, status)| ((*name).to_owned(), *status))
        .collect();
    result.sort();
    result
}
