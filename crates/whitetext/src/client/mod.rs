//! The high-level HTTP client.
//!
//! A [`Client`] sends requests over HTTP/1.1 and keeps a pool of
//! persistent connections per host. Each exchange runs in a Tokio task
//! that streams the request body out and the response body in, so a
//! response is returned as soon as its head arrives.
//!
//! Content is never buffered whole: each piece of a streamed request body
//! is written when the caller sends it, and each piece of the response is
//! handed out as it is read, while the request is still being sent if the
//! server answers early. Over HTTP/1.1 the response keeps being read while
//! request output waits to be written, so a server that echoes the request
//! cannot stall the exchange. A request and its response can therefore
//! carry a bidirectional exchange, which `Incremental: ?1` (RFC 10036, the
//! `whitetext::incremental` module) asks intermediaries to preserve.
//!
//! Only connecting has a time limit: wrap a request or a body read in
//! `tokio::time::timeout` to bound the rest. Dropping the request future
//! or the response body closes the connection. Idle pooled connections
//! are dropped when a later request to the same host finds them expired.
//!
//! With the `h2` feature, [`Builder::http2_prior_knowledge`] makes the
//! client speak HTTP/2 over cleartext (`h2c`) instead: requests to a host
//! share one connection, which a task of its own drives, and dropping the
//! request future or the response body resets only that request's
//! stream. The connection closes after the idle timeout, or when the
//! server sends `GOAWAY`. The HTTP/1.1 `Upgrade` to `h2c` is not used.
//!
//! With the `alt-svc` feature, the client keeps the alternative services
//! that servers advertise (RFC 7838), which [`Client::alternatives`]
//! returns; it does not connect to them, which needs TLS.
//!
//! With the `extended-connect` feature and HTTP/2, a `CONNECT` request
//! with a [`RequestHead::protocol`], such as `websocket`, is an extended
//! `CONNECT` (RFC 8441): it waits for the server's settings and fails with
//! `SendError::ExtendedConnectDisabled` if the server does not accept it.
//! After a 2xx response, the request body carries the tunnel's data to
//! the server and the response body the data from it; finishing the
//! request body closes the client's direction. Dropping the response body
//! resets the stream with `CANCEL`, which ends both directions. HTTP/1.1
//! cannot carry a protocol, so the request fails there.
//!
//! With the `basic`, `bearer` and `digest-auth` features,
//! [`BasicAuthenticator`], [`BearerAuthenticator`] and
//! [`DigestAuthenticator`] answer the challenges of those schemes (RFC
//! 7617, RFC 6750, RFC 7616) for one [`ProtectionSpace`] through
//! [`Builder::authenticator`]. An [`Authenticator`] of the `auth` feature
//! that needs several round trips, or checks the server's proof in the
//! final response, drives each request through an [`AuthSession`]: with
//! the `scram` feature, [`ScramAuthenticator`] runs the two round trips
//! of SCRAM (RFC 7804) that way, and fails a request whose exchange
//! started but whose response does not prove that the server holds the
//! user's keys (a response to a request the server never challenged
//! proves nothing). With the `mutual` feature, [`MutualAuthenticator`]
//! does the same for Mutual authentication (RFC 8120), and keeps the
//! sessions it establishes so that later requests in their realm take one
//! round trip.
//!
//! With the `ws` feature, [`Client::websocket`] opens WebSocket
//! connections ([`crate::websocket`]); other protocol switches (101
//! responses, plain `CONNECT` tunnels over HTTP/1.1) end the exchange.
//!
//! ```no_run
//! use whitetext::client::Client;
//! use whitetext::{Body, Method, Request, RequestHead, Uri};
//!
//! # async fn run() -> Result<(), whitetext::Error> {
//! let client = Client::new();
//! let uri: Uri = "http://127.0.0.1:8080/upload".parse().map_err(|_| {
//!     whitetext::Error::from(whitetext::ErrorKind::InvalidUri)
//! })?;
//! let request = Request::new(RequestHead::from_uri(Method::POST, uri), Body::from("data"));
//! let response = client.request(request).await?;
//! assert!(response.status().is_success());
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "alt-svc")]
mod alt_svc;
#[cfg(feature = "auth")]
mod auth;
#[cfg(feature = "basic")]
mod basic;
#[cfg(feature = "bearer")]
mod bearer;
#[cfg(feature = "bhttp")]
mod bhttp;
#[cfg(feature = "cache")]
mod cache;
#[cfg(feature = "capsule")]
mod capsule;
#[cfg(feature = "connect-tcp")]
mod connect_tcp;
#[cfg(feature = "connect-udp")]
mod connect_udp;
#[cfg(feature = "cookie")]
mod cookie;
#[cfg(feature = "digest-auth")]
mod digest;
mod exchange;
#[cfg(feature = "h2")]
mod h2;
#[cfg(feature = "mutual")]
mod mutual;
mod pool;
#[cfg(feature = "redirect")]
mod redirect;
#[cfg(feature = "scram")]
mod scram;
#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "digest-auth",
    feature = "mutual",
    feature = "scram"
))]
mod space;
#[cfg(feature = "resumable-upload")]
mod upload;
#[cfg(feature = "ws")]
mod websocket;
#[cfg(feature = "well-known")]
mod well_known;

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead, Scheme, Uri,
    Version,
};
use whitetext_h1::Limits;
use whitetext_h1::conn::ClientConnection;

use crate::body::Body;
use crate::error::{Error, ErrorKind};
use pool::{Key, Pool};

#[cfg(feature = "auth")]
pub use auth::{AuthError, AuthSession, Authenticator, Completed, MAX_ROUNDS, Unauthorized};
#[cfg(feature = "basic")]
pub use basic::BasicAuthenticator;
#[cfg(feature = "bearer")]
pub use bearer::BearerAuthenticator;
#[cfg(feature = "cache")]
pub use cache::MemoryCache;
#[cfg(feature = "cookie")]
pub use cookie::CookieJar;
#[cfg(feature = "digest-auth")]
pub use digest::DigestAuthenticator;
#[cfg(feature = "mutual")]
pub use mutual::MutualAuthenticator;
#[cfg(feature = "redirect")]
pub use redirect::{RedirectAttempt, RedirectPolicy};
#[cfg(feature = "scram")]
pub use scram::ScramAuthenticator;
#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "digest-auth",
    feature = "mutual",
    feature = "scram"
))]
pub use space::ProtectionSpace;
#[cfg(feature = "resumable-upload")]
pub use upload::{UploadError, UploadOptions};

/// What the caller of [`Client::request_with_informational`] does with
/// interim responses.
type OnInformational = Arc<dyn Fn(ResponseHead) + Send + Sync>;

/// Where the response to a request came from.
#[cfg_attr(
    not(all(feature = "cache", feature = "auth")),
    allow(dead_code, reason = "only the cache answers, and only sessions ask")
)]
enum Source {
    /// The server, with what stores the response in the cache if it may
    /// be stored.
    Network(Option<Commit>),
    /// The cache, on its own: a stored response, or a `504` for
    /// `only-if-cached`.
    Stored,
    /// The cache, with a stored response that the server confirmed with
    /// a `304`.
    Revalidated(Confirmation),
}

impl Source {
    /// Takes the response: the cache may store it, or take the fields of
    /// the `304` that confirmed a stored one. Dropped instead, it changes
    /// nothing in the cache.
    fn commit(self) {
        match self {
            Self::Network(Some(commit)) => commit(),
            Self::Revalidated(confirmation) => (confirmation.commit)(),
            Self::Network(None) | Self::Stored => {}
        }
    }
}

/// What a response changes in the cache once the caller takes it.
type Commit = Box<dyn FnOnce() + Send>;

/// The `304` with which the server confirmed a stored response, and the
/// update of the stored response that it brings.
#[cfg_attr(
    not(all(feature = "cache", feature = "auth")),
    allow(dead_code, reason = "only sessions read the head")
)]
struct Confirmation {
    head: ResponseHead,
    commit: Commit,
}

/// Client settings.
#[derive(Clone, Debug)]
struct Config {
    limits: Limits,
    connect_timeout: Option<Duration>,
    idle_timeout: Duration,
    max_idle_per_host: usize,
    user_agent: Option<HeaderValue>,
    /// The HTTP/2 settings, when requests use `h2c` with prior knowledge.
    #[cfg(feature = "h2")]
    http2: Option<whitetext_h2::Config>,
    /// Answers `401` challenges.
    #[cfg(feature = "auth")]
    authenticator: Option<auth::Shared>,
    /// The most redirects a request follows; 0 follows none.
    #[cfg(feature = "redirect")]
    max_redirects: usize,
    /// Decides which redirects are followed.
    #[cfg(feature = "redirect")]
    redirect_policy: Option<redirect::Shared>,
    /// Answers requests from stored responses.
    #[cfg(feature = "cache")]
    cache: Option<MemoryCache>,
    /// How many origins the cache of alternative services holds.
    #[cfg(feature = "alt-svc")]
    alt_svc_origins: usize,
    /// Stores the cookies of responses and adds them to requests.
    #[cfg(feature = "cookie")]
    cookie_jar: Option<CookieJar>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::DEFAULT,
            connect_timeout: Some(Duration::from_secs(10)),
            idle_timeout: Duration::from_secs(90),
            max_idle_per_host: 8,
            user_agent: Some(HeaderValue::from_static(concat!(
                "whitetext/",
                env!("CARGO_PKG_VERSION")
            ))),
            #[cfg(feature = "h2")]
            http2: None,
            #[cfg(feature = "auth")]
            authenticator: None,
            #[cfg(feature = "redirect")]
            max_redirects: 0,
            #[cfg(feature = "redirect")]
            redirect_policy: None,
            #[cfg(feature = "cache")]
            cache: None,
            #[cfg(feature = "alt-svc")]
            alt_svc_origins: 256,
            #[cfg(feature = "cookie")]
            cookie_jar: None,
        }
    }
}

/// Builds a [`Client`].
#[derive(Debug, Default)]
pub struct Builder {
    config: Config,
}

impl Builder {
    /// The limits on what a server can make a connection buffer.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.config.limits = limits;
        self
    }

    /// How long connecting may take (default 10 s; `None` for no limit).
    /// For a WebSocket over HTTP/1.1, which resolves the host itself to
    /// open one connection at a time to each address (RFC 6455 §4.1), it
    /// bounds resolving and each address's attempt separately.
    pub fn connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.config.connect_timeout = timeout;
        self
    }

    /// How long an idle connection stays in the pool (default 90 s).
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.config.idle_timeout = timeout;
        self
    }

    /// The most idle connections kept per host (default 8; 0 disables
    /// reuse).
    pub fn max_idle_per_host(mut self, max: usize) -> Self {
        self.config.max_idle_per_host = max;
        self
    }

    /// The `User-Agent` added to requests that have none (default
    /// `whitetext/<version>`; `None` to add none).
    pub fn user_agent(mut self, value: Option<HeaderValue>) -> Self {
        self.config.user_agent = value;
        self
    }

    /// Whether requests use HTTP/2 over cleartext (`h2c`) with prior
    /// knowledge (default off): the client sends the HTTP/2 preface at
    /// once, so every server it talks to must speak HTTP/2. Requests to a
    /// host share one connection, as many at a time as the server allows.
    /// `limits`, `max_idle_per_host` and the HTTP/1.1 retry do not apply.
    /// A request that a closing connection did not send goes to a new one,
    /// and a request the server refused unprocessed (`REFUSED_STREAM`, or
    /// above the last stream of `GOAWAY`) is sent once more if its body is
    /// in memory and at most 64 KiB.
    #[cfg(feature = "h2")]
    pub fn http2_prior_knowledge(mut self, enabled: bool) -> Self {
        let current = self.config.http2.take();
        self.config.http2 = if enabled {
            Some(current.unwrap_or_default())
        } else {
            None
        };
        self
    }

    /// The HTTP/2 settings and limits, and turns HTTP/2 with prior
    /// knowledge on. Over `h2c` a client MUST ignore `ORIGIN` frames
    /// (RFC 8336 §2.2), so `Config::initial_origin` is cleared.
    #[cfg(feature = "h2")]
    #[cfg_attr(not(feature = "origin-frame"), allow(unused_mut))]
    pub fn http2_config(mut self, mut config: whitetext_h2::Config) -> Self {
        #[cfg(feature = "origin-frame")]
        {
            config.initial_origin = None;
        }
        self.config.http2 = Some(config);
        self
    }

    /// Follows up to `max` redirects (`301`, `302`, `303`, `307`, `308`,
    /// RFC 9110 §15.4) for each request, returning the last response; 0,
    /// the default, follows none. A request that ran out of redirects
    /// returns the last redirect response.
    ///
    /// A redirect to a scheme the client does not support, a `Location`
    /// that is missing or invalid, and a `307` or `308` for a request whose
    /// body is not held in memory are not followed: the redirect response
    /// is returned. When the origin changes, `Authorization`,
    /// `Proxy-Authorization`, cookies and `Host` are not sent to the new
    /// one; a `303` (and a `301` or `302` for `POST`) turns the request
    /// into a `GET` without content
    /// ([`Redirect::apply`](crate::redirect::Redirect::apply)). Other
    /// fields are sent on: a [`RedirectPolicy`] removes the ones that must
    /// not reach another origin. With redirects on, a body held in memory
    /// is kept for sending it again, shared until it is sent.
    #[cfg(feature = "redirect")]
    pub fn follow_redirects(mut self, max: usize) -> Self {
        self.config.max_redirects = max;
        self
    }

    /// Asks `policy` before following each redirect
    /// ([`follow_redirects`](Self::follow_redirects)): it can refuse it or
    /// change the next request. Without one, every redirect to `http` is
    /// followed, up to the limit.
    #[cfg(feature = "redirect")]
    pub fn redirect_policy(mut self, policy: impl RedirectPolicy + 'static) -> Self {
        self.config.redirect_policy = Some(redirect::Shared(Arc::new(policy)));
        self
    }

    /// Answers the challenges of `401 Unauthorized` responses: the request
    /// is sent again with the credentials `authenticator` returns (RFC
    /// 9110 §11.6.2), if its body is held in memory: once, or over as many
    /// round trips as the authenticator's [`AuthSession`] takes. Off by
    /// default.
    ///
    /// The authenticator must scope its credentials to the origin and realm
    /// they are for ([`Authenticator`]). With an authenticator, the client
    /// keeps a reference to every body held in memory until the response
    /// head arrives, so that it can send it again; the data is shared
    /// while it is kept and copied when it is sent.
    #[cfg(feature = "auth")]
    pub fn authenticator(mut self, authenticator: impl Authenticator + 'static) -> Self {
        self.config.authenticator = Some(auth::Shared(Arc::new(authenticator)));
        self
    }

    /// Keeps cookies in `jar` (draft-ietf-httpbis-rfc6265bis-22): the
    /// cookies that responses set, interim ones excepted, are stored, and
    /// each request that has no `Cookie` field gets one with the jar's
    /// cookies for its target. Each redirect hop and each attempt after a
    /// challenge stores and gets cookies on its own; responses from the
    /// cache set none. WebSocket handshakes use the jar too, including
    /// the cookies of a valid 101 (Switching Protocols) response;
    /// tunnels (`open_tunnel` and `connect_udp`, and any other `CONNECT`
    /// request) do not. Binary requests (`send_binary`) do, as they
    /// use the client's other settings: a gateway that relays requests of
    /// several parties should send them with a client without a jar.
    #[cfg(feature = "cookie")]
    pub fn cookie_jar(mut self, jar: CookieJar) -> Self {
        self.config.cookie_jar = Some(jar);
        self
    }

    /// Answers requests from `cache` when it can, revalidating and storing
    /// responses as RFC 9111 allows ([`MemoryCache`]). Off by default.
    /// Each hop of a redirect and each attempt after a challenge goes
    /// through the cache on its own.
    #[cfg(feature = "cache")]
    pub fn cache(mut self, cache: MemoryCache) -> Self {
        self.config.cache = Some(cache);
        self
    }

    /// How many origins the client keeps the alternative services of
    /// (RFC 7838, default 256; 0 keeps none). See [`Client::alternatives`].
    #[cfg(feature = "alt-svc")]
    pub fn alt_svc_origins(mut self, max: usize) -> Self {
        self.config.alt_svc_origins = max;
        self
    }

    /// The client.
    pub fn build(self) -> Client {
        Client {
            inner: Arc::new(Inner {
                pool: Pool::new(self.config.max_idle_per_host, self.config.idle_timeout),
                #[cfg(feature = "h2")]
                h2: h2::Connections::default(),
                #[cfg(feature = "alt-svc")]
                alt_svc: Arc::new(alt_svc::Known::new(self.config.alt_svc_origins)),
                #[cfg(feature = "ws")]
                websockets: websocket::Pending::default(),
                config: self.config,
            }),
        }
    }
}

/// An HTTP client. Cloning it is cheap and shares the connection pool.
#[derive(Clone, Debug)]
pub struct Client {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: Config,
    pool: Pool,
    #[cfg(feature = "h2")]
    h2: h2::Connections,
    #[cfg(feature = "alt-svc")]
    alt_svc: Arc<alt_svc::Known>,
    /// The addresses that WebSocket handshakes are connecting to.
    #[cfg(feature = "ws")]
    websockets: websocket::Pending,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// A client with the default settings.
    pub fn new() -> Self {
        Builder::default().build()
    }

    /// A builder of a client with non-default settings.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Sends a `GET` request for `uri`.
    pub async fn get(&self, uri: &str) -> Result<Response<Body>, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let head = RequestHead::from_uri(Method::GET, uri);
        self.request(Request::new(head, Body::empty())).await
    }

    /// Sends a `QUERY` request (RFC 10008) for `uri` whose content, of
    /// media type `content_type`, describes the query.
    ///
    /// QUERY is safe and idempotent: when `content` is held in memory, the
    /// request is sent again on a new connection if a pooled one turns out
    /// to be closed, as [`request`](Self::request) does for any idempotent
    /// request; a streamed `content` is not retried. `Content-Type` is
    /// required: a server must refuse a QUERY request without one
    /// (RFC 10008 §2).
    pub async fn query(
        &self,
        uri: &str,
        content_type: HeaderValue,
        content: impl Into<Body>,
    ) -> Result<Response<Body>, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let mut head = RequestHead::from_uri(Method::QUERY, uri);
        head.headers.insert(HeaderName::CONTENT_TYPE, content_type);
        self.request(Request::new(head, content.into())).await
    }

    /// Sends `request` and returns the response once its head arrives; its
    /// body streams in as it is read.
    ///
    /// The request needs an `http` scheme and an authority. `Host`,
    /// `User-Agent` and the body framing (`Content-Length` for a body of
    /// known length, chunked otherwise) are added when absent. The chunked
    /// coding assumes an HTTP/1.1 server (RFC 9112 §6.1); for a server
    /// that may only speak HTTP/1.0, send a body of known length. A request
    /// whose body is held in memory is sent again, once, on a new
    /// connection when a pooled connection turns out to be closed before
    /// any response arrives, if its method is idempotent (RFC 9110 §9.2.2):
    /// the server may have acted on the first attempt.
    ///
    /// With an authenticator (`Builder::authenticator`, feature `auth`), a
    /// `401` response whose challenges it answers is dropped and the
    /// request sent again with the credentials in `Authorization`: once,
    /// or as many times as the authenticator's session takes, up to four
    /// (`client::MAX_ROUNDS`). A session that refuses the final response
    /// (a wrong proof of the server in `Authentication-Info`, say) fails
    /// the request with `ErrorKind::Authentication`.
    /// With `Builder::follow_redirects` (feature `redirect`), redirects are
    /// followed, each hop answering challenges on its own.
    ///
    /// A `CONNECT` request must have an empty body and no framing fields
    /// (RFC 9110 §9.3.6). Over HTTP/1.1, protocol switches are not taken: a
    /// 101 (Switching Protocols) response or a 2xx response to `CONNECT`
    /// ends the exchange with an empty body and the connection is dropped,
    /// so no data of another protocol is ever sent optimistically
    /// (RFC 9931), and the connection of a refused `CONNECT` is not reused.
    /// With HTTP/2 prior knowledge, `CONNECT` is not supported, except an
    /// extended `CONNECT` with the `extended-connect` feature (RFC 8441),
    /// whose body is the tunnel's data (see the module docs).
    pub async fn request(&self, request: Request<Body>) -> Result<Response<Body>, Error> {
        self.route(request, None).await
    }

    /// Sends `request` as [`request`](Self::request) does, and calls
    /// `on_informational` with each interim (1xx) response that comes
    /// before the final one, such as 103 (Early Hints, RFC 8297), whose
    /// `Link` fields name resources worth loading while the server
    /// prepares its answer.
    ///
    /// `on_informational` runs on the task that drives the connection, so
    /// it should return quickly and must not panic: in HTTP/2 that task
    /// carries every request to the host, and a panic fails them all.
    /// Nothing limits how many interim responses a server sends, so a
    /// callback that keeps them should bound what it keeps (for example
    /// with a bounded channel and `try_send`). 100 (Continue) is passed on
    /// too. When the request is sent again (see [`request`](Self::request):
    /// after a stale connection, a challenge or a redirect), interim
    /// responses to every attempt are passed on; a response the cache
    /// answers has none.
    pub async fn request_with_informational<F>(
        &self,
        request: Request<Body>,
        on_informational: F,
    ) -> Result<Response<Body>, Error>
    where
        F: Fn(ResponseHead) + Send + Sync + 'static,
    {
        let on_informational: OnInformational = Arc::new(on_informational);
        self.route(request, Some(&on_informational)).await
    }

    /// Sends `request`, following redirects if they are to be followed.
    async fn route(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "redirect")]
        if self.inner.config.max_redirects > 0 {
            return self
                .follow(request, self.inner.config.max_redirects, on_informational)
                .await;
        }
        self.authenticated(request, on_informational).await
    }

    /// Sends `request`, answering challenges if an authenticator is set.
    async fn authenticated(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "auth")]
        if let Some(authenticator) = &self.inner.config.authenticator {
            return auth::exchange(self, &*authenticator.0, request, on_informational).await;
        }
        let (response, source) = self.send(request, on_informational).await?;
        source.commit();
        Ok(response)
    }

    /// Sends `request` through the cache, if there is one, with where the
    /// response came from.
    async fn send(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<(Response<Body>, Source), Error> {
        // Cookies go in before the cache looks at the request, since a
        // stored response may vary on them.
        #[cfg(feature = "cookie")]
        let request = {
            let (mut head, body) = request.into_parts();
            self.add_cookies(&mut head);
            Request::new(head, body)
        };
        #[cfg(feature = "cache")]
        if let Some(cache) = &self.inner.config.cache {
            return cache::send(self, cache, request, on_informational).await;
        }
        self.transmit(request, on_informational)
            .await
            .map(|response| (response, Source::Network(None)))
    }

    /// Sends `request` to the server.
    async fn transmit(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let (mut head, body) = request.into_parts();
        #[cfg(feature = "cookie")]
        let cookie_target = self.cookie_target(&head);
        let key = self.prepare(&mut head, &body)?;
        let response = self.dispatch(&key, head, body, on_informational).await;
        #[cfg(feature = "cookie")]
        if let Ok(response) = &response {
            self.store_cookies(cookie_target.as_ref(), &response.head);
        }
        // A 419 (Purpose Declined) is not for display: its content, which
        // should be empty, is discarded (draft-ietf-httpbis-pre-denied-01
        // §2). Dropping a body the server did send closes the connection.
        #[cfg(feature = "pre-denied")]
        let response = response.map(|mut response| {
            if whitetext_core::pre_denied::discards_content(response.status()) {
                response.body = Body::empty();
            }
            response
        });
        #[cfg(feature = "alt-svc")]
        if let Ok(response) = &response {
            self.inner
                .alt_svc
                .record_response(&alt_svc::origin_of(&key), &response.head);
        }
        response
    }

    /// The fresh alternative services that the origin of `uri` advertised
    /// (RFC 7838), the most preferred first: from the `Alt-Svc` field of
    /// its responses other than 421 (Misdirected Request), and over HTTP/2
    /// from `ALTSVC` frames for it. The client does not use them, since
    /// that needs a TLS certificate valid for the origin (§2.1); they are
    /// there for the application to see.
    #[cfg(feature = "alt-svc")]
    pub fn alternatives(&self, uri: &Uri) -> Vec<whitetext_core::alt_svc::Alternative> {
        match (uri.scheme(), uri.authority()) {
            (Some(scheme), Some(authority)) => self
                .inner
                .alt_svc
                .get(&whitetext_core::alt_svc::origin(scheme, authority)),
            _ => Vec::new(),
        }
    }

    /// Forgets the alternative services not marked `persist`, as a client
    /// should when its network changes (RFC 7838 §2.2).
    #[cfg(feature = "alt-svc")]
    pub fn network_changed(&self) {
        self.inner.alt_svc.network_changed();
    }

    /// Sends a prepared request to the server.
    async fn dispatch(
        &self,
        key: &Key,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "h2")]
        if let Some(config) = &self.inner.config.http2 {
            let connector = h2::Connector {
                connect_timeout: self.inner.config.connect_timeout,
                config: config.clone(),
                idle_timeout: self.inner.config.idle_timeout,
                #[cfg(feature = "alt-svc")]
                alt_svc: self.inner.alt_svc.clone(),
            };
            return self
                .inner
                .h2
                .send(key, head, body, &connector, on_informational.cloned())
                .await;
        }
        let retry = if head.method.is_idempotent() {
            body.try_clone()
        } else {
            None
        };
        let (pooled, reused) = match self.inner.pool.take(key) {
            Some(pooled) => (pooled, true),
            None => (self.connect(key).await?, false),
        };
        let retry_head = retry.as_ref().map(|_| head.clone());
        let result = exchange::run(
            pooled,
            Request::new(head, body),
            self.pool_slot(key),
            on_informational.cloned(),
        )
        .await;
        match (result, retry, retry_head) {
            (Err(error), Some(body), Some(head)) if reused && exchange::is_stale(&error) => {
                let pooled = self.connect(key).await?;
                let request = Request::new(head, body);
                exchange::run(
                    pooled,
                    request,
                    self.pool_slot(key),
                    on_informational.cloned(),
                )
                .await
            }
            (result, _, _) => result,
        }
    }

    fn pool_slot(&self, key: &Key) -> pool::Slot {
        pool::Slot::new(Arc::downgrade(&self.inner), key.clone())
    }

    /// Checks the target and adds the fields the request needs.
    fn prepare(&self, head: &mut RequestHead, body: &Body) -> Result<Key, Error> {
        match &head.scheme {
            Some(scheme) if *scheme == Scheme::HTTP => {}
            Some(_) => return Err(ErrorKind::UnsupportedScheme.into()),
            None => return Err(ErrorKind::InvalidUri.into()),
        }
        let authority = head.authority.as_ref().ok_or(ErrorKind::InvalidUri)?;
        let host = authority.host();
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let key = Key {
            host: host.to_ascii_lowercase(),
            port: authority.port().unwrap_or(80),
        };
        head.version = Version::Http11;
        if let Some(agent) = &self.inner.config.user_agent
            && !head.headers.contains(HeaderName::USER_AGENT)
        {
            head.headers.append(HeaderName::USER_AGENT, agent.clone());
        }
        // A CONNECT request has no content (RFC 9110 §9.3.6); data meant for
        // the tunnel waits for the 2xx response (RFC 9931 §8), which this
        // client does not take: it is refused before any connection. An
        // extended CONNECT (RFC 8441) is HTTP/2 only, where the stream's
        // DATA frames carry the tunnel (RFC 9113 §8.5); HTTP/1.1, which
        // RFC 9931 is about, refuses its protocol.
        if head.method == Method::CONNECT
            && head.protocol.is_none()
            && (body.length() != Some(0)
                || head.headers.contains(HeaderName::CONTENT_LENGTH)
                || head.headers.contains(HeaderName::TRANSFER_ENCODING))
        {
            return Err(whitetext_h1::Error::from(whitetext_h1::ErrorKind::User(
                whitetext_h1::UserError::InvalidHead,
            ))
            .into());
        }
        if !head.headers.contains(HeaderName::CONTENT_LENGTH)
            && !head.headers.contains(HeaderName::TRANSFER_ENCODING)
        {
            match body.length() {
                // Methods without body semantics send no framing fields
                // for an empty body (RFC 9110 §8.6).
                Some(0)
                    if matches!(
                        head.method,
                        Method::GET
                            | Method::HEAD
                            | Method::DELETE
                            | Method::OPTIONS
                            | Method::TRACE
                            | Method::CONNECT
                    ) => {}
                Some(length) => head
                    .headers
                    .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length)),
                None => head.headers.append(
                    HeaderName::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                ),
            }
        }
        Ok(key)
    }

    async fn connect(&self, key: &Key) -> Result<pool::Pooled, Error> {
        let connect = TcpStream::connect((key.host.as_str(), key.port));
        let stream = match self.inner.config.connect_timeout {
            Some(timeout) => tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| ErrorKind::Timeout)??,
            None => connect.await?,
        };
        Ok(self.pooled(stream))
    }

    /// A new HTTP/1.1 connection over `stream`.
    fn pooled(&self, stream: TcpStream) -> pool::Pooled {
        let _ = stream.set_nodelay(true);
        pool::Pooled {
            io: stream,
            conn: ClientConnection::with_options(
                self.inner.config.limits,
                whitetext_h1::write::TargetForm::Origin,
            ),
        }
    }
}

#[cfg(all(test, feature = "origin-frame"))]
mod tests {
    #[test]
    fn h2c_ignores_origin_frames() {
        let mut config = whitetext_h2::Config::default();
        config.initial_origin = Some("https://example.com".into());
        let builder = super::Client::builder().http2_config(config);
        let http2 = builder.config.http2.as_ref();
        assert!(http2.is_some_and(|c| c.initial_origin.is_none()));
    }
}
