//! The high-level HTTP server.
//!
//! A [`Server`] accepts TCP connections and answers each request with a
//! [`Service`]: an async function from a [`Request`] to a [`Response`].
//! Each connection runs in its own Tokio task and speaks HTTP/1.1 through
//! the state machine of `whitetext-h1`, with persistent connections,
//! streamed bodies in both directions and time limits against idle and
//! slow peers.
//!
//! With the `h2` feature, connections may also speak HTTP/2 over
//! cleartext (`h2c`, see [`Builder::http2`]): a connection that starts
//! with the HTTP/2 preface (prior knowledge), or an HTTP/1.1 request
//! without content that asks for `Upgrade: h2c`, continues in HTTP/2,
//! where requests are served concurrently on one connection. Bytes that
//! are not the preface are served as HTTP/1.1, so a malformed preface
//! gets an HTTP/1.1 answer rather than `GOAWAY`. With the `priority`
//! feature, HTTP/2 responses are sent in the order of their priorities
//! (RFC 9218): the client's `Priority` field and `PRIORITY_UPDATE` frames,
//! refined by a `Priority` field the service sets in the response.
//!
//! With the `forwarded` feature, [`Builder::forwarded`] adds an element
//! for the connection to the `Forwarded` field of every request (RFC
//! 7239), as a reverse proxy in front of other servers does.
//!
//! With the `cdn-loop` feature, [`DetectCdnLoop`] refuses requests that
//! looped back through a CDN (RFC 8586) and adds the CDN's `CDN-Loop`
//! entry to the others.
//!
//! With the `well-known` feature, [`WellKnownRoutes`] serves well-known
//! URIs (RFC 8615) with documents or handlers of their own.
//!
//! With the `query` feature, [`query`] checks QUERY requests (RFC 10008)
//! and builds the responses that refuse them.
//!
//! With the `basic`, `bearer`, `digest-auth`, `scram` and `mutual`
//! features, [`RequireBasic`], [`RequireBearer`], [`RequireDigest`],
//! [`RequireScram`] and [`RequireMutual`] wrap an
//! [`AuthenticatedService`] so that only requests with credentials of
//! that scheme (RFC 7617, RFC 6750, RFC 7616, RFC 7804, RFC 8120) that a
//! caller's check accepts reach it; others get the scheme's challenge.
//!
//! Request and response bodies are never buffered whole: a service reads
//! the request content as it arrives and can send its response, and
//! stream it, before the request ends, which is how a message marked
//! `Incremental: ?1` (RFC 10036) is served. Over HTTP/1.1 the request is
//! read on while the response is written, as long as the client reads the
//! response; a client that writes its whole request before reading
//! anything stalls an exchange larger than the transport's buffers. A
//! server that refuses to work that way answers instead with the refusal of
//! `whitetext::incremental::refusal`, with the `incremental` feature.
//!
//! A request that expects `100-continue` gets the 100 response only when
//! the service starts reading its body; a service that answers without
//! reading it refuses the body, and the connection then closes. Other
//! interim responses, such as 103 (Early Hints), go through the request's
//! [`Informational`] sender.
//!
//! Limits to keep in mind: there is no time limit on writing a response
//! to a peer that stops reading, nor on receiving a request body, and no
//! cap on the number of connections. A streamed response to an HTTP/1.0
//! client is delimited by the connection close, so if its body fails the
//! client cannot tell the response was cut short.
//!
//! ```no_run
//! use whitetext::server::Server;
//! use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
//!
//! # async fn run() -> std::io::Result<()> {
//! let server = Server::bind("127.0.0.1:8080").await?;
//! server
//!     .serve(|request: Request<Body>| async move {
//!         let path = request.head.path.as_ref().map_or("", |p| p.path());
//!         let body = Body::from(format!("hello from {path}\n"));
//!         Response::new(ResponseHead::new(StatusCode::OK), body)
//!     })
//!     .await
//! # }
//! ```

#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "digest-auth",
    feature = "mutual",
    feature = "scram"
))]
mod auth;
#[cfg(feature = "basic")]
mod basic;
#[cfg(feature = "bearer")]
mod bearer;
#[cfg(feature = "cdn-loop")]
mod cdn_loop;
#[cfg(feature = "conditional")]
mod conditional;
mod conn;
#[cfg(feature = "connect-tcp")]
mod connect_tcp;
#[cfg(feature = "connect-udp")]
mod connect_udp;
#[cfg(feature = "digest-auth")]
mod digest;
#[cfg(feature = "early-data")]
mod early_data;
#[cfg(feature = "forwarded")]
mod forwarded;
#[cfg(feature = "h2")]
mod h2;
mod informational;
#[cfg(feature = "mutual")]
mod mutual;
#[cfg(feature = "negotiation")]
mod negotiation;
#[cfg(feature = "pre-denied")]
mod pre_denied;
#[cfg(feature = "query")]
pub mod query;
#[cfg(feature = "range")]
mod range;
#[cfg(feature = "scram")]
mod scram;
#[cfg(feature = "resumable-upload")]
mod upload;
#[cfg(feature = "well-known")]
mod well_known;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use whitetext_core::{Request, RequestHead, Response};
use whitetext_h1::Limits;

use crate::body::Body;

#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "digest-auth",
    feature = "mutual",
    feature = "scram"
))]
pub use auth::AuthenticatedService;
#[cfg(feature = "basic")]
pub use basic::{BasicLogin, RequireBasic};
#[cfg(feature = "bearer")]
pub use bearer::RequireBearer;
#[cfg(feature = "cdn-loop")]
pub use cdn_loop::DetectCdnLoop;
#[cfg(feature = "conditional")]
pub use conditional::check_preconditions;
pub use conn::serve_connection;
#[cfg(feature = "connect-tcp")]
pub use connect_tcp::TcpProxy;
#[cfg(feature = "connect-udp")]
pub use connect_udp::UdpProxy;
#[cfg(feature = "digest-auth")]
pub use digest::{DEFAULT_MAX_NONCES, NONCE_COUNT_WINDOW, RequireDigest};
#[cfg(feature = "early-data")]
pub use early_data::RejectEarlyData;
#[cfg(feature = "forwarded")]
pub use forwarded::{Disclose, Forwarding, Incoming};
pub use informational::Informational;
#[cfg(feature = "mutual")]
pub use mutual::{DEFAULT_MAX_MUTUAL_SESSIONS, RequireMutual};
#[cfg(feature = "negotiation")]
pub use negotiation::choose_media_type;
#[cfg(feature = "pre-denied")]
pub use pre_denied::DeclinePurpose;
#[cfg(feature = "range")]
pub use range::{MAX_RANGES, respond_with_ranges};
#[cfg(feature = "scram")]
pub use scram::{DEFAULT_MAX_SESSIONS, MAX_CLIENT_FIRST_LEN, RequireScram};
#[cfg(feature = "resumable-upload")]
pub use upload::{
    DEFAULT_MAX_UPLOAD_SIZE, DEFAULT_MAX_UPLOADS, DEFAULT_PROGRESS_INTERVAL,
    DEFAULT_UPLOAD_LIFETIME, ResumableUploads,
};
#[cfg(feature = "well-known")]
pub use well_known::WellKnownRoutes;

/// Answers requests.
///
/// Any `Fn(Request<Body>) -> impl Future<Output = Response<Body>>` closure
/// that is `Send + Sync + 'static` is a service. A service handles its own
/// errors by answering with an error status.
pub trait Service: Send + Sync + 'static {
    /// Answers `request`.
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send;
}

impl<F, Fut> Service for F
where
    F: Fn(Request<Body>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send,
{
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        self(request)
    }
}

/// A connection that switched protocols: the service answered an
/// `Upgrade` request with 101 (Switching Protocols), or a `CONNECT`
/// request with 2xx.
#[non_exhaustive]
pub struct Upgraded<T> {
    /// The request that asked for the switch.
    pub request: RequestHead,
    /// The transport, after the HTTP/1.1 response.
    pub io: T,
    /// Bytes already received from the peer in the new protocol.
    pub read_buf: Vec<u8>,
    /// Where the response asked the connection to go.
    #[cfg_attr(not(any(feature = "ws", feature = "capsule")), allow(dead_code))]
    pub(crate) claim: Option<crate::body::Claim>,
}

impl<T: std::fmt::Debug> std::fmt::Debug for Upgraded<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upgraded")
            .field("request", &self.request)
            .field("io", &self.io)
            .field("read_buf", &self.read_buf)
            .finish_non_exhaustive()
    }
}

#[cfg(any(feature = "ws", feature = "capsule"))]
impl<T> Upgraded<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    /// Hands the connection to the `Upgrade` of the response that
    /// switched protocols, as [`Server`] does before it calls the
    /// [`on_upgrade`](Builder::on_upgrade) hook: that of a WebSocket
    /// `Accept` (feature `ws`) or a Capsule Protocol `Accept` (feature
    /// `capsule`). Gives the connection back when the response came from
    /// neither; if its `Upgrade` was dropped, the connection is closed.
    pub fn deliver(mut self) -> Option<Self> {
        match self.claim.take() {
            Some(claim) => {
                // A connection whose `Upgrade` is gone is dropped: it
                // switched to that protocol, so no other can take over.
                let _ = claim.send((Box::new(self.io), self.read_buf));
                None
            }
            None => Some(self),
        }
    }
}

type UpgradeHook = Arc<dyn Fn(Upgraded<TcpStream>) + Send + Sync>;

/// Server settings.
#[derive(Clone)]
pub struct Config {
    pub(crate) limits: Limits,
    pub(crate) header_read_timeout: Option<Duration>,
    pub(crate) keep_alive_timeout: Option<Duration>,
    pub(crate) date_header: bool,
    /// The HTTP/2 settings, when `h2c` is accepted.
    #[cfg(feature = "h2")]
    pub(crate) http2: Option<whitetext_h2::Config>,
    /// The alternative services advertised, and their field value.
    #[cfg(feature = "alt-svc")]
    pub(crate) alt_svc: Option<(whitetext_core::alt_svc::AltSvc, whitetext_core::HeaderValue)>,
    /// The `Forwarded` element added to requests (RFC 7239).
    #[cfg(feature = "forwarded")]
    pub(crate) forwarded: Option<Forwarding>,
    on_upgrade: Option<UpgradeHook>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::DEFAULT,
            header_read_timeout: Some(Duration::from_secs(30)),
            keep_alive_timeout: Some(Duration::from_secs(60)),
            date_header: true,
            #[cfg(feature = "h2")]
            http2: Some(whitetext_h2::Config::default()),
            #[cfg(feature = "alt-svc")]
            alt_svc: None,
            #[cfg(feature = "forwarded")]
            forwarded: None,
            on_upgrade: None,
        }
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut f = f.debug_struct("Config");
        f.field("limits", &self.limits)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("keep_alive_timeout", &self.keep_alive_timeout)
            .field("date_header", &self.date_header);
        #[cfg(feature = "h2")]
        f.field("http2", &self.http2);
        #[cfg(feature = "alt-svc")]
        f.field("alt_svc", &self.alt_svc.as_ref().map(|(a, _)| a));
        #[cfg(feature = "forwarded")]
        f.field("forwarded", &self.forwarded);
        f.field("on_upgrade", &self.on_upgrade.is_some()).finish()
    }
}

/// Builds a [`Server`] or the [`Config`] of [`serve_connection`].
#[derive(Debug, Default)]
pub struct Builder {
    config: Config,
}

impl Builder {
    /// The limits on what a peer can make a connection buffer.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.config.limits = limits;
        self
    }

    /// How long a peer may take to send a whole request head, from the
    /// first byte (default 30 s; `None` for no limit).
    pub fn header_read_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.config.header_read_timeout = timeout;
        self
    }

    /// How long an idle persistent connection waits for the next request
    /// (default 60 s; `None` for no limit).
    pub fn keep_alive_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.config.keep_alive_timeout = timeout;
        self
    }

    /// Whether responses get a `Date` field when they have none (default
    /// on, RFC 9110 §6.6.1).
    pub fn date_header(mut self, enabled: bool) -> Self {
        self.config.date_header = enabled;
        self
    }

    /// Whether connections may speak HTTP/2 over cleartext (`h2c`), with
    /// prior knowledge or after an HTTP/1.1 `Upgrade: h2c` (default on).
    #[cfg(feature = "h2")]
    pub fn http2(mut self, enabled: bool) -> Self {
        let current = self.config.http2.take();
        self.config.http2 = if enabled {
            Some(current.unwrap_or_default())
        } else {
            None
        };
        self
    }

    /// The HTTP/2 settings and limits, and turns HTTP/2 on.
    #[cfg(feature = "h2")]
    pub fn http2_config(mut self, config: whitetext_h2::Config) -> Self {
        self.config.http2 = Some(config);
        self
    }

    /// Whether `h2c` connections accept extended `CONNECT` requests (RFC
    /// 8441, default off), and turns HTTP/2 on: the server sends
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL`, and a request with a `:protocol`
    /// such as `websocket` reaches the service with
    /// [`RequestHead::protocol`] set. A 2xx answer opens a tunnel: the
    /// request body carries what the client sends, the response body what
    /// the server sends, and the end of either body closes that direction.
    /// `Content-Length` and `Transfer-Encoding` are not sent in a 2xx
    /// answer to `CONNECT` (RFC 9110 §9.3.6). If the service drops the
    /// request body, what the client sends next is discarded while the
    /// response body still flows.
    ///
    /// `false` only clears the setting and leaves HTTP/2 as it is. The
    /// setting lives in the HTTP/2 configuration, so a later
    /// [`http2_config`](Self::http2_config) replaces it.
    #[cfg(feature = "extended-connect")]
    pub fn extended_connect(mut self, enabled: bool) -> Self {
        if let Some(config) = &mut self.config.http2 {
            config.enable_connect_protocol = enabled;
        } else if enabled {
            let mut config = whitetext_h2::Config::default();
            config.enable_connect_protocol = true;
            self.config.http2 = Some(config);
        }
        self
    }

    /// Advertises alternative services (RFC 7838).
    ///
    /// Every response that carries no `Alt-Svc` field of its own gets the
    /// advertisement, except 421 (Misdirected Request), whose field
    /// clients ignore (§6), and the 2xx response to a plain `CONNECT`,
    /// which opens a tunnel. HTTP/1.1 sends it as the field. HTTP/2 sends
    /// an `ALTSVC` frame on the stream of the first response for each
    /// authority of a connection, again once half the shortest `ma` has
    /// passed so that clients keep it fresh, and falls back to the field
    /// past 16 authorities.
    ///
    /// `None` (the default) or an empty list advertises nothing;
    /// [`AltSvc::Clear`](whitetext_core::alt_svc::AltSvc::Clear) asks
    /// clients to forget earlier advertisements.
    #[cfg(feature = "alt-svc")]
    pub fn alt_svc(mut self, alt_svc: Option<whitetext_core::alt_svc::AltSvc>) -> Self {
        self.config.alt_svc = alt_svc.and_then(|a| {
            let value = a.to_header_value().ok()?;
            Some((a, value))
        });
        self
    }

    /// Adds an element to the `Forwarded` field of every request before
    /// the service sees it (RFC 7239), as a reverse proxy that forwards
    /// the requests does: `for` and `by` name the connection's peer and
    /// local addresses as [`Forwarding`] says. `None` (the default) leaves
    /// the field alone, as RFC 7239 §4 asks of proxies that are not
    /// configured to disclose anything.
    ///
    /// [`Server::serve`] knows the addresses; [`serve_connection`] does not
    /// apply this setting, so its callers call [`Forwarding::apply`] in
    /// their service with the addresses of their transport.
    #[cfg(feature = "forwarded")]
    pub fn forwarded(mut self, forwarding: Option<Forwarding>) -> Self {
        self.config.forwarded = forwarding;
        self
    }

    /// Takes over connections that switched protocols. Without a hook,
    /// they are closed.
    pub fn on_upgrade(
        mut self,
        hook: impl Fn(Upgraded<TcpStream>) + Send + Sync + 'static,
    ) -> Self {
        self.config.on_upgrade = Some(Arc::new(hook));
        self
    }

    /// The settings, for [`serve_connection`].
    pub fn config(self) -> Config {
        self.config
    }

    /// A server that accepts connections from `listener`.
    pub fn listener(self, listener: TcpListener) -> Server {
        Server {
            listener,
            config: self.config,
        }
    }

    /// A server listening on `addr`.
    pub async fn bind(self, addr: impl ToSocketAddrs) -> io::Result<Server> {
        Ok(self.listener(TcpListener::bind(addr).await?))
    }
}

/// An HTTP server over TCP.
#[derive(Debug)]
pub struct Server {
    listener: TcpListener,
    config: Config,
}

impl Server {
    /// A builder of a server with non-default settings.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// A server with the default settings listening on `addr`.
    pub async fn bind(addr: impl ToSocketAddrs) -> io::Result<Self> {
        Builder::default().bind(addr).await
    }

    /// A server with the default settings accepting from `listener`.
    pub fn from_listener(listener: TcpListener) -> Self {
        Builder::default().listener(listener)
    }

    /// The address the server listens on.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts connections and answers their requests with `service`,
    /// until accepting fails. Each connection runs in its own task; errors
    /// of a single connection close it and do not stop the server.
    pub async fn serve(self, service: impl Service) -> io::Result<()> {
        let service = Arc::new(service);
        let config = Arc::new(self.config);
        loop {
            let (stream, peer) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                // Errors of one pending connection (RST before accept)
                // and resource exhaustion are transient.
                Err(error) if is_transient(&error) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let _ = stream.set_nodelay(true);
            let service = Arc::clone(&service);
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                #[cfg(feature = "forwarded")]
                let served = match &config.forwarded {
                    Some(forwarding) => {
                        let service = forwarded::Forwarder {
                            forwarding: forwarding.clone(),
                            peer: Some(peer),
                            local: stream.local_addr().ok(),
                            inner: service,
                        };
                        serve_connection(stream, &service, &config).await
                    }
                    None => serve_connection(stream, &*service, &config).await,
                };
                #[cfg(not(feature = "forwarded"))]
                let served = {
                    let _ = peer;
                    serve_connection(stream, &*service, &config).await
                };
                let Ok(Some(upgraded)) = served else {
                    return;
                };
                #[cfg(any(feature = "ws", feature = "capsule"))]
                let Some(upgraded) = upgraded.deliver() else {
                    return;
                };
                if let Some(hook) = &config.on_upgrade {
                    hook(upgraded);
                }
            });
        }
    }
}

fn is_transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) || error
        .raw_os_error()
        .is_some_and(|code| code == 23 || code == 24)
}
