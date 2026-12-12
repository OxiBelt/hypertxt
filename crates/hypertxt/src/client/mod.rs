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
//! `hypertxt::incremental` module) asks intermediaries to preserve.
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
//! ```no_run
//! use hypertxt::client::Client;
//! use hypertxt::{Body, Method, Request, RequestHead, Uri};
//!
//! # async fn run() -> Result<(), hypertxt::Error> {
//! let client = Client::new();
//! let uri: Uri = "http://127.0.0.1:8080/upload".parse().map_err(|_| {
//!     hypertxt::Error::from(hypertxt::ErrorKind::InvalidUri)
//! })?;
//! let request = Request::new(RequestHead::from_uri(Method::POST, uri), Body::from("data"));
//! let response = client.request(request).await?;
//! assert!(response.status().is_success());
//! # Ok(())
//! # }
//! ```

mod exchange;
#[cfg(feature = "h2")]
mod h2;
mod pool;

use std::sync::Arc;
use std::time::Duration;

use hypertxt_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, Scheme, Uri, Version,
};
use hypertxt_h1::Limits;
use hypertxt_h1::conn::ClientConnection;
use tokio::net::TcpStream;

use crate::body::Body;
use crate::error::{Error, ErrorKind};
use pool::{Key, Pool};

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
    http2: Option<hypertxt_h2::Config>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::DEFAULT,
            connect_timeout: Some(Duration::from_secs(10)),
            idle_timeout: Duration::from_secs(90),
            max_idle_per_host: 8,
            user_agent: Some(HeaderValue::from_static(concat!(
                "hypertxt/",
                env!("CARGO_PKG_VERSION")
            ))),
            #[cfg(feature = "h2")]
            http2: None,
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
    /// `hypertxt/<version>`; `None` to add none).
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
    /// knowledge on.
    #[cfg(feature = "h2")]
    pub fn http2_config(mut self, config: hypertxt_h2::Config) -> Self {
        self.config.http2 = Some(config);
        self
    }

    /// The client.
    pub fn build(self) -> Client {
        Client {
            inner: Arc::new(Inner {
                pool: Pool::new(self.config.max_idle_per_host, self.config.idle_timeout),
                #[cfg(feature = "h2")]
                h2: h2::Connections::default(),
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
    /// known length, chunked otherwise) are added when absent. A request
    /// whose body is held in memory is sent again, once, on a new
    /// connection when a pooled connection turns out to be closed before
    /// any response arrives, if its method is idempotent (RFC 9110 §9.2.2):
    /// the server may have acted on the first attempt.
    ///
    /// A `CONNECT` request must have an empty body and no framing fields
    /// (RFC 9110 §9.3.6). Over HTTP/1.1, protocol switches are not taken: a
    /// 101 (Switching Protocols) response or a 2xx response to `CONNECT`
    /// ends the exchange with an empty body and the connection is dropped,
    /// so no data of another protocol is ever sent optimistically
    /// (RFC 9931), and the connection of a refused `CONNECT` is not reused.
    /// With HTTP/2 prior knowledge, `CONNECT` is not supported.
    pub async fn request(&self, request: Request<Body>) -> Result<Response<Body>, Error> {
        let (mut head, body) = request.into_parts();
        let key = self.prepare(&mut head, &body)?;
        #[cfg(feature = "h2")]
        if let Some(config) = &self.inner.config.http2 {
            let connector = h2::Connector {
                connect_timeout: self.inner.config.connect_timeout,
                config: config.clone(),
                idle_timeout: self.inner.config.idle_timeout,
            };
            return self.inner.h2.send(&key, head, body, &connector).await;
        }
        let retry = if head.method.is_idempotent() {
            body.try_clone()
        } else {
            None
        };
        let (pooled, reused) = match self.inner.pool.take(&key) {
            Some(pooled) => (pooled, true),
            None => (self.connect(&key).await?, false),
        };
        let retry_head = retry.as_ref().map(|_| head.clone());
        let result = exchange::run(pooled, Request::new(head, body), self.pool_slot(&key)).await;
        match (result, retry, retry_head) {
            (Err(error), Some(body), Some(head)) if reused && exchange::is_stale(&error) => {
                let pooled = self.connect(&key).await?;
                exchange::run(pooled, Request::new(head, body), self.pool_slot(&key)).await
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
        // client does not take: it is refused before any connection.
        if head.method == Method::CONNECT
            && (body.length() != Some(0)
                || head.headers.contains(HeaderName::CONTENT_LENGTH)
                || head.headers.contains(HeaderName::TRANSFER_ENCODING))
        {
            return Err(hypertxt_h1::Error::from(hypertxt_h1::ErrorKind::User(
                hypertxt_h1::UserError::InvalidHead,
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
        let _ = stream.set_nodelay(true);
        Ok(pool::Pooled {
            io: stream,
            conn: ClientConnection::with_options(
                self.inner.config.limits,
                hypertxt_h1::write::TargetForm::Origin,
            ),
        })
    }
}
