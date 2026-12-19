//! Accepting Capsule Protocol tunnels in a server's service.

use std::fmt;
use std::future::{Future, IntoFuture};
use std::pin::Pin;

use tokio::sync::oneshot;
use whitetext_core::capsule::{check_request, header_value};
use whitetext_core::field;
use whitetext_core::{
    HeaderName, HeaderValue, Method, Protocol, Request, RequestHead, Response, ResponseHead,
    StatusCode, Version,
};

use super::{Config, Tunnel};
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::tunnel::{Io, Transport};

/// Pieces of capsules buffered in the response body of an HTTP/2 tunnel.
const TUNNEL_CHANNEL: usize = 4;

/// A request for a tunnel that a service read: an HTTP/1.1 `Upgrade` or
/// an HTTP/2 extended `CONNECT` for an upgrade token that uses the
/// Capsule Protocol.
///
/// This checks only the carrier: the token's own rules, such as the URI
/// template of `connect-udp`, are the service's to check before it
/// accepts. The service answers with the response of
/// [`accept`](Self::accept), and a task of its own awaits the
/// [`Upgrade`], which yields the [`Tunnel`] once the server sent that
/// response. Over HTTP/1.1 the connection is handed over after the 101
/// response, so a service that awaits the `Upgrade` before it returns
/// the response waits forever; with
/// [`serve_connection`](crate::server::serve_connection), hand the
/// [`Upgraded`](crate::server::Upgraded) it returns over with
/// [`Upgraded::deliver`](crate::server::Upgraded::deliver).
pub struct Accept {
    head: RequestHead,
    body: Body,
    protocol: String,
    config: Config,
}

impl fmt::Debug for Accept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accept")
            .field("head", &self.head)
            .field("protocol", &self.protocol)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Accept {
    /// Whether `head` asks for `protocol`, valid or not: an extended
    /// `CONNECT` with it as `:protocol`, or an HTTP/1.1 request that lists
    /// it in `Upgrade` (case-insensitively). Route such a request to
    /// [`read`](Self::read). An HTTP/1.0 `Upgrade` does not count, since a
    /// server MUST ignore it (RFC 9110 §7.8).
    pub fn is_upgrade(head: &RequestHead, protocol: &str) -> bool {
        head.protocol
            .as_ref()
            .is_some_and(|p| p.as_str().eq_ignore_ascii_case(protocol))
            || head.version == Version::Http11 && lists(head, &HeaderName::UPGRADE, protocol)
    }

    /// Reads a request for a tunnel of `protocol`: an HTTP/2 extended
    /// `CONNECT` with `protocol` as `:protocol`, or an HTTP/1.1 `GET` with
    /// `Connection: upgrade` and `protocol` in `Upgrade`, without content
    /// fields (RFC 9297 §3.2). Any other request, or a `protocol` that is
    /// not a token, gets the response that refuses it, 400 (Bad Request)
    /// with no content, which closes an HTTP/1.x connection.
    pub fn read(request: Request<Body>, protocol: &str) -> Result<Self, Response<Body>> {
        let (head, body) = request.into_parts();
        let extended = head.method == Method::CONNECT
            && head.version == Version::Http2
            && head
                .protocol
                .as_ref()
                .is_some_and(|p| p.as_str().eq_ignore_ascii_case(protocol));
        let upgrade = head.method == Method::GET
            && head.version == Version::Http11
            && head.protocol.is_none()
            && lists(&head, &HeaderName::UPGRADE, protocol)
            && lists(&head, &HeaderName::CONNECTION, "upgrade");
        let token = Protocol::from_bytes(protocol.as_bytes());
        if !(extended || upgrade) || token.is_err() || check_request(&head).is_err() {
            let mut refusal = ResponseHead::new(StatusCode::BAD_REQUEST);
            refusal
                .headers
                .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
            // Bytes the client sent after an HTTP/1.x request must not be
            // read as the next request.
            if matches!(head.version, Version::Http10 | Version::Http11) {
                refusal
                    .headers
                    .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
            }
            return Err(Response::new(refusal, Body::empty()));
        }
        Ok(Self {
            head,
            body,
            protocol: protocol.to_owned(),
            config: Config::default(),
        })
    }

    /// The request.
    pub fn head(&self) -> &RequestHead {
        &self.head
    }

    /// The limits of the tunnel.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Accepts the tunnel: the response to answer with and the
    /// [`Upgrade`] that yields the [`Tunnel`]. The response is 101
    /// (Switching Protocols) with `Connection: upgrade` and the token in
    /// `Upgrade` over HTTP/1.1, 200 over HTTP/2, both with
    /// `Capsule-Protocol: ?1` (§3.4). Add fields to it before sending it,
    /// but no content fields (§3.2).
    pub fn accept(self) -> (Response<Body>, Upgrade) {
        let mut head;
        let (body, inner) = if self.head.version == Version::Http2 {
            head = ResponseHead::new(StatusCode::OK);
            let (sender, out) = Body::channel(TUNNEL_CHANNEL);
            (out, Inner::Ready(Transport::Tunnel(self.body, sender)))
        } else {
            head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
            head.headers
                .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
            // `read` checked that it is a token.
            let token = HeaderValue::from_bytes(self.protocol.as_bytes())
                .unwrap_or_else(|_| HeaderValue::from_static("invalid"));
            head.headers.append(HeaderName::UPGRADE, token);
            let (claim, handover) = oneshot::channel();
            (Body::upgrade(claim), Inner::Pending(handover))
        };
        head.headers
            .append(HeaderName::CAPSULE_PROTOCOL, header_value());
        let upgrade = Upgrade {
            inner,
            config: self.config,
        };
        (Response::new(head, body), upgrade)
    }
}

/// Whether a `name` field of `head` lists `token` case-insensitively.
fn lists(head: &RequestHead, name: &HeaderName, token: &str) -> bool {
    head.headers.get_all(name).any(|value| {
        field::list(value.as_bytes()).any(|t| t.eq_ignore_ascii_case(token.as_bytes()))
    })
}

/// The [`Tunnel`] of an accepted request, once the response is sent:
/// `.await` it in a task of its own. It fails with
/// [`ErrorKind::ConnectionClosed`] if the connection closed before.
pub struct Upgrade {
    inner: Inner,
    config: Config,
}

enum Inner {
    /// The HTTP/1.1 connection, once its 101 response is written.
    Pending(oneshot::Receiver<(Box<dyn Io>, Vec<u8>)>),
    /// The HTTP/2 stream's bodies.
    Ready(Transport),
}

impl fmt::Debug for Upgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let carrier = match self.inner {
            Inner::Pending(_) => "http/1.1",
            Inner::Ready(_) => "h2",
        };
        f.debug_struct("Upgrade")
            .field("carrier", &carrier)
            .field("config", &self.config)
            .finish()
    }
}

impl Upgrade {
    /// What carries the tunnel, once the response is sent, for protocols
    /// that read their capsules their own way.
    pub(crate) async fn transport(self) -> Result<Transport, Error> {
        match self.inner {
            Inner::Pending(handover) => {
                let (io, input) = handover
                    .await
                    .map_err(|_| Error::new(ErrorKind::ConnectionClosed))?;
                Ok(Transport::Io(io, input))
            }
            Inner::Ready(transport) => Ok(transport),
        }
    }
}

impl IntoFuture for Upgrade {
    type Output = Result<Tunnel, Error>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let config = self.config;
            Ok(Tunnel::new(self.transport().await?, config))
        })
    }
}
