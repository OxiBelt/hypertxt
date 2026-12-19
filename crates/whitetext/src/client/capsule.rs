//! Opening Capsule Protocol tunnels (RFC 9297).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use whitetext_core::capsule::{check_response, header_value};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Protocol, RequestHead, ResponseHead, StatusCode,
    field,
};
use whitetext_h1::conn::ClientEvent;

use super::Client;
use crate::body::Body;
use crate::capsule::{Config, Tunnel};
use crate::error::{Error, ErrorKind};
use crate::tunnel::Transport;

const READ_BUF: usize = 16 * 1024;
/// Pieces of capsules buffered in the request body of an HTTP/2 tunnel.
#[cfg(feature = "h2")]
const TUNNEL_CHANNEL: usize = 4;

impl Client {
    /// Opens a tunnel for the upgrade token `protocol`, which uses the
    /// Capsule Protocol, with the request made of `head`: a request for
    /// an `http` URI that may carry fields of the token, such as
    /// `connect-udp` and its target in the URI (RFC 9298). Returns the
    /// tunnel with the server's response.
    ///
    /// The request is an HTTP/1.1 `GET` with `Connection: upgrade` and
    /// `Upgrade: <protocol>` on a new connection of its own, or with
    /// [`http2_prior_knowledge`](super::Builder::http2_prior_knowledge)
    /// an extended `CONNECT` with `protocol` as `:protocol` on the host's
    /// HTTP/2 connection (RFC 8441), which needs the `extended-connect`
    /// feature and a server that enables it. Either carries
    /// `Capsule-Protocol: ?1` (RFC 9297 §3.4); the method of `head` is
    /// replaced. No capsule is sent before the response arrived.
    ///
    /// A final response other than 101 (Switching Protocols) over
    /// HTTP/1.1, or 2xx over HTTP/2, fails with
    /// [`ErrorKind::TunnelRefused`]; a successful response with content
    /// fields, or a 101 that names another protocol or lacks
    /// `Connection: upgrade`, with [`ErrorKind::Capsule`]. A `Connection`
    /// field of `head` is replaced. An invalid `protocol` fails with
    /// [`ErrorKind::InvalidUri`]. Only connecting has a time limit; wrap
    /// the call in `tokio::time::timeout` to bound the rest.
    pub async fn open_tunnel(
        &self,
        head: RequestHead,
        protocol: &str,
        config: Config,
    ) -> Result<(Tunnel, ResponseHead), Error> {
        let (transport, response) = self.open_transport(head, protocol).await?;
        Ok((Tunnel::new(transport, config), response))
    }

    /// Sends the request of [`open_tunnel`](Self::open_tunnel) and returns
    /// what carries the tunnel, for protocols that read their capsules
    /// their own way.
    pub(crate) async fn open_transport(
        &self,
        mut head: RequestHead,
        protocol: &str,
    ) -> Result<(Transport, ResponseHead), Error> {
        let token = Protocol::from_bytes(protocol.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        head.headers.remove(HeaderName::CAPSULE_PROTOCOL);
        head.headers
            .append(HeaderName::CAPSULE_PROTOCOL, header_value());
        #[cfg(feature = "h2")]
        if self.inner.config.http2.is_some() {
            head.method = Method::CONNECT;
            head.protocol = Some(token);
            let (sender, body) = Body::channel(TUNNEL_CHANNEL);
            let response = self
                .request(whitetext_core::Request::new(head, body))
                .await?;
            let (head, incoming) = response.into_parts();
            if !head.status.is_success() {
                return Err(ErrorKind::TunnelRefused(Box::new(head)).into());
            }
            check_response(&head)?;
            return Ok((Transport::Tunnel(incoming, sender), head));
        }
        head.method = Method::GET;
        head.protocol = None;
        head.headers.remove(HeaderName::UPGRADE);
        head.headers.append(
            HeaderName::UPGRADE,
            HeaderValue::from_bytes(token.as_str().as_bytes())
                .map_err(|_| ErrorKind::InvalidUri)?,
        );
        head.headers.remove(HeaderName::CONNECTION);
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
        let key = self.prepare(&mut head, &Body::empty())?;
        let mut pooled = self.connect(&key).await?;
        pooled.conn.send_request(head)?;
        pooled.conn.finish(&HeaderMap::new())?;
        let mut buf = vec![0; READ_BUF];
        let mut eof = false;
        let response = loop {
            if pooled.conn.has_output() {
                pooled.io.write_all(&pooled.conn.take_output()).await?;
            }
            match pooled.conn.poll_event()? {
                Some(ClientEvent::Response(head)) => break head,
                // Interim responses.
                Some(_) => {}
                None if eof => return Err(ErrorKind::ConnectionClosed.into()),
                None => match pooled.io.read(&mut buf).await? {
                    0 => {
                        eof = true;
                        pooled.conn.receive_eof();
                    }
                    n => pooled.conn.receive(&buf[..n]),
                },
            }
        };
        if response.status != StatusCode::SWITCHING_PROTOCOLS {
            return Err(ErrorKind::TunnelRefused(Box::new(response)).into());
        }
        // RFC 9298 §3.3: a single `Upgrade` field with the token, which
        // `Connection` lists as an option (RFC 9110 §7.8).
        if !names_only(&response, protocol) || !lists_upgrade(&response) {
            return Err(whitetext_core::capsule::CapsuleError::Malformed.into());
        }
        check_response(&response)?;
        let upgraded = pooled
            .conn
            .take_upgraded()
            .ok_or(ErrorKind::ConnectionClosed)?;
        pooled.io.write_all(&upgraded.output).await?;
        let transport = Transport::Io(Box::new(pooled.io), upgraded.input);
        Ok((transport, response))
    }
}

/// Whether the `Connection` field of `response` lists `upgrade`.
fn lists_upgrade(response: &ResponseHead) -> bool {
    response
        .headers
        .get_all(HeaderName::CONNECTION)
        .any(|value| field::list(value.as_bytes()).any(|o| o.eq_ignore_ascii_case(b"upgrade")))
}

/// Whether `response` has a single `Upgrade` field that holds only
/// `protocol`.
fn names_only(response: &ResponseHead, protocol: &str) -> bool {
    let mut upgrades = response.headers.get_all(HeaderName::UPGRADE);
    let Some(value) = upgrades.next() else {
        return false;
    };
    let mut tokens = field::list(value.as_bytes());
    let first = tokens.next();
    upgrades.next().is_none()
        && tokens.next().is_none()
        && first.is_some_and(|t| t.eq_ignore_ascii_case(protocol.as_bytes()))
}
