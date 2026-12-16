//! Opening WebSocket connections (RFC 6455, RFC 8441).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use whitetext_core::{HeaderMap, Method, RequestHead, ResponseHead, Scheme, Uri};
use whitetext_h1::conn::ClientEvent;
use whitetext_ws::handshake::ClientHandshake;

use super::Client;
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::websocket::{Options, Transport, WebSocket, client_connection, random_bytes};

const READ_BUF: usize = 16 * 1024;
/// Frames buffered in the request body of an HTTP/2 WebSocket.
#[cfg(feature = "h2")]
const TUNNEL_CHANNEL: usize = 4;

impl Client {
    /// Opens a WebSocket connection to `uri` (`ws://host/path`, or
    /// `http://`) with the default [`Options`]. See
    /// [`websocket_with`](Self::websocket_with).
    pub async fn websocket(&self, uri: &str) -> Result<WebSocket, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let head = RequestHead::from_uri(Method::GET, uri);
        let (socket, _) = self.websocket_with(head, Options::default()).await?;
        Ok(socket)
    }

    /// Opens a WebSocket connection with the opening handshake made of
    /// `head`, a request for a `ws` (or `http`) URI that may carry fields
    /// such as `Origin` or cookies, and returns it with the server's
    /// response.
    ///
    /// The handshake is an HTTP/1.1 `Upgrade` on a new connection of its
    /// own (§4.1), or with
    /// [`http2_prior_knowledge`](super::Builder::http2_prior_knowledge)
    /// an extended `CONNECT` on the host's HTTP/2 connection (RFC 8441),
    /// which needs the `extended-connect` feature and a server that
    /// enables it. A server that refuses fails it with
    /// [`ErrorKind::WebSocketHandshake`], whose
    /// [`HandshakeError::Status`] holds the status of the response.
    /// `wss` waits for the TLS integration. Only connecting has a time
    /// limit; wrap the call in `tokio::time::timeout` to bound the rest.
    ///
    /// [`HandshakeError::Status`]: whitetext_ws::handshake::HandshakeError::Status
    pub async fn websocket_with(
        &self,
        mut head: RequestHead,
        options: Options,
    ) -> Result<(WebSocket, ResponseHead), Error> {
        match head.scheme.as_ref().map(Scheme::as_str) {
            Some(scheme) if scheme.eq_ignore_ascii_case("ws") => {
                head.scheme = Some(Scheme::HTTP);
            }
            Some(scheme) if scheme.eq_ignore_ascii_case("wss") => {
                return Err(ErrorKind::UnsupportedScheme.into());
            }
            _ => {}
        }
        let protocols = options.protocols.iter().map(String::as_str);
        #[cfg(feature = "h2")]
        if self.inner.config.http2.is_some() {
            let handshake = ClientHandshake::http2().with_protocols(protocols)?;
            handshake.apply(&mut head);
            let (sender, body) = Body::channel(TUNNEL_CHANNEL);
            let response = self
                .request(whitetext_core::Request::new(head, body))
                .await?;
            let (head, incoming) = response.into_parts();
            let protocol = handshake.check(&head)?;
            let transport = Transport::Tunnel(incoming, sender);
            let conn = client_connection(options.config);
            return Ok((WebSocket::start(conn, transport, protocol), head));
        }
        let handshake = ClientHandshake::http1(random_bytes()).with_protocols(protocols)?;
        handshake.apply(&mut head);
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
        let protocol = handshake.check(&response)?;
        let upgraded = pooled
            .conn
            .take_upgraded()
            .ok_or(ErrorKind::ConnectionClosed)?;
        pooled.io.write_all(&upgraded.output).await?;
        let transport = Transport::Io(Box::new(pooled.io), upgraded.input);
        let conn = client_connection(options.config);
        Ok((WebSocket::start(conn, transport, protocol), response))
    }
}
