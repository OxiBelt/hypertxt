//! Opening WebSocket connections (RFC 6455, RFC 8441).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::OwnedMutexGuard;
use whitetext_core::{HeaderMap, Method, RequestHead, ResponseHead, Scheme, Uri};
use whitetext_h1::conn::ClientEvent;
use whitetext_ws::handshake::ClientHandshake;
use whitetext_ws::uri::WebSocketUri;

use super::{Client, pool};
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::websocket::{Options, Transport, WebSocket, client_connection, key_nonce};

const READ_BUF: usize = 16 * 1024;
/// Frames buffered in the request body of an HTTP/2 WebSocket.
#[cfg(feature = "h2")]
const TUNNEL_CHANNEL: usize = 4;

impl Client {
    /// Opens a WebSocket connection to `uri` (`ws://host/path`, or
    /// `http://`) with the default [`Options`]. See
    /// [`websocket_with`](Self::websocket_with).
    ///
    /// A `ws` or `wss` URI must be valid as RFC 6455 §3 defines it
    /// ([`WebSocketUri`]), without a fragment, or the call fails with
    /// [`ErrorKind::InvalidUri`] (§4.1).
    pub async fn websocket(&self, uri: &str) -> Result<WebSocket, Error> {
        let scheme = uri.split_once(':').map(|(scheme, _)| scheme);
        let head = if scheme
            .is_some_and(|s| s.eq_ignore_ascii_case("ws") || s.eq_ignore_ascii_case("wss"))
        {
            let uri = WebSocketUri::parse(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
            if uri.is_secure() {
                return Err(ErrorKind::UnsupportedScheme.into());
            }
            uri.request_head()
        } else {
            let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
            RequestHead::from_uri(Method::GET, uri)
        };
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
    /// `wss` waits for the TLS integration.
    ///
    /// Over HTTP/1.1 the client opens at most one WebSocket connection at a
    /// time to each IP address and port (§4.1 step 2): a handshake waits
    /// until the one before it to the same address succeeded or failed,
    /// whatever host names they used. Only resolving the host and each TCP
    /// connection attempt have a time limit, the
    /// [`connect_timeout`](super::Builder::connect_timeout); wrap the call
    /// in `tokio::time::timeout` to bound the rest, waiting included. A
    /// handshake that waits for one of the same client to the same address
    /// can wait forever if that one cannot finish before it, for example a
    /// server that opens a WebSocket to itself before answering the
    /// handshake it is serving.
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
            // No key to draw over HTTP/2: the first masks show that the
            // source works before the request goes out.
            let conn = client_connection(options.config)?;
            let (sender, body) = Body::channel(TUNNEL_CHANNEL);
            let response = self
                .request(whitetext_core::Request::new(head, body))
                .await?;
            let (head, incoming) = response.into_parts();
            let protocol = handshake.check(&head)?;
            let transport = Transport::Tunnel(incoming, sender);
            return Ok((WebSocket::start(conn, transport, protocol), head));
        }
        let handshake = ClientHandshake::http1(key_nonce()?).with_protocols(protocols)?;
        let conn = client_connection(options.config)?;
        handshake.apply(&mut head);
        #[cfg(feature = "cookie")]
        self.add_cookies(&mut head);
        #[cfg(feature = "cookie")]
        let cookie_target = self.cookie_target(&head);
        let key = self.prepare(&mut head, &Body::empty())?;
        // Held until the handshake succeeded or failed.
        let (mut pooled, _connecting) = self.connect_websocket(&key).await?;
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
        let checked = handshake.check(&response);
        // A 101 sets cookies only once the handshake is valid (RFC 6455
        // §4.1); a refusal's final response sets them as any response.
        #[cfg(feature = "cookie")]
        if checked.is_ok() || response.status != whitetext_core::StatusCode::SWITCHING_PROTOCOLS {
            self.store_cookies(cookie_target.as_ref(), &response);
        }
        let protocol = checked?;
        let upgraded = pooled
            .conn
            .take_upgraded()
            .ok_or(ErrorKind::ConnectionClosed)?;
        pooled.io.write_all(&upgraded.output).await?;
        let transport = Transport::Io(Box::new(pooled.io), upgraded.input);
        Ok((WebSocket::start(conn, transport, protocol), response))
    }
}

impl Client {
    /// Connects to the first address of the host that accepts a TCP
    /// connection, once no other WebSocket handshake of this client to that
    /// address is in progress (§4.1 step 2). The returned guard keeps the
    /// address for this handshake until it is dropped.
    async fn connect_websocket(
        &self,
        key: &pool::Key,
    ) -> Result<(pool::Pooled, Connecting), Error> {
        let timeout = self.inner.config.connect_timeout;
        let addrs = limited(
            timeout,
            tokio::net::lookup_host((key.host.as_str(), key.port)),
        )
        .await?;
        let mut failure = None;
        for addr in addrs {
            let connecting = self.inner.websockets.wait(addr).await;
            match limited(timeout, TcpStream::connect(addr)).await {
                Ok(stream) => return Ok((self.pooled(stream), connecting)),
                Err(error) => failure = Some(error),
            }
        }
        Err(failure.unwrap_or_else(|| {
            let error = std::io::Error::new(std::io::ErrorKind::NotFound, "no address for host");
            error.into()
        }))
    }
}

/// `future`, within `timeout` if there is one.
async fn limited<T>(
    timeout: Option<std::time::Duration>,
    future: impl Future<Output = std::io::Result<T>>,
) -> Result<T, Error> {
    match timeout {
        Some(timeout) => Ok(tokio::time::timeout(timeout, future)
            .await
            .map_err(|_| ErrorKind::Timeout)??),
        None => Ok(future.await?),
    }
}

/// The addresses that a WebSocket handshake of the client is connecting
/// to (§4.1 step 2), each with the lock that orders the handshakes to it.
#[derive(Debug, Default)]
pub(super) struct Pending(Arc<Mutex<HashMap<SocketAddr, Arc<tokio::sync::Mutex<()>>>>>);

impl Pending {
    /// Waits until no other handshake is connecting to `addr`.
    async fn wait(&self, addr: SocketAddr) -> Connecting {
        let lock = {
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(map.entry(addr).or_default())
        };
        let entry = Entry {
            pending: Arc::clone(&self.0),
            addr,
            lock: Some(Arc::clone(&lock)),
        };
        let guard = lock.lock_owned().await;
        Connecting {
            _guard: guard,
            _entry: entry,
        }
    }

    /// The addresses with a handshake connecting or waiting.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// A handshake connecting to an address; dropping it lets the next one
/// go on. The guard is dropped before the entry, which forgets the
/// address once nobody else holds or waits for it.
#[derive(Debug)]
pub(super) struct Connecting {
    _guard: OwnedMutexGuard<()>,
    _entry: Entry,
}

/// An address's place in [`Pending`], also while waiting, so that a
/// cancelled wait forgets the address too.
#[derive(Debug)]
struct Entry {
    pending: Arc<Mutex<HashMap<SocketAddr, Arc<tokio::sync::Mutex<()>>>>>,
    addr: SocketAddr,
    lock: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        drop(self.lock.take());
        let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        // A count can only rise from one, the map's own, through the map,
        // under its lock; so one means nobody holds or waits for the
        // address, and nobody can start to before it is removed.
        if map
            .get(&self.addr)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            map.remove(&self.addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn handshakes_to_an_address_go_one_at_a_time() {
        let pending = Pending::default();
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let first = pending.wait(a).await;
        // Another address does not wait.
        let other = pending.wait(b).await;
        assert_eq!(pending.len(), 2);
        let wait = Duration::from_millis(50);
        assert!(tokio::time::timeout(wait, pending.wait(a)).await.is_err());
        // The cancelled wait left the address to the first handshake.
        assert_eq!(pending.len(), 2);
        drop(other);
        assert_eq!(pending.len(), 1);
        let second = tokio::spawn({
            let pending = Pending(Arc::clone(&pending.0));
            async move {
                let _second = pending.wait(a).await;
            }
        });
        tokio::time::sleep(wait).await;
        assert!(!second.is_finished());
        drop(first);
        tokio::time::timeout(Duration::from_secs(5), second)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.len(), 0);
    }
}
