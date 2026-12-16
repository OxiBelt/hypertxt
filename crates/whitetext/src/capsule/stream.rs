//! Sending and receiving the capsules of a tunnel.

use std::fmt;

use whitetext_core::capsule::{Capsule, DATAGRAM, Decoder, Event, encode_header};

use super::Config;
use crate::error::{Error, ErrorKind};
use crate::tunnel::{Reader, Transport, Writer};

/// The data stream of a request that switched to an upgrade token using
/// the Capsule Protocol, such as `connect-udp` (RFC 9298) or `connect-ip`
/// (RFC 9484): capsules in both directions, over either carrier:
///
/// - HTTP/1.1: a `GET` with `Upgrade: <token>`, after whose 101 response
///   the TCP connection carries the capsules;
/// - HTTP/2 over cleartext (`h2c`) with the `extended-connect` feature: an
///   extended `CONNECT` with the token as `:protocol` (RFC 8441), whose
///   stream carries the capsules in its request and response bodies.
///
/// The client opens tunnels with
/// [`Client::open_tunnel`](crate::client::Client::open_tunnel), over
/// HTTP/2 when the client uses HTTP/2 with prior knowledge. A server
/// [`Service`](crate::server::Service) accepts them with
/// [`Accept`](super::Accept): it answers with the response that
/// [`Accept::accept`](super::Accept::accept) makes and spawns a task that
/// awaits the [`Upgrade`](super::Upgrade), which yields the tunnel once
/// the response is sent. Neither end sends capsules before the request
/// succeeded: HTTP/1.1 clients wait for the 101 response, as RFC 9298
/// (updated by RFC 9484 and RFC 9931) requires of `connect-udp`.
///
/// Endpoints drop capsules of types they do not know (§3.2); a tunnel
/// hands every capsule to the application, which decides.
///
/// ```no_run
/// use whitetext::capsule::{Accept, DATAGRAM, Event};
/// use whitetext::server::Server;
/// use whitetext::{Body, Request, Response};
///
/// /// Sends every HTTP Datagram back.
/// async fn echo(request: Request<Body>) -> Response<Body> {
///     let accept = match Accept::read(request, "example-echo") {
///         Ok(accept) => accept,
///         Err(refusal) => return refusal,
///     };
///     let (response, upgrade) = accept.accept();
///     tokio::spawn(async move {
///         let Ok(mut tunnel) = upgrade.await else { return };
///         while let Some(Ok(Event::Capsule(capsule))) = tunnel.recv().await {
///             if capsule.capsule_type == DATAGRAM && tunnel.send(&capsule).await.is_err() {
///                 break;
///             }
///         }
///         let _ = tunnel.finish().await;
///     });
///     response
/// }
///
/// # async fn run() -> Result<(), whitetext::Error> {
/// # let server = Server::bind("127.0.0.1:0").await?;
/// # tokio::spawn(server.serve(echo));
/// use whitetext::capsule::{Capsule, Config};
/// use whitetext::{Method, RequestHead, Uri};
///
/// let client = whitetext::client::Client::new();
/// let uri = Uri::from_bytes(b"http://127.0.0.1:8080/echo").expect("valid URI");
/// let head = RequestHead::from_uri(Method::GET, uri);
/// let (mut tunnel, _response) = client.open_tunnel(head, "example-echo", Config::default()).await?;
/// tunnel.send(&Capsule::datagram(b"hello".to_vec())).await?;
/// let echoed = tunnel.recv().await;
/// tunnel.finish().await?;
/// # Ok(())
/// # }
/// ```
///
/// Call [`finish`](Self::finish) to end this direction of the stream
/// cleanly: the TCP write side over HTTP/1.1, `END_STREAM` over HTTP/2.
/// Dropping the tunnel without it drops the connection, or resets the
/// HTTP/2 stream.
#[derive(Debug)]
pub struct Tunnel {
    sender: Sender,
    receiver: Receiver,
}

impl Tunnel {
    /// A tunnel over `transport`.
    pub(crate) fn new(transport: Transport, config: Config) -> Self {
        let (reader, writer, input) = transport.split();
        let mut decoder = Decoder::new(config.max_value_len);
        decoder.push(&input);
        Self {
            sender: Sender {
                writer,
                finished: false,
            },
            receiver: Receiver {
                reader,
                decoder,
                buf: Vec::new(),
                done: false,
            },
        }
    }

    /// The next capsule: see [`Receiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<Event, Error>> {
        self.receiver.recv().await
    }

    /// Sends a capsule: see [`Sender::send`].
    pub async fn send(&mut self, capsule: &Capsule) -> Result<(), Error> {
        self.sender.send(capsule).await
    }

    /// Sends an HTTP Datagram in a `DATAGRAM` capsule: see
    /// [`Sender::send_datagram`].
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.sender.send_datagram(payload).await
    }

    /// Ends this direction of the stream: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (Sender, Receiver) {
        (self.sender, self.receiver)
    }
}

/// The sending half of a [`Tunnel`].
pub struct Sender {
    writer: Writer,
    finished: bool,
}

impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Sender {
    /// Sends a capsule and waits until it is written: over HTTP/2 while
    /// the peer's flow control has no room. Cancelling the call may leave
    /// part of the capsule written, after which the stream is broken: drop
    /// the tunnel. Fails with [`ErrorKind::ConnectionClosed`] after
    /// [`finish`](Self::finish), and with [`ErrorKind::Capsule`] for a
    /// type or value too large to encode.
    pub async fn send(&mut self, capsule: &Capsule) -> Result<(), Error> {
        self.send_parts(capsule.capsule_type, &capsule.value).await
    }

    /// Sends an HTTP Datagram with `payload` in a `DATAGRAM` capsule
    /// (§3.5), as [`send`](Self::send) does.
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.send_parts(DATAGRAM, payload).await
    }

    async fn send_parts(&mut self, capsule_type: u64, value: &[u8]) -> Result<(), Error> {
        if self.finished {
            return Err(ErrorKind::ConnectionClosed.into());
        }
        let mut out = Vec::with_capacity(16 + value.len());
        encode_header(capsule_type, value.len(), &mut out)?;
        out.extend_from_slice(value);
        self.writer.write_all(&out).await?;
        self.writer.flush().await
    }

    /// Ends this direction of the stream once what was sent is written:
    /// shuts the TCP write side over HTTP/1.1, ends the request or
    /// response body over HTTP/2. The peer's capsules keep arriving.
    pub async fn finish(&mut self) -> Result<(), Error> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let flushed = self.writer.flush().await;
        self.writer.shutdown().await;
        flushed
    }
}

/// The receiving half of a [`Tunnel`].
pub struct Receiver {
    reader: Reader,
    decoder: Decoder,
    buf: Vec<u8>,
    done: bool,
}

impl fmt::Debug for Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receiver")
            .field("decoder", &self.decoder)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl Receiver {
    /// The next capsule, or `None` once the peer ended the stream. A
    /// capsule longer than [`Config::max_value_len`] arrives as
    /// [`Event::Skipped`]. A stream that ends inside a capsule fails with
    /// [`ErrorKind::Capsule`]
    /// ([`CapsuleError::Truncated`](whitetext_core::capsule::CapsuleError::Truncated),
    /// §3.3); a
    /// transport failure, such as an HTTP/2 stream reset, with its error.
    /// After an error or the end, it returns `None`.
    ///
    /// It is cancel safe: in `tokio::select!`, no capsule is lost when
    /// another branch completes first.
    pub async fn recv(&mut self) -> Option<Result<Event, Error>> {
        loop {
            if let Some(event) = self.decoder.next() {
                return Some(Ok(event));
            }
            if self.done {
                return None;
            }
            match self.reader.read(&mut self.buf).await {
                Ok(true) => self.decoder.push(&self.buf),
                Ok(false) => {
                    self.done = true;
                    return self.decoder.finish().err().map(|e| Err(e.into()));
                }
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        }
    }
}
