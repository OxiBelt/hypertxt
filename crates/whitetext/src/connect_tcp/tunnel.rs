//! TCP payload over a CONNECT-TCP tunnel.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::TcpStream;
use tokio::sync::Mutex;
use whitetext_core::connect_tcp::{Decoder, Encoder, Event};

use crate::error::{Error, ErrorKind};
use crate::tunnel::{Reader, Transport, Writer};

/// The most TCP payload put in one `DATA` capsule.
const MAX_DATA: usize = 16 * 1024;

/// A TCP connection through a proxy (draft-ietf-httpbis-connect-tcp-18):
/// TCP payload in `DATA` capsules, and `FINAL_DATA` for the end of a
/// direction, as a TCP FIN.
///
/// The client opens one with
/// [`Client::connect_tcp`](crate::client::Client::connect_tcp); the proxy
/// side is [`server::TcpProxy`](crate::server::TcpProxy).
/// [`relay`](Self::relay) joins a tunnel to a TCP connection, passing on
/// both the payload and how each side ends (§3.5); or the application
/// reads and writes payload itself:
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::Client;
/// use whitetext::connect_tcp::{Target, Template};
///
/// let template = Template::parse(
///     "http://proxy.example:8080/.well-known/masque/tcp/{target_host}/{target_port}/",
/// )?;
/// let target: Target = "example.org:80".parse()?;
/// let mut tunnel = Client::new().connect_tcp(&template, &target).await?;
/// tunnel
///     .send(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
///     .await?;
/// tunnel.finish().await?; // FINAL_DATA: nothing more to send
/// let mut response = Vec::new();
/// while let Some(payload) = tunnel.recv().await {
///     response.extend_from_slice(&payload?);
/// }
/// // `None`: the target closed its side cleanly.
/// # Ok(())
/// # }
/// ```
///
/// The data stream of the request closes cleanly once `FINAL_DATA` went
/// both ways, the TCP connection closed on both sides (§3.5): the TCP
/// write side over HTTP/1.1, `END_STREAM` over HTTP/2. A tunnel dropped
/// before that, or [`abort`](Self::abort)ed, closes abruptly instead,
/// which tells the peer that TCP payload may be missing: over HTTP/1.1
/// the TCP connection to the proxy is reset (an RST), over HTTP/2 the
/// stream is reset with `CONNECT_ERROR`.
///
/// Capsules of other types, which extensions may define, are skipped
/// without being buffered.
#[derive(Debug)]
pub struct TcpTunnel {
    sender: TcpSender,
    receiver: TcpReceiver,
}

/// The sending side of the data stream, shared by the two halves so that
/// whichever sees the second `FINAL_DATA` closes it.
struct Out {
    writer: Writer,
    encoder: Encoder,
    /// Whether the send stream was closed, cleanly or not.
    closed: bool,
}

impl Out {
    /// Closes the send stream cleanly once `FINAL_DATA` went both ways.
    async fn close_if_done(&mut self, fin_received: bool) -> Result<(), Error> {
        if self.closed || !fin_received || !self.encoder.is_finished() {
            return Ok(());
        }
        self.closed = true;
        let flushed = self.writer.flush().await;
        self.writer.shutdown().await;
        flushed
    }

    fn abort(&mut self) {
        if !self.closed {
            self.closed = true;
            self.writer.abort();
        }
    }
}

impl Drop for Out {
    /// A stream that did not close cleanly closes abruptly.
    fn drop(&mut self) {
        self.abort();
    }
}

struct Shared {
    out: Mutex<Out>,
    /// Whether the peer's `FINAL_DATA` arrived whole.
    fin_received: AtomicBool,
}

impl TcpTunnel {
    /// A tunnel over `transport`.
    pub(crate) fn new(transport: Transport) -> Self {
        let (reader, writer, input) = transport.split();
        let shared = Arc::new(Shared {
            out: Mutex::new(Out {
                writer,
                encoder: Encoder::new(),
                closed: false,
            }),
            fin_received: AtomicBool::new(false),
        });
        Self {
            sender: TcpSender {
                shared: Arc::clone(&shared),
            },
            receiver: TcpReceiver {
                reader,
                // Capsules of other types are dropped: none is buffered.
                decoder: Decoder::new(0),
                pending: input,
                pos: 0,
                buf: Vec::new(),
                done: false,
                shared,
            },
        }
    }

    /// Sends TCP payload: see [`TcpSender::send`].
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.sender.send(payload).await
    }

    /// Ends this direction with `FINAL_DATA`: see [`TcpSender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The next TCP payload: see [`TcpReceiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>, Error>> {
        self.receiver.recv().await
    }

    /// Closes the tunnel abruptly, as a TCP RST does: see
    /// [`TcpSender::abort`].
    pub fn abort(self) {
        self.sender.abort();
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (TcpSender, TcpReceiver) {
        (self.sender, self.receiver)
    }

    /// Relays between the tunnel and `tcp`, as a CONNECT-TCP proxy does
    /// with its TCP connection to the target and a client may do with a
    /// local one, until both sides closed (§3.5).
    ///
    /// Payload goes both ways as it arrives, each direction on its own.
    /// A TCP FIN becomes `FINAL_DATA`, and `FINAL_DATA` a TCP FIN; once
    /// both went both ways, the tunnel closes cleanly and this returns
    /// `Ok`. A TCP RST or a failed write on `tcp` closes the tunnel
    /// abruptly; a tunnel that closes abruptly or carries invalid data
    /// resets `tcp` (an RST). Either way this returns the error.
    pub async fn relay(self, tcp: TcpStream) -> Result<(), Error> {
        super::relay(self, tcp, None).await
    }
}

/// The sending half of a [`TcpTunnel`].
pub struct TcpSender {
    shared: Arc<Shared>,
}

impl fmt::Debug for TcpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpSender").finish_non_exhaustive()
    }
}

impl TcpSender {
    /// Sends TCP payload in `DATA` capsules and waits until it is
    /// written: over HTTP/2 while the peer's flow control has no room.
    /// Empty payload sends nothing. Fails with
    /// [`ErrorKind::ConnectionClosed`] after [`finish`](Self::finish) or
    /// [`abort`](Self::abort). Cancelling the call may leave part of a
    /// capsule written, after which the stream is broken: abort it.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut out = self.shared.out.lock().await;
        if out.closed || out.encoder.is_finished() {
            return Err(ErrorKind::ConnectionClosed.into());
        }
        let mut buf = Vec::with_capacity(payload.len().min(MAX_DATA) + 8);
        for chunk in payload.chunks(MAX_DATA) {
            buf.clear();
            out.encoder.encode_data(chunk, &mut buf)?;
            out.writer.write_all(&buf).await?;
        }
        out.writer.flush().await
    }

    /// Sends `FINAL_DATA`: this direction is over, as after a TCP FIN
    /// (§3.5); the peer's payload keeps arriving. The data stream closes
    /// cleanly once the peer's `FINAL_DATA` arrived too. Calling it again
    /// does nothing; after [`abort`](Self::abort) it fails with
    /// [`ErrorKind::ConnectionClosed`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        let mut out = self.shared.out.lock().await;
        if out.closed {
            return Err(ErrorKind::ConnectionClosed.into());
        }
        if !out.encoder.is_finished() {
            let mut buf = Vec::with_capacity(2);
            out.encoder.encode_final_data(b"", &mut buf)?;
            out.writer.write_all(&buf).await?;
            out.writer.flush().await?;
        }
        let fin_received = self.shared.fin_received.load(Ordering::Acquire);
        out.close_if_done(fin_received).await
    }

    /// Closes the data stream abruptly, as a TCP RST does (§3.5): over
    /// HTTP/1.1 the TCP connection to the peer is reset once the
    /// receiving half is dropped too, over HTTP/2 the stream is reset with
    /// `CONNECT_ERROR` at once. Does nothing once the stream closed
    /// cleanly.
    pub fn abort(self) {
        if let Ok(mut out) = self.shared.out.try_lock() {
            out.abort();
        }
        // Otherwise the other half holds the stream for a moment: it is
        // aborted when the last half is dropped, unless it closed cleanly.
    }
}

/// The receiving half of a [`TcpTunnel`].
pub struct TcpReceiver {
    reader: Reader,
    decoder: Decoder,
    /// Bytes received and not consumed, from `pos` on.
    pending: Vec<u8>,
    pos: usize,
    buf: Vec<u8>,
    done: bool,
    shared: Arc<Shared>,
}

impl fmt::Debug for TcpReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpReceiver")
            .field("decoder", &self.decoder)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl TcpReceiver {
    /// The next TCP payload, as it arrives, or `None` once the peer's
    /// `FINAL_DATA` arrived: it closed its direction, as with a TCP FIN.
    ///
    /// A data stream that ends without `FINAL_DATA` or inside a capsule,
    /// or carries payload after `FINAL_DATA`, fails with
    /// [`ErrorKind::TcpStream`]; a reset HTTP/2 stream or TCP connection
    /// with its error. Either means the payload may be cut short, as after
    /// a TCP RST (§3.5, §3.5.1). After an error or the end, it returns
    /// `None`.
    ///
    /// It is cancel safe: in `tokio::select!`, no payload is lost when
    /// another branch completes first.
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>, Error>> {
        loop {
            if self.done {
                return None;
            }
            match self.decoder.decode(&self.pending[self.pos..]) {
                Ok((n, Some(Event::Data(payload)))) => {
                    let payload = payload.to_vec();
                    self.pos += n;
                    return Some(Ok(payload));
                }
                Ok((n, Some(Event::Fin))) => {
                    self.pos += n;
                    self.done = true;
                    self.shared.fin_received.store(true, Ordering::Release);
                    // The sending half closes the stream when it finishes,
                    // if it holds it now.
                    if let Ok(mut out) = self.shared.out.try_lock()
                        && let Err(error) = out.close_if_done(true).await
                    {
                        return Some(Err(error));
                    }
                    return None;
                }
                // Capsules of other types are dropped (RFC 9297 §3.2).
                Ok((n, Some(_))) => {
                    self.pos += n;
                    continue;
                }
                Ok((n, None)) if n > 0 => {
                    self.pos += n;
                    continue;
                }
                // More bytes are needed.
                Ok((_, None)) => {}
                Err(error) => {
                    self.done = true;
                    return Some(Err(error.into()));
                }
            }
            if self.pos > 0 {
                self.pending.drain(..self.pos);
                self.pos = 0;
            }
            match self.reader.read(&mut self.buf).await {
                Ok(true) => self.pending.extend_from_slice(&self.buf),
                Ok(false) => {
                    self.done = true;
                    return self
                        .decoder
                        .finish(self.pending.len())
                        .err()
                        .map(|e| Err(e.into()));
                }
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        }
    }
}
