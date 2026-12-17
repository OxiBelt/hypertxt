//! TCP payload over a CONNECT-TCP tunnel.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use tokio::net::TcpStream;
use tokio::sync::Mutex;
use whitetext_core::connect_tcp::{Decoder, Encoder, Event, StreamError};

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
///
/// [`Shared::fins`] decides which: each half sets its bit once, and the
/// half that sets the second one closes the stream. The sender sets
/// [`SENT`] while it holds the lock, after its `FINAL_DATA` is written;
/// the receiver sets [`RECEIVED`] and then waits for the lock, which the
/// sender holds only briefly once its direction is over. Closing twice
/// does nothing, so a half that retries a cancelled close is harmless.
struct Out {
    writer: Writer,
    encoder: Encoder,
    closed: Closed,
}

/// Whether the send stream was closed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Closed {
    Open,
    /// After `FINAL_DATA` went both ways.
    Cleanly,
    Abruptly,
}

/// [`Shared::fins`]: our `FINAL_DATA` is written.
const SENT: u8 = 1;
/// [`Shared::fins`]: the peer's `FINAL_DATA` arrived whole.
const RECEIVED: u8 = 2;

impl Out {
    /// Closes the send stream cleanly: `FINAL_DATA` went both ways. A
    /// call cancelled before the end leaves the stream open, to be closed
    /// again or aborted when dropped.
    async fn close(&mut self) -> Result<(), Error> {
        match self.closed {
            Closed::Open => {}
            Closed::Cleanly => return Ok(()),
            Closed::Abruptly => return Err(ErrorKind::ConnectionClosed.into()),
        }
        let flushed = self.writer.flush().await;
        self.writer.shutdown().await;
        self.closed = Closed::Cleanly;
        flushed
    }

    fn abort(&mut self) {
        if self.closed == Closed::Open {
            self.closed = Closed::Abruptly;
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
    /// Which `FINAL_DATA`s went: [`SENT`] and [`RECEIVED`].
    fins: AtomicU8,
}

impl TcpTunnel {
    /// A tunnel over `transport`.
    pub(crate) fn new(transport: Transport) -> Self {
        let (reader, writer, input) = transport.split();
        let shared = Arc::new(Shared {
            out: Mutex::new(Out {
                writer,
                encoder: Encoder::new(),
                closed: Closed::Open,
            }),
            fins: AtomicU8::new(0),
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
                state: State::Open,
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

    /// Waits until the data stream ends after the peer's `FINAL_DATA`:
    /// see [`TcpReceiver::closed`].
    pub async fn closed(&mut self) -> Result<(), Error> {
        self.receiver.closed().await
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
        if out.closed != Closed::Open || out.encoder.is_finished() {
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
    /// does nothing but finish a close that was cancelled; after
    /// [`abort`](Self::abort) it fails with [`ErrorKind::ConnectionClosed`].
    /// Cancelling it while `FINAL_DATA` is written may leave part of it
    /// written: the next call aborts the stream and fails.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let mut out = self.shared.out.lock().await;
        match out.closed {
            Closed::Open => {}
            Closed::Cleanly => return Ok(()),
            Closed::Abruptly => return Err(ErrorKind::ConnectionClosed.into()),
        }
        let mut fins = self.shared.fins.load(Ordering::Acquire);
        if fins & SENT == 0 {
            if out.encoder.is_finished() {
                // An earlier call was cancelled while writing `FINAL_DATA`.
                out.abort();
                return Err(ErrorKind::ConnectionClosed.into());
            }
            let mut buf = Vec::with_capacity(2);
            out.encoder.encode_final_data(b"", &mut buf)?;
            out.writer.write_all(&buf).await?;
            out.writer.flush().await?;
            // The receiver closes the stream if its `FINAL_DATA` comes
            // later.
            fins = self.shared.fins.fetch_or(SENT, Ordering::AcqRel) | SENT;
        }
        if fins & RECEIVED != 0 {
            out.close().await?;
        }
        Ok(())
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
    state: State,
    shared: Arc<Shared>,
}

/// How far a [`TcpReceiver`] got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Payload arrives.
    Open,
    /// The peer's `FINAL_DATA` arrived, and this half owes the clean
    /// close of the stream: our `FINAL_DATA` went before it.
    Closing,
    /// The peer's `FINAL_DATA` arrived; the data stream may still carry
    /// capsules of other types until it ends.
    Finished,
    /// The data stream ended cleanly: nothing more is read.
    Ended,
    /// The data stream failed: nothing more is read.
    Failed,
}

impl fmt::Debug for TcpReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpReceiver")
            .field("decoder", &self.decoder)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl TcpReceiver {
    /// The next TCP payload, as it arrives, or `None` once the peer's
    /// `FINAL_DATA` arrived: it closed its direction, as with a TCP FIN.
    ///
    /// A data stream that ends without `FINAL_DATA` or inside a capsule
    /// fails with [`ErrorKind::TcpStream`]; a reset HTTP/2 stream or TCP
    /// connection with its error. Either means the payload may be cut
    /// short, as after a TCP RST (§3.5, §3.5.1). After an error, or once
    /// `FINAL_DATA` arrived, it returns `None`: [`closed`](Self::closed)
    /// then watches the rest of the data stream.
    ///
    /// It is cancel safe: in `tokio::select!`, no payload is lost when
    /// another branch completes first.
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>, Error>> {
        if self.state != State::Open {
            return match self.state {
                State::Closing => self.close().await.err().map(Err),
                _ => None,
            };
        }
        match self.next().await {
            Ok(Some(payload)) => Some(Ok(payload)),
            Ok(None) => self.close().await.err().map(Err),
            Err(error) => Some(Err(error)),
        }
    }

    /// Waits, after the peer's `FINAL_DATA`, until the data stream ends
    /// (§3.5): `Ok` when it ends cleanly, which the peer does once
    /// `FINAL_DATA` went both ways, and the error when it is reset or
    /// carries TCP payload after `FINAL_DATA` (§3.5.1), which an endpoint
    /// passes on as a TCP RST. Fails with [`ErrorKind::ConnectionClosed`]
    /// before the peer's `FINAL_DATA`, without reading, and after an
    /// error; after the clean end it returns `Ok` again.
    ///
    /// It is cancel safe.
    pub async fn closed(&mut self) -> Result<(), Error> {
        match self.state {
            State::Open | State::Failed => return Err(ErrorKind::ConnectionClosed.into()),
            State::Closing => self.close().await?,
            State::Finished | State::Ended => {}
        }
        if self.state == State::Ended {
            return Ok(());
        }
        match self.next().await {
            // The decoder refuses payload after `FINAL_DATA` already.
            Ok(Some(_)) => Err(StreamError::DataAfterFin.into()),
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Closes the stream cleanly when this half owes it.
    async fn close(&mut self) -> Result<(), Error> {
        if self.state == State::Closing {
            // The sender holds the lock only briefly once its
            // `FINAL_DATA` is written.
            let result = self.shared.out.lock().await.close().await;
            self.state = State::Finished;
            result?;
        }
        Ok(())
    }

    /// The next TCP payload, or `None` at the peer's `FINAL_DATA` and at
    /// the clean end of the data stream after it.
    async fn next(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            match self.decoder.decode(&self.pending[self.pos..]) {
                Ok((n, Some(Event::Data(payload)))) => {
                    let payload = payload.to_vec();
                    self.pos += n;
                    return Ok(Some(payload));
                }
                Ok((n, Some(Event::Fin))) => {
                    self.pos += n;
                    // Whichever half sets the second bit closes the stream.
                    let fins = self.shared.fins.fetch_or(RECEIVED, Ordering::AcqRel);
                    self.state = if fins & SENT != 0 {
                        State::Closing
                    } else {
                        State::Finished
                    };
                    return Ok(None);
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
                    self.state = State::Failed;
                    return Err(error.into());
                }
            }
            if self.pos > 0 {
                self.pending.drain(..self.pos);
                self.pos = 0;
            }
            match self.reader.read(&mut self.buf).await {
                Ok(true) => self.pending.extend_from_slice(&self.buf),
                Ok(false) => {
                    return match self.decoder.finish(self.pending.len()) {
                        Ok(()) => {
                            self.state = State::Ended;
                            Ok(None)
                        }
                        Err(error) => {
                            self.state = State::Failed;
                            Err(error.into())
                        }
                    };
                }
                Err(error) => {
                    self.state = State::Failed;
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    /// A tunnel over a TCP connection, and the peer's end of it.
    async fn pair() -> (TcpTunnel, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap());
        let (ours, theirs) = tokio::join!(ours, listener.accept());
        let tunnel = TcpTunnel::new(Transport::Io(Box::new(ours.unwrap()), Vec::new()));
        (tunnel, theirs.unwrap().0)
    }

    /// What the peer reads until the end, and whether it ended in a reset.
    async fn read_all(peer: &mut TcpStream) -> (Vec<u8>, bool) {
        let mut all = Vec::new();
        let mut buf = [0; 64];
        loop {
            match peer.read(&mut buf).await {
                Ok(0) => return (all, false),
                Ok(n) => all.extend_from_slice(&buf[..n]),
                Err(error) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
                    return (all, true);
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn halves_in_separate_tasks_close_cleanly() {
        for _ in 0..300 {
            let (tunnel, mut peer) = pair().await;
            peer.write_all(&[0x09, 0x00]).await.unwrap();
            let (mut sender, mut receiver) = tunnel.split();
            let finished = tokio::spawn(async move {
                sender.finish().await.unwrap();
                sender
            });
            let received = tokio::spawn(async move {
                assert!(receiver.recv().await.is_none());
                receiver
            });
            let (sender, receiver) = (finished.await.unwrap(), received.await.unwrap());
            drop((sender, receiver));
            assert_eq!(read_all(&mut peer).await, (vec![0x09, 0x00], false));
        }
    }

    #[tokio::test]
    async fn a_cancelled_finish_aborts() {
        // The peer reads nothing: one byte of `FINAL_DATA` fits.
        let (ours, _theirs) = tokio::io::duplex(1);
        let mut tunnel = TcpTunnel::new(Transport::Io(Box::new(ours), Vec::new()));
        let cancelled = tokio::time::timeout(Duration::from_millis(20), tunnel.finish()).await;
        assert!(cancelled.is_err());
        let error = tunnel.finish().await.unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::ConnectionClosed),
            "{error:?}"
        );
        assert!(tunnel.send(b"x").await.is_err());
    }

    #[tokio::test]
    async fn closed_reports_how_the_stream_ends() {
        // Payload after `FINAL_DATA`.
        let (mut tunnel, mut peer) = pair().await;
        peer.write_all(&[0x09, 0x00, 0x08, 0x01, b'x'])
            .await
            .unwrap();
        assert!(tunnel.closed().await.is_err(), "before FINAL_DATA");
        assert!(tunnel.recv().await.is_none());
        let error = tunnel.closed().await.unwrap_err();
        assert!(
            matches!(
                error.kind(),
                ErrorKind::TcpStream(StreamError::DataAfterFin)
            ),
            "{error:?}"
        );

        // A reset after `FINAL_DATA`; the error stays.
        let (mut tunnel, peer) = pair().await;
        let mut peer = peer;
        peer.write_all(&[0x09, 0x00]).await.unwrap();
        assert!(tunnel.recv().await.is_none());
        peer.set_zero_linger().unwrap();
        drop(peer);
        assert!(tunnel.closed().await.is_err());
        assert!(tunnel.closed().await.is_err());

        // A clean end once `FINAL_DATA` went both ways.
        let (mut tunnel, mut peer) = pair().await;
        peer.write_all(&[0x09, 0x00]).await.unwrap();
        assert!(tunnel.recv().await.is_none());
        tunnel.finish().await.unwrap();
        assert_eq!(read_all(&mut peer).await, (vec![0x09, 0x00], false));
        drop(peer);
        tunnel.closed().await.unwrap();
    }
}
