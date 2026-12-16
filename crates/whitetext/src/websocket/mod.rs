//! WebSocket connections (RFC 6455) on Tokio.
//!
//! A [`WebSocket`] runs the connection state machine of `whitetext-ws`
//! ([`crate::ws::conn`]) in a task of its own, over either carrier of the
//! opening handshake:
//!
//! - HTTP/1.1: a `GET` with `Upgrade: websocket`, after whose 101 response
//!   the TCP connection carries the frames;
//! - HTTP/2 over cleartext (`h2c`) with the `extended-connect` feature: an
//!   extended `CONNECT` with the `websocket` protocol (RFC 8441), whose
//!   stream carries the frames in its request and response bodies.
//!
//! The client opens connections with
//! [`Client::websocket`](crate::client::Client::websocket) and
//! [`Client::websocket_with`](crate::client::Client::websocket_with),
//! over HTTP/2 when the client uses HTTP/2 with prior knowledge. A server
//! [`Service`](crate::server::Service) accepts them with [`Accept`]: it
//! answers with the response that [`Accept::accept`] makes and spawns a
//! task that awaits the [`Upgrade`], which yields the `WebSocket` once the
//! response is sent. `wss://` waits for the TLS integration.
//!
//! The task answers pings and the closing handshake, and fails the
//! connection when the peer breaks the protocol (§7.1.7). Messages are
//! bounded by [`Config::max_message_size`]; reading pauses while the
//! application leaves [`Event`]s unread, and sending waits while the
//! peer does not read. After both close frames, the server closes the
//! transport first and the client waits for that, for at most
//! [`CLOSE_TIMEOUT`] (§7.1.1); a peer that does not answer a close frame
//! within that time is disconnected. There is no idle timeout: send pings
//! to keep a connection alive or to notice a silent peer.
//!
//! ```no_run
//! use whitetext::server::Server;
//! use whitetext::websocket::{Accept, Event};
//! use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
//!
//! /// Sends every message back.
//! async fn echo(request: Request<Body>) -> Response<Body> {
//!     let accept = match Accept::read(request) {
//!         Ok(accept) => accept,
//!         Err(refusal) => return refusal,
//!     };
//!     let Ok((response, upgrade)) = accept.accept(None) else {
//!         return Response::new(ResponseHead::new(StatusCode::BAD_REQUEST), Body::empty());
//!     };
//!     tokio::spawn(async move {
//!         let Ok(mut socket) = upgrade.await else { return };
//!         while let Some(Ok(event)) = socket.recv().await {
//!             if let Event::Message(message) = event {
//!                 if socket.send(message).await.is_err() {
//!                     break;
//!                 }
//!             }
//!         }
//!     });
//!     response
//! }
//!
//! # async fn run() -> Result<(), whitetext::Error> {
//! # let server = Server::bind("127.0.0.1:0").await?;
//! # tokio::spawn(server.serve(echo));
//! let client = whitetext::client::Client::new();
//! let mut socket = client.websocket("ws://127.0.0.1:8080/echo").await?;
//! socket.send_text("hello").await?;
//! let echoed = socket.recv().await;
//! socket.close(None).await?;
//! # Ok(())
//! # }
//! ```

mod accept;
mod driver;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use std::sync::Mutex;
use tokio::sync::{Notify, mpsc, oneshot};
use whitetext_ws::frame::ClosePayload;

use crate::error::Error;

pub use accept::{Accept, Upgrade};
pub(crate) use driver::{Io, Transport};
pub use whitetext_ws::conn::{Config, Event, Message};
pub use whitetext_ws::frame::CloseCode;

/// How long a closing connection waits for the peer: for its close frame
/// after this end sent one, and, on the client, for the server to close
/// the transport after the closing handshake.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Takes over a server connection after the 101 response that an
/// [`Accept`] made: the transport and the bytes read past the request.
pub(crate) type Claim = oneshot::Sender<(Box<dyn Io>, Vec<u8>)>;

/// Commands waiting for the connection's task.
const COMMANDS: usize = 8;
/// Events waiting for the application.
const EVENTS: usize = 16;

/// How a client opens a WebSocket connection, for
/// [`Client::websocket_with`](crate::client::Client::websocket_with).
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Options {
    /// The subprotocols to offer, in order of preference (§1.9).
    pub protocols: Vec<String>,
    /// The limits of the connection.
    pub config: Config,
}

impl Options {
    /// Offers `protocols`, in order of preference.
    pub fn protocols<'a>(mut self, protocols: impl IntoIterator<Item = &'a str>) -> Self {
        self.protocols = protocols.into_iter().map(String::from).collect();
        self
    }

    /// The limits of the connection.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }
}

/// An open WebSocket connection.
///
/// Its task runs until the connection closes, also after the
/// `WebSocket` is dropped. Dropping it, or both halves of
/// [`split`](Self::split) and every clone of the [`Sender`], starts the
/// closing handshake with status 1000 (Normal Closure) once what was
/// sent is written; if that does not finish within [`CLOSE_TIMEOUT`],
/// because the peer stopped reading, the transport is dropped.
#[derive(Debug)]
pub struct WebSocket {
    sender: Sender,
    receiver: Receiver,
    protocol: Option<String>,
}

impl WebSocket {
    /// Starts the task of `conn` over `transport`.
    pub(crate) fn start(
        conn: whitetext_ws::conn::Connection,
        transport: Transport,
        protocol: Option<String>,
    ) -> Self {
        let (commands_tx, commands_rx) = mpsc::channel(COMMANDS);
        let (events_tx, events_rx) = mpsc::channel(EVENTS);
        let shared = Arc::new(Shared::default());
        let (alive, senders) = oneshot::channel();
        tokio::spawn(driver::run(
            conn,
            transport,
            commands_rx,
            events_tx,
            Arc::clone(&shared),
            senders,
        ));
        Self {
            sender: Sender {
                commands: commands_tx,
                shared,
                _alive: Arc::new(alive),
            },
            receiver: Receiver { events: events_rx },
            protocol,
        }
    }

    /// The subprotocol agreed in the handshake, if any.
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// The next event, or `None` once the connection is closed: after
    /// [`Event::Close`] or an error.
    pub async fn recv(&mut self) -> Option<Result<Event, Error>> {
        self.receiver.recv().await
    }

    /// Sends a message.
    pub async fn send(&self, message: Message) -> Result<(), Error> {
        self.sender.send(message).await
    }

    /// Sends a text message.
    pub async fn send_text(&self, text: impl Into<String>) -> Result<(), Error> {
        self.sender.send_text(text).await
    }

    /// Sends a binary message.
    pub async fn send_binary(&self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        self.sender.send_binary(data).await
    }

    /// Sends a ping, at most 125 octets of application data.
    pub async fn ping(&self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        self.sender.ping(data).await
    }

    /// Starts the closing handshake; see [`Sender::close`].
    pub async fn close(&self, status: Option<(CloseCode, &str)>) -> Result<(), Error> {
        self.sender.close(status).await
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (Sender, Receiver) {
        (self.sender, self.receiver)
    }
}

/// The sending half of a [`WebSocket`]. Clones send on the same
/// connection.
#[derive(Clone, Debug)]
pub struct Sender {
    commands: mpsc::Sender<Command>,
    shared: Arc<Shared>,
    /// Tells the task, by being dropped with the last clone, that nobody
    /// sends any more.
    _alive: Arc<oneshot::Sender<()>>,
}

/// What the application asks of the connection's task.
#[derive(Debug)]
pub(crate) enum Command {
    Message(Message),
    Ping(Vec<u8>),
}

/// The status of a close frame.
pub(crate) type CloseStatus = Option<(CloseCode, String)>;

/// State shared by the senders and the task.
#[derive(Debug, Default)]
pub(crate) struct Shared {
    /// Nothing more is taken: a close was asked for or sent, or the
    /// connection ended.
    pub(crate) closing: AtomicBool,
    /// The close the application asked for, until the task takes it. It
    /// bypasses the commands, which may wait behind unread output.
    pub(crate) close: Mutex<Option<CloseStatus>>,
    /// Wakes the task for `close`.
    pub(crate) close_requested: Notify,
}

impl Sender {
    /// Sends a message. It waits while the task holds 8 commands and
    /// 64 KiB of output that the peer has not read, and fails with
    /// [`SendError::Closed`] once [`close`](Self::close) was called or
    /// the connection is gone, also while it waits.
    ///
    /// [`SendError::Closed`]: whitetext_ws::conn::SendError::Closed
    pub async fn send(&self, message: Message) -> Result<(), Error> {
        self.command(Command::Message(message)).await
    }

    /// Sends a text message.
    pub async fn send_text(&self, text: impl Into<String>) -> Result<(), Error> {
        self.send(Message::Text(text.into())).await
    }

    /// Sends a binary message.
    pub async fn send_binary(&self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        self.send(Message::Binary(data.into())).await
    }

    /// Sends a ping, at most 125 octets of application data (§5.5).
    pub async fn ping(&self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        let data = data.into();
        if data.len() > whitetext_ws::frame::MAX_CONTROL_PAYLOAD {
            return Err(whitetext_ws::conn::SendError::ControlTooLong.into());
        }
        self.command(Command::Ping(data)).await
    }

    /// Starts the closing handshake with `code` and `reason` (at most 123
    /// octets), or with no status for `None` (§7.1.2). Nothing can be sent
    /// afterwards; events keep arriving until the peer's close frame, the
    /// [`Event::Close`] that ends them. It does not wait: the close
    /// frame follows the messages sent before, and the handshake has
    /// [`CLOSE_TIMEOUT`] from this call to finish, also while the peer
    /// does not read. Fails with [`SendError::Closed`] after a first
    /// close or once the connection is gone.
    ///
    /// [`SendError::Closed`]: whitetext_ws::conn::SendError::Closed
    pub async fn close(&self, status: Option<(CloseCode, &str)>) -> Result<(), Error> {
        if let Some((code, reason)) = status {
            ClosePayload::Status(code, reason)
                .encode(&mut Vec::new())
                .map_err(|_| whitetext_ws::conn::SendError::InvalidClose)?;
        }
        let status = status.map(|(code, reason)| (code, reason.to_owned()));
        {
            let mut close = self.shared.close.lock().unwrap_or_else(|e| e.into_inner());
            if self.shared.closing.swap(true, Ordering::AcqRel) {
                return Err(whitetext_ws::conn::SendError::Closed.into());
            }
            *close = Some(status);
        }
        self.shared.close_requested.notify_one();
        Ok(())
    }

    async fn command(&self, command: Command) -> Result<(), Error> {
        let closed = || Error::from(whitetext_ws::conn::SendError::Closed);
        if self.shared.closing.load(Ordering::Acquire) {
            return Err(closed());
        }
        self.commands.send(command).await.map_err(|_| closed())
    }
}

/// The receiving half of a [`WebSocket`].
#[derive(Debug)]
pub struct Receiver {
    events: mpsc::Receiver<Result<Event, Error>>,
}

impl Receiver {
    /// The next event, or `None` once the connection is closed: after
    /// [`Event::Close`] or an error. An error is
    /// [`ErrorKind::WebSocket`] when the peer broke the protocol,
    /// [`ErrorKind::ConnectionClosed`] when the transport closed without
    /// the closing handshake, [`ErrorKind::Timeout`] when a closing
    /// connection did not finish within [`CLOSE_TIMEOUT`] (the peer did
    /// not read the output or answer the close frame, or the application
    /// left events unread so that the answer was not read), or a
    /// transport error.
    ///
    /// [`ErrorKind::WebSocket`]: crate::ErrorKind::WebSocket
    /// [`ErrorKind::ConnectionClosed`]: crate::ErrorKind::ConnectionClosed
    /// [`ErrorKind::Timeout`]: crate::ErrorKind::Timeout
    pub async fn recv(&mut self) -> Option<Result<Event, Error>> {
        self.events.recv().await
    }
}

/// 16 octets for keys and masks, which RFC 6455 asks to be unpredictable
/// (§4.1, §5.3, §10.3).
///
/// They come from SipHash, keyed with the random keys of
/// [`std::hash::RandomState`], over a counter: a pseudorandom function
/// that a peer cannot predict without the keys. The standard library
/// draws the keys from the operating system but promises neither the
/// algorithm nor keys of cryptographic quality (on a target without
/// operating-system randomness they are fixed); a dedicated source of
/// entropy would need a new dependency (docs/Architecture.md).
pub(crate) fn random_bytes() -> [u8; 16] {
    use std::hash::{BuildHasher, RandomState};
    use std::sync::OnceLock;
    use std::sync::atomic::AtomicU64;
    static STATE: OnceLock<RandomState> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let state = STATE.get_or_init(RandomState::new);
    let mut out = [0; 16];
    for half in out.as_chunks_mut::<8>().0 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        *half = state.hash_one(n).to_le_bytes();
    }
    out
}

/// A client connection, which masks its frames with keys from
/// [`random_bytes`].
pub(crate) fn client_connection(config: Config) -> whitetext_ws::conn::Connection {
    whitetext_ws::conn::Connection::client(config, || {
        let [a, b, c, d, ..] = random_bytes();
        [a, b, c, d]
    })
}
