//! HTTP/2 over cleartext (`h2c`) with prior knowledge: one connection per
//! host, shared by concurrent requests.
//!
//! A connection runs in a task of its own, which takes requests through a
//! channel. The task polls the transport, the request bodies and the
//! callers together, and moves what became ready through the sans-I/O
//! `whitetext_h2::Connection`. Requests beyond the server's concurrency
//! limit wait in the task until a stream closes.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Sleep, sleep_until};
use whitetext_core::{HeaderMap, HeaderName, Method, RequestHead, Response, ResponseHead};
use whitetext_h2::frame::{ErrorCode, StreamId};
use whitetext_h2::{Connection, Event, SendError};

use super::OnInformational;
use super::pool::Key;
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::http2::{self, BODY_CHANNEL, Inbox, Outbox, Pushed, Transport};

type Reply = oneshot::Sender<Outcome>;
type Pump = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Requests queued for a connection task.
const COMMANDS: usize = 64;
/// How many connections a request tries when they close before taking it.
const ATTEMPTS: usize = 3;
/// In-memory request bodies up to this size are copied, to send the
/// request again if the server refuses its stream unprocessed.
const RETRY_COPY: u64 = 64 * 1024;

/// A request for a connection task.
pub(super) struct Command {
    head: RequestHead,
    body: Body,
    reply: Reply,
    on_informational: Option<OnInformational>,
}

/// What became of a request.
enum Outcome {
    Done(Result<Response<Body>, Error>),
    /// The connection closed before the request went out: it can go to
    /// another connection as it is.
    Unsent(RequestHead, Body),
}

/// How to open a connection.
#[derive(Clone, Debug)]
pub(super) struct Connector {
    pub(super) connect_timeout: Option<Duration>,
    pub(super) config: whitetext_h2::Config,
    pub(super) idle_timeout: Duration,
    /// Where alternative services that `ALTSVC` frames advertise go.
    #[cfg(feature = "alt-svc")]
    pub(super) alt_svc: std::sync::Arc<super::alt_svc::Known>,
}

/// The HTTP/2 connections of a client, one per host.
#[derive(Debug, Default)]
pub(super) struct Connections {
    live: Mutex<HashMap<Key, mpsc::Sender<Command>>>,
}

impl Connections {
    /// Sends `head` and `body` on the connection to `key`, opening one when
    /// there is none or it is closing, and returns the response once its
    /// head arrives. A request that the server refused unprocessed is sent
    /// once more if its body is small and in memory.
    pub(super) async fn send(
        &self,
        key: &Key,
        head: RequestHead,
        body: Body,
        connector: &Connector,
        on_informational: Option<OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let copy = body
            .length()
            .is_some_and(|n| n <= RETRY_COPY)
            .then(|| body.try_clone())
            .flatten()
            .map(|body| (head.clone(), body));
        match self
            .send_once(key, head, body, connector, on_informational.clone())
            .await
        {
            Err(error) if is_refused(&error) => match copy {
                Some((head, body)) => {
                    self.send_once(key, head, body, connector, on_informational)
                        .await
                }
                None => Err(error),
            },
            result => result,
        }
    }

    async fn send_once(
        &self,
        key: &Key,
        mut head: RequestHead,
        mut body: Body,
        connector: &Connector,
        on_informational: Option<OnInformational>,
    ) -> Result<Response<Body>, Error> {
        for _ in 0..ATTEMPTS {
            let tx = self.connection(key, connector);
            let (reply, outcome) = oneshot::channel();
            if let Err(mpsc::error::SendError(command)) = tx
                .send(Command {
                    head,
                    body,
                    reply,
                    on_informational: on_informational.clone(),
                })
                .await
            {
                self.forget(key, &tx);
                (head, body) = (command.head, command.body);
                continue;
            }
            match outcome.await {
                Ok(Outcome::Done(result)) => return result,
                Ok(Outcome::Unsent(h, b)) => {
                    self.forget(key, &tx);
                    (head, body) = (h, b);
                }
                Err(_) => return Err(Error::new(ErrorKind::ConnectionClosed)),
            }
        }
        Err(refused())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, mpsc::Sender<Command>>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The connection to `key` that takes requests, started when there is
    /// none: requests sent meanwhile wait for it to connect, so there is
    /// one connection per host (RFC 9113 §9.1).
    fn connection(&self, key: &Key, connector: &Connector) -> mpsc::Sender<Command> {
        let mut live = self.lock();
        if let Some(tx) = live.get(key)
            && !tx.is_closed()
        {
            return tx.clone();
        }
        live.retain(|_, tx| !tx.is_closed());
        let (tx, rx) = mpsc::channel(COMMANDS);
        live.insert(key.clone(), tx.clone());
        tokio::spawn(start(key.clone(), connector.clone(), rx));
        tx
    }

    /// Forgets the connection to `key` if it is still `tx`.
    fn forget(&self, key: &Key, tx: &mpsc::Sender<Command>) {
        let mut live = self.lock();
        if live.get(key).is_some_and(|live| live.same_channel(tx)) {
            live.remove(key);
        }
    }
}

/// Connects, then drives the connection; requests that came meanwhile
/// fail with the connection error.
async fn start(key: Key, connector: Connector, mut commands: mpsc::Receiver<Command>) {
    let connect = TcpStream::connect((key.host.as_str(), key.port));
    let io = match connector.connect_timeout {
        Some(timeout) => match tokio::time::timeout(timeout, connect).await {
            Ok(io) => io.map_err(Error::from),
            Err(_) => Err(Error::new(ErrorKind::Timeout)),
        },
        None => connect.await.map_err(Error::from),
    };
    let io = match io {
        Ok(io) => io,
        Err(error) => {
            commands.close();
            while let Ok(command) = commands.try_recv() {
                let _ = command.reply.send(Outcome::Done(Err(copy_error(&error))));
            }
            return;
        }
    };
    let _ = io.set_nodelay(true);
    let mut driver = Driver {
        #[cfg(feature = "alt-svc")]
        alt_svc: (connector.alt_svc, super::alt_svc::origin_of(&key)),
        transport: Transport::new(io),
        conn: Connection::client(connector.config),
        commands,
        waiting: VecDeque::new(),
        streams: BTreeMap::new(),
        idle_timeout: connector.idle_timeout,
        idle: None,
        closing: false,
    };
    driver.run().await;
}

/// The error of a request the server did not process, which can be sent
/// again (RFC 9113 §8.7).
fn refused() -> Error {
    http2::reset_error(ErrorCode::REFUSED_STREAM)
}

/// Whether `error` means the request was not processed.
fn is_refused(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Http2Stream(code) if *code == ErrorCode::REFUSED_STREAM
    )
}

/// An error like `error`, for each request it ends.
fn copy_error(error: &Error) -> Error {
    match error.kind() {
        ErrorKind::Http2(error) => Error::new(ErrorKind::Http2(error.clone())),
        ErrorKind::Io(error) => Error::new(ErrorKind::Io(std::io::Error::new(
            error.kind(),
            error.to_string(),
        ))),
        ErrorKind::Timeout => Error::new(ErrorKind::Timeout),
        _ => Error::new(ErrorKind::ConnectionClosed),
    }
}

/// One request and its response on a stream.
struct Exchange {
    /// Whoever waits for the response head.
    reply: Option<Reply>,
    response: Option<Inbox>,
    /// The request body, fed by `pump`.
    body: Option<Outbox>,
    pump: Option<Pump>,
    /// Whether the response has no content whatever it says.
    no_content: bool,
    /// Whether the request is a `CONNECT`, whose 2xx response carries a
    /// tunnel rather than content.
    connect: bool,
    /// Why the request body failed, for `advance` to act on.
    failed: Option<Error>,
    /// Where interim responses go.
    on_informational: Option<OnInformational>,
}

struct Driver {
    transport: Transport<TcpStream>,
    conn: Connection,
    commands: mpsc::Receiver<Command>,
    /// Requests waiting for a stream.
    waiting: VecDeque<Command>,
    streams: BTreeMap<StreamId, Exchange>,
    idle_timeout: Duration,
    idle: Option<Pin<Box<Sleep>>>,
    /// Whether new requests are refused: the connection is closing.
    closing: bool,
    /// The client's alternative services, and the origin of this
    /// connection.
    #[cfg(feature = "alt-svc")]
    alt_svc: (std::sync::Arc<super::alt_svc::Known>, String),
}

impl Driver {
    async fn run(&mut self) {
        loop {
            self.process_events();
            self.open_streams();
            self.advance();
            if self.conn.is_closed() || self.transport.is_read_closed() {
                return self.finish(None).await;
            }
            if self.closing && self.streams.is_empty() && self.waiting.is_empty() {
                let _ = self.conn.go_away();
                return self.finish(None).await;
            }
            self.update_idle();
            if let Err(error) = poll_fn(|cx| self.poll(cx)).await {
                return self.finish(Some(error)).await;
            }
        }
    }

    /// Ends the connection: requests not sent go elsewhere, responses in
    /// progress fail, and complete responses are still delivered.
    async fn finish(&mut self, error: Option<Error>) {
        self.stop_taking();
        let error = match (error, self.conn.error()) {
            (Some(error), _) => error,
            (None, Some(error)) if error.code != ErrorCode::NO_ERROR => {
                Error::new(ErrorKind::Http2(error.clone()))
            }
            _ => Error::new(ErrorKind::ConnectionClosed),
        };
        let mut complete = BTreeMap::new();
        for (id, mut exchange) in std::mem::take(&mut self.streams) {
            match exchange.response.take() {
                Some(inbox) if inbox.has_ended() => {
                    complete.insert(id, inbox);
                }
                response => {
                    exchange.response = response;
                    fail_exchange(&mut exchange, copy_error(&error));
                }
            }
        }
        if !self.conn.is_closed() {
            self.conn.abort(ErrorCode::NO_ERROR, "closing");
        }
        let _ = self.transport.close(&mut self.conn, false).await;
        // The rest of complete responses goes to their readers.
        let conn = &mut self.conn;
        poll_fn(|cx| {
            complete.retain(|&id, inbox| {
                while inbox.deliver(conn, id) | inbox.poll_room(conn, id, cx) {}
                !inbox.is_done()
            });
            if complete.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    /// Takes no new request: those queued or waiting go to another
    /// connection.
    fn stop_taking(&mut self) {
        self.closing = true;
        self.commands.close();
        while let Ok(command) = self.commands.try_recv() {
            self.waiting.push_back(command);
        }
        for command in self.waiting.drain(..) {
            let _ = command
                .reply
                .send(Outcome::Unsent(command.head, command.body));
        }
    }

    fn process_events(&mut self) {
        while let Some(event) = self.conn.poll_event() {
            match event {
                Event::Informational { stream_id, head } => {
                    if let Some(Exchange {
                        reply: Some(reply),
                        on_informational: Some(on_informational),
                        ..
                    }) = self.streams.get(&stream_id)
                        && !reply.is_closed()
                    {
                        on_informational(head);
                    }
                }
                Event::Response {
                    stream_id,
                    head,
                    end_stream,
                } => self.on_response(stream_id, head, end_stream),
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => match self.streams.get_mut(&stream_id) {
                    Some(Exchange {
                        response: Some(inbox),
                        ..
                    }) => inbox.push(data, end_stream),
                    _ => self.conn.release_capacity(stream_id, data.len()),
                },
                Event::Trailers {
                    stream_id,
                    trailers,
                } => {
                    if let Some(Exchange {
                        response: Some(inbox),
                        ..
                    }) = self.streams.get_mut(&stream_id)
                    {
                        inbox.push_end(trailers);
                    }
                }
                Event::Reset {
                    stream_id,
                    error_code,
                    ..
                } => self.on_reset(stream_id, error_code),
                // New requests go to a new connection.
                Event::GoAway { .. } => self.stop_taking(),
                // On a stream, the frame is for the origin of its request,
                // which is the connection's. On stream 0, only the
                // connection's origin is taken, the one origin this
                // cleartext connection is authoritative for (RFC 7838 §4,
                // RFC 9110 §4.3.2).
                #[cfg(feature = "alt-svc")]
                Event::AltSvc {
                    origin, alt_svc, ..
                } => {
                    let (known, own) = &self.alt_svc;
                    if origin.as_ref().is_none_or(|origin| origin == own) {
                        known.record(own, &alt_svc);
                    }
                }
                _ => {}
            }
        }
    }

    fn on_response(&mut self, id: StreamId, head: ResponseHead, end_stream: bool) {
        let Some(exchange) = self.streams.get_mut(&id) else {
            return;
        };
        let status = head.status.as_u16();
        let length = if end_stream || exchange.no_content || status == 204 || status == 304 {
            Some(0)
        } else if exchange.connect && head.status.is_success() {
            // The tunnel's data has no length (RFC 9110 §9.3.6).
            None
        } else {
            // The HTTP/2 layer checked the value.
            head.headers
                .get(HeaderName::CONTENT_LENGTH)
                .and_then(|v| std::str::from_utf8(v.as_bytes()).ok()?.parse().ok())
        };
        let (sender, body) = Body::channel_with_length(BODY_CHANNEL, length);
        let mut inbox = Inbox::new(sender);
        if end_stream {
            inbox.push_end(HeaderMap::new());
        }
        exchange.response = Some(inbox);
        if let Some(reply) = exchange.reply.take() {
            let _ = reply.send(Outcome::Done(Ok(Response::new(head, body))));
        }
    }

    fn on_reset(&mut self, id: StreamId, code: ErrorCode) {
        let Some(exchange) = self.streams.get_mut(&id) else {
            return;
        };
        // A complete response stands; the server only stops the request
        // body (RFC 9113 §8.1), and the rest of the response is delivered.
        exchange.body = None;
        exchange.pump = None;
        if !exchange.response.as_ref().is_some_and(Inbox::has_ended) {
            fail_exchange(exchange, http2::reset_error(code));
            self.streams.remove(&id);
        }
    }

    /// Opens streams for waiting requests while the server allows.
    fn open_streams(&mut self) {
        // Extended CONNECT requests wait for the server's settings, which
        // tell whether it accepts them (RFC 8441 §3).
        let mut held = VecDeque::new();
        while !self.closing {
            let Some(command) = self.waiting.pop_front() else {
                break;
            };
            if command.head.protocol.is_some() && !self.conn.peer_settings_received() {
                held.push_back(command);
                continue;
            }
            let Command {
                head,
                mut body,
                reply,
                on_informational,
            } = command;
            if reply.is_closed() {
                continue;
            }
            let end_stream = body.is_empty();
            let id = match self.conn.send_request(&head, end_stream) {
                Ok(id) => id,
                Err(SendError::ConcurrencyLimit) => {
                    self.waiting.push_front(Command {
                        head,
                        body,
                        reply,
                        on_informational,
                    });
                    break;
                }
                Err(SendError::Closed | SendError::StreamIdsExhausted) => {
                    self.waiting.push_front(Command {
                        head,
                        body,
                        reply,
                        on_informational,
                    });
                    self.stop_taking();
                    break;
                }
                Err(error) => {
                    let _ = reply.send(Outcome::Done(Err(error.into())));
                    continue;
                }
            };
            let (outbox, pump) = if end_stream {
                (None, None)
            } else {
                let (tx, outbox) = http2::outbox();
                let body = std::mem::take(&mut body);
                let pump: Pump = Box::pin(http2::forward(body, tx));
                (Some(outbox), Some(pump))
            };
            self.streams.insert(
                id,
                Exchange {
                    reply: Some(reply),
                    response: None,
                    body: outbox,
                    pump,
                    no_content: head.method == Method::HEAD,
                    connect: head.method == Method::CONNECT,
                    failed: None,
                    on_informational,
                },
            );
        }
        while let Some(command) = held.pop_back() {
            self.waiting.push_front(command);
        }
        if self.closing {
            // What waits goes to another connection.
            self.stop_taking();
        }
    }

    /// Moves what is ready on every stream through the connection, and
    /// forgets the exchanges that are over.
    fn advance(&mut self) {
        let mut over = Vec::new();
        for (&id, exchange) in &mut self.streams {
            if let Some(inbox) = &mut exchange.response {
                inbox.deliver(&mut self.conn, id);
            }
            if let Some(outbox) = &mut exchange.body {
                loop {
                    match outbox.push(&mut self.conn, id) {
                        Ok(Pushed::Some) => continue,
                        Ok(Pushed::Nothing) => break,
                        Ok(Pushed::Done) => {
                            exchange.body = None;
                            break;
                        }
                        Err(error) => {
                            exchange.failed = Some(error);
                            break;
                        }
                    }
                }
            }
            let complete = exchange.response.as_ref().is_some_and(Inbox::has_ended);
            if let Some(error) = exchange.failed.take() {
                // The request body failed: the server must not take the
                // request as complete. A complete response still stands.
                let code = http2::reset_code(&error, ErrorCode::CANCEL);
                let _ = self.conn.reset_stream(id, code);
                exchange.body = None;
                exchange.pump = None;
                if !complete {
                    fail_exchange(exchange, error);
                    over.push(id);
                    continue;
                }
            }
            let abandoned = exchange
                .reply
                .as_ref()
                .is_some_and(oneshot::Sender::is_closed)
                || exchange.response.as_ref().is_some_and(Inbox::is_abandoned);
            let answered = exchange.reply.is_none() && exchange.response.is_none();
            if abandoned {
                let _ = self.conn.reset_stream(id, ErrorCode::CANCEL);
                over.push(id);
            } else if answered
                || (exchange.response.as_ref().is_some_and(Inbox::is_done)
                    && exchange.body.is_none())
            {
                over.push(id);
            }
        }
        for id in over {
            self.streams.remove(&id);
        }
    }

    fn update_idle(&mut self) {
        if !self.streams.is_empty() || !self.waiting.is_empty() {
            self.idle = None;
        } else if self.idle.is_none() {
            self.idle = Some(Box::pin(sleep_until(Instant::now() + self.idle_timeout)));
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let mut progress = match self.transport.poll(&mut self.conn, cx) {
            Poll::Ready(Ok(())) => true,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => false,
        };
        // New requests wait here only up to the concurrency limit, so the
        // channel pushes back on callers.
        while !self.closing && self.waiting.len() < COMMANDS {
            match self.commands.poll_recv(cx) {
                Poll::Ready(Some(command)) => {
                    self.waiting.push_back(command);
                    progress = true;
                }
                Poll::Ready(None) => {
                    // The client is gone.
                    self.closing = true;
                    progress = true;
                }
                Poll::Pending => break,
            }
        }
        for (&id, exchange) in &mut self.streams {
            if let Some(pump) = &mut exchange.pump
                && pump.as_mut().poll(cx).is_ready()
            {
                exchange.pump = None;
                progress = true;
            }
            if let Some(outbox) = &mut exchange.body {
                match outbox.poll_next(cx) {
                    Ok(moved) => progress |= moved,
                    Err(error) => {
                        exchange.failed = Some(error);
                        progress = true;
                    }
                }
            }
            if let Some(reply) = &mut exchange.reply
                && reply.poll_closed(cx).is_ready()
            {
                progress = true;
            }
            if let Some(inbox) = &mut exchange.response {
                progress |= inbox.poll_room(&mut self.conn, id, cx);
                progress |= inbox.poll_abandoned(cx);
            }
        }
        // Callers that gave up while waiting for a stream leave.
        let before = self.waiting.len();
        self.waiting
            .retain_mut(|command| command.reply.poll_closed(cx).is_pending());
        progress |= self.waiting.len() != before;
        if let Some(idle) = &mut self.idle
            && idle.as_mut().poll(cx).is_ready()
        {
            // Idle: new requests go to a new connection.
            self.idle = None;
            self.stop_taking();
            progress = true;
        }
        if progress {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

/// Reports `error` to whoever waits for the exchange.
fn fail_exchange(exchange: &mut Exchange, error: Error) {
    if let Some(reply) = exchange.reply.take() {
        let _ = reply.send(Outcome::Done(Err(error)));
    } else if let Some(inbox) = &mut exchange.response
        && !inbox.has_ended()
    {
        inbox.fail(error);
    }
}
