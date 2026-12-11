//! HTTP/2 over cleartext (`h2c`) with prior knowledge: one connection per
//! host, shared by concurrent requests.
//!
//! A connection runs in a task of its own, which takes requests through a
//! channel. The task polls the transport, the request bodies and the
//! callers together, and moves what became ready through the sans-I/O
//! `hypertxt_h2::Connection`. Requests beyond the server's concurrency
//! limit wait in the task until a stream closes.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use hypertxt_core::{HeaderMap, HeaderName, Method, RequestHead, Response, ResponseHead};
use hypertxt_h2::frame::{ErrorCode, StreamId};
use hypertxt_h2::{Connection, Event, SendError};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Sleep, sleep_until};

use super::pool::Key;
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::http2::{self, BODY_CHANNEL, Inbox, Outbox, Pushed, Transport};

type Reply = oneshot::Sender<Result<Response<Body>, Error>>;
type Pump = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Requests queued for a connection task.
const COMMANDS: usize = 64;

/// A request for a connection task.
pub(super) struct Command {
    head: RequestHead,
    body: Body,
    reply: Reply,
}

/// The HTTP/2 connections of a client, one per host.
#[derive(Debug, Default)]
pub(super) struct Connections {
    live: Mutex<HashMap<Key, mpsc::Sender<Command>>>,
}

impl Connections {
    /// Sends `head` and `body` on the connection to `key`, opened with
    /// `connect` when there is none or it is closing, and returns the
    /// response once its head arrives.
    pub(super) async fn send<F, Fut>(
        &self,
        key: &Key,
        head: RequestHead,
        body: Body,
        connect: F,
    ) -> Result<Response<Body>, Error>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(TcpStream, hypertxt_h2::Config, Duration), Error>>,
    {
        let (reply, response) = oneshot::channel();
        let mut command = Command { head, body, reply };
        let live = self.get(key);
        if let Some(tx) = live {
            match tx.send(command).await {
                Ok(()) => return wait(response).await,
                Err(mpsc::error::SendError(back)) => command = back,
            }
        }
        let (io, config, idle) = connect().await?;
        let (tx, rx) = mpsc::channel(COMMANDS);
        tokio::spawn(drive(io, Connection::client(config), rx, idle));
        self.lock().insert(key.clone(), tx.clone());
        if tx.send(command).await.is_err() {
            return Err(refused());
        }
        wait(response).await
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, mpsc::Sender<Command>>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The connection to `key`, if one takes requests.
    fn get(&self, key: &Key) -> Option<mpsc::Sender<Command>> {
        let mut live = self.lock();
        match live.get(key) {
            Some(tx) if !tx.is_closed() => Some(tx.clone()),
            Some(_) => {
                live.remove(key);
                None
            }
            None => None,
        }
    }
}

async fn wait(
    response: oneshot::Receiver<Result<Response<Body>, Error>>,
) -> Result<Response<Body>, Error> {
    response
        .await
        .map_err(|_| Error::new(ErrorKind::ConnectionClosed))?
}

/// The error of a request the server did not process, which can be sent
/// again (RFC 9113 §8.7).
fn refused() -> Error {
    http2::reset_error(ErrorCode::REFUSED_STREAM)
}

/// Whether `error` means the request was not processed.
pub(super) fn is_refused(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Http2Stream(code) if *code == ErrorCode::REFUSED_STREAM
    )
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
}

async fn drive(io: TcpStream, conn: Connection, commands: mpsc::Receiver<Command>, idle: Duration) {
    let mut driver = Driver {
        transport: Transport::new(io),
        conn,
        commands,
        waiting: VecDeque::new(),
        streams: BTreeMap::new(),
        idle_timeout: idle,
        idle: None,
        closing: false,
    };
    driver.run().await;
}

impl Driver {
    async fn run(&mut self) {
        loop {
            self.process_events();
            self.open_streams();
            self.advance();
            if self.conn.is_closed() || self.transport.is_read_closed() {
                return self.finish().await;
            }
            if self.closing && self.streams.is_empty() && self.waiting.is_empty() {
                let _ = self.conn.go_away();
                return self.finish().await;
            }
            self.update_idle();
            if poll_fn(|cx| self.poll(cx)).await.is_err() {
                return self.finish().await;
            }
        }
    }

    /// Ends the connection: what is left fails.
    async fn finish(&mut self) {
        self.commands.close();
        let error = match self.conn.error() {
            Some(error) if error.code != ErrorCode::NO_ERROR => {
                Error::new(ErrorKind::Http2(error.clone()))
            }
            _ => Error::new(ErrorKind::ConnectionClosed),
        };
        for (_, mut exchange) in std::mem::take(&mut self.streams) {
            fail_exchange(&mut exchange, clone_error(&error));
        }
        // Requests that never got a stream can be sent elsewhere.
        while let Ok(command) = self.commands.try_recv() {
            self.waiting.push_back(command);
        }
        for command in self.waiting.drain(..) {
            let _ = command.reply.send(Err(refused()));
        }
        if !self.conn.is_closed() {
            self.conn.abort(ErrorCode::NO_ERROR, "closing");
        }
        let _ = self.transport.close(&mut self.conn).await;
    }

    fn process_events(&mut self) {
        while let Some(event) = self.conn.poll_event() {
            match event {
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
                Event::GoAway { .. } => {
                    // New requests go to a new connection.
                    self.closing = true;
                    self.commands.close();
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
            let _ = reply.send(Ok(Response::new(head, body)));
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

    /// Takes new requests and opens streams for them while the server
    /// allows.
    fn open_streams(&mut self) {
        while !self.closing && self.conn.can_open_stream() {
            let Some(command) = self.waiting.pop_front() else {
                break;
            };
            let Command {
                head,
                mut body,
                reply,
            } = command;
            if reply.is_closed() {
                continue;
            }
            let end_stream = body.is_empty();
            let id = match self.conn.send_request(&head, end_stream) {
                Ok(id) => id,
                Err(SendError::ConcurrencyLimit) => {
                    self.waiting.push_front(Command { head, body, reply });
                    break;
                }
                Err(SendError::Closed | SendError::StreamIdsExhausted) => {
                    self.closing = true;
                    self.waiting.push_front(Command { head, body, reply });
                    break;
                }
                Err(error) => {
                    let _ = reply.send(Err(error.into()));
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
                },
            );
        }
        if self.closing {
            // Requests for a closing connection go to a new one.
            for command in self.waiting.drain(..) {
                let _ = command.reply.send(Err(refused()));
            }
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
            let mut failed = None;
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
                            failed = Some(error);
                            break;
                        }
                    }
                }
            }
            let abandoned = exchange
                .reply
                .as_ref()
                .is_some_and(oneshot::Sender::is_closed)
                || exchange.response.as_ref().is_some_and(Inbox::is_abandoned);
            if let Some(error) = failed {
                // The request body failed: the server must not take the
                // request as complete.
                let _ = self.conn.reset_stream(id, ErrorCode::CANCEL);
                fail_exchange(exchange, error);
                over.push(id);
            } else if abandoned {
                let _ = self.conn.reset_stream(id, ErrorCode::CANCEL);
                over.push(id);
            } else if exchange.response.as_ref().is_some_and(Inbox::is_done)
                && exchange.body.is_none()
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
                        let _ = self.conn.reset_stream(id, ErrorCode::CANCEL);
                        exchange.body = None;
                        fail_exchange(exchange, error);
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
        if let Some(idle) = &mut self.idle
            && idle.as_mut().poll(cx).is_ready()
        {
            // Idle: new requests go to a new connection.
            self.idle = None;
            self.closing = true;
            self.commands.close();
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
        let _ = reply.send(Err(error));
    } else if let Some(inbox) = &mut exchange.response {
        inbox.fail(error);
    }
}

fn clone_error(error: &Error) -> Error {
    match error.kind() {
        ErrorKind::Http2(error) => Error::new(ErrorKind::Http2(error.clone())),
        _ => Error::new(ErrorKind::ConnectionClosed),
    }
}
