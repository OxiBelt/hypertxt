//! One request and its response, driven in a task.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use whitetext_core::{HeaderMap, Method, Request, Response, StatusCode};
use whitetext_h1::conn::ClientEvent;
use whitetext_h1::framing::{Framing, response_framing};

use super::OnInformational;
use super::pool::{Pooled, Slot};
use crate::body::{Body, BodySender, Frame};
use crate::error::{Error, ErrorKind};

const BODY_CHANNEL: usize = 4;
const READ_BUF: usize = 16 * 1024;

type HeadSender = oneshot::Sender<Result<Response<Body>, Error>>;

/// Sends `request` on `pooled` and returns the response once its head
/// arrives. The task that drives the exchange returns the connection to
/// `slot` if it persists.
pub(super) async fn run(
    pooled: Pooled,
    request: Request<Body>,
    slot: Slot,
    on_informational: Option<OnInformational>,
) -> Result<Response<Body>, Error> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(drive(pooled, request, slot, tx, on_informational));
    rx.await
        .map_err(|_| Error::new(ErrorKind::ConnectionClosed))?
}

/// Whether `error` means that a pooled connection was closed by the server
/// before it answered, so that the request can be sent again.
pub(super) fn is_stale(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::ConnectionClosed => true,
        ErrorKind::Http1(error) => error.kind() == whitetext_h1::ErrorKind::UnexpectedEof,
        ErrorKind::Io(error) => matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

struct Exchange {
    pooled: Pooled,
    method: Method,
    head_tx: Option<HeadSender>,
    on_informational: Option<OnInformational>,
    request_body: Option<Body>,
    response_body: Option<BodySender>,
    pending: Option<Pending>,
    response_done: bool,
    read_buf: Vec<u8>,
    /// Output of the connection not yet written to the transport. It is
    /// written while the response is read, so that a server that answers
    /// while the request is still being sent, and waits for its response
    /// to be read, cannot stall both sides (RFC 10036, incremental
    /// delivery in both directions).
    out: Vec<u8>,
    /// How much of `out` is already written.
    sent: usize,
}

enum Pending {
    Data(Vec<u8>),
    End(HeaderMap),
}

enum Woke {
    RequestFrame(Option<Result<Frame, Error>>),
    Room(bool),
    Read(std::io::Result<usize>),
    Wrote(std::io::Result<usize>),
    /// The caller dropped the response future or the response body.
    Abandoned,
}

async fn drive(
    mut pooled: Pooled,
    request: Request<Body>,
    slot: Slot,
    head_tx: HeadSender,
    on_informational: Option<OnInformational>,
) {
    let (head, body) = request.into_parts();
    let method = head.method.clone();
    if let Err(error) = pooled.conn.send_request(head) {
        let _ = head_tx.send(Err(error.into()));
        return;
    }
    // An empty body ends with the head, before the response can arrive.
    let request_body = if body.is_empty() {
        if let Err(error) = pooled.conn.finish(&HeaderMap::new()) {
            let _ = head_tx.send(Err(error.into()));
            return;
        }
        None
    } else {
        Some(body)
    };
    let mut exchange = Exchange {
        pooled,
        method,
        head_tx: Some(head_tx),
        on_informational,
        request_body,
        response_body: None,
        pending: None,
        response_done: false,
        read_buf: vec![0; READ_BUF],
        out: Vec::new(),
        sent: 0,
    };
    match exchange.run().await {
        Ok(true) => slot.put(exchange.pooled),
        Ok(false) => {}
        Err(error) => exchange.fail(error),
    }
}

impl Exchange {
    /// Drives the exchange; `Ok(true)` when the connection can be reused.
    async fn run(&mut self) -> Result<bool, Error> {
        loop {
            if self.pooled.conn.has_output() {
                let output = self.pooled.conn.take_output();
                if self.out.is_empty() {
                    self.out = output;
                } else {
                    self.out.extend_from_slice(&output);
                }
            }
            if self.response_done {
                if self.request_body.is_some() {
                    // The server answered before the request body was
                    // sent: the rest is not sent and the connection is
                    // not reused.
                    return Ok(false);
                }
                if !self.out.is_empty() && !self.write_output()? {
                    // The request's end did not fit in the transport: the
                    // caller already has the whole response and nothing
                    // could bound a wait for a peer that stopped reading,
                    // so the connection is dropped instead.
                    return Ok(false);
                }
                return Ok(self.pooled.conn.is_ready());
            }
            if self.pooled.conn.is_closed() || self.pooled.conn.is_upgraded() {
                // Output left for a connection that ends is not sent.
                if self.pending.is_some() {
                    // The end of a close-delimited body still has to reach
                    // the reader.
                    self.wait_for_room().await?;
                    continue;
                }
                if self.head_tx.is_some() || self.response_body.is_some() {
                    return Err(ErrorKind::ConnectionClosed.into());
                }
                return Ok(false);
            }
            self.process_events()?;
            if self
                .head_tx
                .as_ref()
                .is_some_and(oneshot::Sender::is_closed)
            {
                // The caller gave up on the response.
                return Ok(false);
            }
            if self.response_done || self.pooled.conn.has_output() {
                continue;
            }
            self.wait().await?;
        }
    }

    /// Writes the rest of the output, once the response was read, as far
    /// as the transport takes it without waiting; `Ok(false)` when some is
    /// left.
    fn write_output(&mut self) -> Result<bool, Error> {
        while self.sent < self.out.len() {
            match self.pooled.io.try_write(&self.out[self.sent..]) {
                Ok(0) => {
                    return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
                }
                Ok(n) => self.sent += n,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Ok(false);
                }
                Err(error) => return Err(error.into()),
            }
        }
        self.out.clear();
        self.sent = 0;
        Ok(true)
    }

    fn process_events(&mut self) -> Result<(), Error> {
        while self.pending.is_none() && !self.response_done {
            let Some(event) = self.pooled.conn.poll_event()? else {
                return Ok(());
            };
            match event {
                ClientEvent::Informational(head) => {
                    if let Some(on_informational) = &self.on_informational
                        && self.head_tx.as_ref().is_some_and(|tx| !tx.is_closed())
                    {
                        on_informational(head);
                    }
                }
                ClientEvent::Response(head) => {
                    let switched = head.status == StatusCode::SWITCHING_PROTOCOLS
                        || (self.method == Method::CONNECT && head.status.is_success());
                    let length = match response_framing(&self.method, &head) {
                        Ok(Framing::Length(n)) => Some(n),
                        Ok(Framing::Empty) => Some(0),
                        _ => None,
                    };
                    let body = if switched {
                        // Protocol switches are not supported by the
                        // high-level client: the connection is dropped.
                        self.response_done = true;
                        self.request_body = None;
                        Body::empty()
                    } else {
                        let (sender, body) = Body::channel_with_length(BODY_CHANNEL, length);
                        self.response_body = Some(sender);
                        body
                    };
                    if let Some(head_tx) = self.head_tx.take() {
                        let _ = head_tx.send(Ok(Response::new(head, body)));
                    }
                }
                ClientEvent::Data(data) => self.pending = Some(Pending::Data(data)),
                ClientEvent::End(trailers) => self.pending = Some(Pending::End(trailers)),
            }
            if !self.deliver_ready() {
                return Err(ErrorKind::BodyIncomplete.into());
            }
        }
        Ok(())
    }

    /// Delivers the pending piece of the response body if its channel has
    /// room. `false` when the caller dropped the body.
    fn deliver_ready(&mut self) -> bool {
        let Some(pending) = self.pending.take() else {
            return true;
        };
        let Some(sender) = &self.response_body else {
            return true;
        };
        let ended = match sender.channel_sender().try_reserve() {
            Ok(permit) => match pending {
                Pending::Data(data) => {
                    permit.send(Ok(Frame::Data(data)));
                    false
                }
                Pending::End(trailers) => {
                    if !trailers.is_empty() {
                        permit.send(Ok(Frame::Trailers(trailers)));
                    }
                    true
                }
            },
            Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {
                self.pending = Some(pending);
                return true;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => return false,
        };
        if ended {
            self.response_done = true;
            if let Some(sender) = self.response_body.take() {
                sender.finish();
            }
        }
        true
    }

    async fn wait_for_room(&mut self) -> Result<(), Error> {
        let room = match &self.response_body {
            Some(sender) => sender.channel_sender().reserve().await.is_ok(),
            None => false,
        };
        if !room || !self.deliver_ready() {
            return Err(ErrorKind::BodyIncomplete.into());
        }
        Ok(())
    }

    async fn wait(&mut self) -> Result<(), Error> {
        // The next piece of the request body is taken only once the last
        // one was written, which bounds the output held here.
        let writing = !self.out.is_empty();
        let sending = self.request_body.is_some() && !writing;
        let has_pending = self.pending.is_some();
        let reading = self.pooled.conn.wants_read() && !has_pending;
        let has_head_tx = self.head_tx.is_some();
        let has_response_body = self.response_body.is_some();
        let woke = {
            let head_tx = &mut self.head_tx;
            let request_body = &mut self.request_body;
            let response_body = &self.response_body;
            let (mut reader, mut writer) = self.pooled.io.split();
            let read_buf = &mut self.read_buf;
            let out = &self.out[self.sent..];
            tokio::select! {
                written = writer.write(out), if writing => Woke::Wrote(written),
                frame = async {
                    match request_body {
                        Some(body) => body.frame().await,
                        None => None,
                    }
                }, if sending => Woke::RequestFrame(frame),
                room = async {
                    match response_body {
                        Some(sender) => sender.channel_sender().reserve().await.is_ok(),
                        None => false,
                    }
                }, if has_pending => Woke::Room(room),
                read = reader.read(read_buf), if reading => Woke::Read(read),
                () = async {
                    match head_tx {
                        Some(head_tx) => head_tx.closed().await,
                        None => std::future::pending().await,
                    }
                }, if has_head_tx => Woke::Abandoned,
                () = async {
                    match response_body {
                        Some(sender) => sender.channel_sender().closed().await,
                        None => std::future::pending().await,
                    }
                }, if has_response_body && !has_pending => Woke::Abandoned,
            }
        };
        match woke {
            Woke::RequestFrame(Some(Ok(Frame::Data(data)))) => {
                self.pooled.conn.send_data(&data)?;
            }
            Woke::RequestFrame(Some(Ok(Frame::Trailers(trailers)))) => {
                self.request_body = None;
                self.pooled.conn.finish(&trailers)?;
            }
            Woke::RequestFrame(None) => {
                self.request_body = None;
                self.pooled.conn.finish(&HeaderMap::new())?;
            }
            Woke::RequestFrame(Some(Err(error))) => return Err(error),
            Woke::Room(true) => {
                if !self.deliver_ready() {
                    return Err(ErrorKind::BodyIncomplete.into());
                }
            }
            Woke::Room(false) => return Err(ErrorKind::BodyIncomplete.into()),
            Woke::Abandoned => {
                self.pooled.conn.close();
                self.head_tx = None;
                self.response_body = None;
            }
            Woke::Wrote(written) => match written? {
                0 => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                n => {
                    self.sent += n;
                    if self.sent == self.out.len() {
                        self.out.clear();
                        self.sent = 0;
                    }
                }
            },
            Woke::Read(read) => match read? {
                0 => self.pooled.conn.receive_eof(),
                n => self.pooled.conn.receive(&self.read_buf[..n]),
            },
        }
        Ok(())
    }

    /// Reports `error` to whoever waits for the response, and drops the
    /// connection.
    fn fail(&mut self, error: Error) {
        if let Some(head_tx) = self.head_tx.take() {
            let _ = head_tx.send(Err(error));
        } else if let Some(sender) = self.response_body.take() {
            sender.fail(error);
        }
    }
}
