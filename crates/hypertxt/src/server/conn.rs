//! Serving one HTTP/1.1 connection.

use std::future::Future;
use std::pin::Pin;
use std::time::SystemTime;

use hypertxt_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode,
};
use hypertxt_h1::conn::{ServerConnection, ServerEvent};
use hypertxt_h1::framing::{Framing, request_framing, response_has_body};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, sleep_until};

use super::{Config, Service, Upgraded};
use crate::body::{Body, BodySender, Frame};
use crate::error::Error;

/// Frames buffered between the connection and a request body.
const BODY_CHANNEL: usize = 4;
const READ_BUF: usize = 16 * 1024;

type Handler<'a> = Pin<Box<dyn Future<Output = Response<Body>> + Send + 'a>>;

/// Serves one connection with `service` until it closes, and returns the
/// transport if it switched protocols.
///
/// `io` is any transport, such as a TCP or TLS stream. Peer errors are
/// answered with the status [`hypertxt_h1::Error::status`] suggests
/// before the connection closes, and also returned.
pub async fn serve_connection<'a, T, S>(
    io: T,
    service: &'a S,
    config: &'a Config,
) -> Result<Option<Upgraded<T>>, Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Service + ?Sized,
{
    Driver {
        io,
        conn: ServerConnection::with_limits(config.limits),
        config,
        read_buf: vec![0; READ_BUF],
        handler: None,
        request_body: None,
        pending: None,
        response_body: None,
        upgrade_request: None,
        request_method: Method::GET,
        deadline: None,
        awaiting_demand: false,
        error: None,
    }
    .run(service)
    .await
}

struct Driver<'a, T> {
    io: T,
    conn: ServerConnection,
    config: &'a Config,
    read_buf: Vec<u8>,
    handler: Option<Handler<'a>>,
    /// Feeds the body of the request being handled.
    request_body: Option<BodySender>,
    /// A piece of the request body waiting for room in its channel.
    pending: Option<Pending>,
    response_body: Option<Body>,
    upgrade_request: Option<RequestHead>,
    request_method: Method,
    /// When the peer must have sent the next request head.
    deadline: Option<Instant>,
    /// The request expects `100-continue`: its body is not read from the
    /// connection, which would send the 100 response, until the service
    /// reads it.
    awaiting_demand: bool,
    error: Option<Error>,
}

enum Pending {
    Data(Vec<u8>),
    End(HeaderMap),
}

impl<'a, T: AsyncRead + AsyncWrite + Unpin> Driver<'a, T> {
    async fn run<S: Service + ?Sized>(
        mut self,
        service: &'a S,
    ) -> Result<Option<Upgraded<T>>, Error> {
        loop {
            if self.conn.has_output() {
                self.io.write_all(&self.conn.take_output()).await?;
            }
            if let Some(upgraded) = self.conn.take_upgraded() {
                self.io.write_all(&upgraded.output).await?;
                self.io.flush().await?;
                let Some(request) = self.upgrade_request.take() else {
                    return Ok(None);
                };
                return Ok(Some(Upgraded {
                    request,
                    io: self.io,
                    read_buf: upgraded.input,
                }));
            }
            if self.conn.is_closed() {
                self.io.flush().await?;
                let _ = self.io.shutdown().await;
                return match self.error.take() {
                    Some(error) => Err(error),
                    None => Ok(None),
                };
            }
            self.process_events(service)?;
            if self.conn.has_output() || self.conn.is_upgraded() || self.conn.is_closed() {
                continue;
            }
            self.update_deadline();
            self.wait().await?;
        }
    }

    /// Takes the connection's events until it needs more input, or until a
    /// piece of body waits for its reader.
    fn process_events<S: Service + ?Sized>(&mut self, service: &'a S) -> Result<(), Error> {
        while self.pending.is_none() && !self.awaiting_demand {
            let event = match self.conn.poll_event() {
                Ok(Some(event)) => event,
                Ok(None) => return Ok(()),
                Err(error) => {
                    self.on_peer_error(error)?;
                    return Ok(());
                }
            };
            match event {
                ServerEvent::Request(head) => self.start_request(service, head),
                ServerEvent::Data(data) => self.pending = Some(Pending::Data(data)),
                ServerEvent::End(trailers) => self.pending = Some(Pending::End(trailers)),
            }
            self.deliver_ready();
        }
        Ok(())
    }

    fn start_request<S: Service + ?Sized>(&mut self, service: &'a S, head: RequestHead) {
        self.deadline = None;
        self.request_method = head.method.clone();
        let length = match request_framing(&head) {
            Ok(Framing::Length(n)) => Some(n),
            Ok(Framing::Empty) => Some(0),
            _ => None,
        };
        self.awaiting_demand = head.version == hypertxt_core::Version::Http11
            && length != Some(0)
            && head
                .headers
                .get(HeaderName::EXPECT)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
        if head.headers.contains(HeaderName::UPGRADE) || head.method == Method::CONNECT {
            self.upgrade_request = Some(head.clone());
        }
        let (sender, body) = Body::channel_with_length(BODY_CHANNEL, length);
        self.request_body = Some(sender);
        self.handler = Some(Box::pin(service.call(Request::new(head, body))));
    }

    /// Delivers the pending piece of body without waiting when its reader
    /// is gone (it is dropped) or has room.
    fn deliver_ready(&mut self) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let Some(sender) = &self.request_body else {
            return;
        };
        if sender.is_closed() {
            // The service dropped the body: the data is read and dropped
            // so that the connection can persist.
            if matches!(pending, Pending::End(_)) {
                self.request_body = None;
            }
            return;
        }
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
            Err(_) => {
                self.pending = Some(pending);
                false
            }
        };
        if ended && let Some(sender) = self.request_body.take() {
            sender.finish();
        }
    }

    fn on_peer_error(&mut self, error: hypertxt_h1::Error) -> Result<(), Error> {
        if !error.is_peer() {
            return Err(error.into());
        }
        if let Some(sender) = self.request_body.take() {
            // The handler sees a truncated body.
            drop(sender);
        }
        self.pending = None;
        if let Some(status) = error.status()
            && self.handler.is_none()
            && self.response_body.is_none()
        {
            let mut head = ResponseHead::new(status);
            head.headers
                .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
            if self.conn.send_response(head).is_ok() {
                let _ = self.conn.finish(&HeaderMap::new());
            }
        }
        self.handler = None;
        self.response_body = None;
        // Close whatever state the connection is in.
        if !self.conn.is_closed() {
            self.conn.close();
        }
        self.error = Some(error.into());
        Ok(())
    }

    /// Waits for the handler, room for the pending body piece, the next
    /// piece of the response body, input, or the deadline, whichever comes
    /// first.
    async fn wait(&mut self) -> Result<(), Error> {
        let reading = self.conn.wants_read() && self.pending.is_none();
        let has_handler = self.handler.is_some();
        let has_pending = self.pending.is_some();
        let has_response_body = self.response_body.is_some();
        let awaiting_demand = self.awaiting_demand;
        let deadline = self.deadline;
        let woke = {
            let handler = &mut self.handler;
            let request_body = &self.request_body;
            let response_body = &mut self.response_body;
            let io = &mut self.io;
            let read_buf = &mut self.read_buf;
            tokio::select! {
                response = async {
                    match handler {
                        Some(handler) => handler.await,
                        None => std::future::pending().await,
                    }
                }, if has_handler => Woke::Response(response),
                room = async {
                    match request_body {
                        Some(sender) => sender.channel_sender().reserve().await.is_ok(),
                        None => false,
                    }
                }, if has_pending => Woke::Room(room),
                () = async {
                    match request_body {
                        // A service that drops the body without reading it
                        // refuses it: no 100 (Continue) is sent.
                        Some(sender) => sender.demanded().await,
                        None => std::future::pending().await,
                    }
                }, if awaiting_demand => Woke::Demand,
                frame = async {
                    match response_body {
                        Some(body) => body.frame().await,
                        None => None,
                    }
                }, if has_response_body => Woke::Frame(frame),
                read = io.read(read_buf), if reading => Woke::Read(read),
                () = async {
                    match deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if deadline.is_some() => Woke::Deadline,
                // Nothing can make progress: the peer cannot be read (its
                // input is full) and nothing else is pending.
                else => Woke::Stuck,
            }
        };
        match woke {
            Woke::Response(response) => {
                self.handler = None;
                self.send_response(response)?;
            }
            Woke::Room(true) => self.deliver_ready(),
            Woke::Room(false) => {
                // The reader is gone: the piece is dropped.
                if let Some(Pending::End(_)) = self.pending.take() {
                    self.request_body = None;
                }
            }
            Woke::Frame(frame) => self.send_frame(frame)?,
            Woke::Read(read) => {
                let n = read?;
                if n == 0 {
                    self.conn.receive_eof();
                } else {
                    if self.conn.is_idle() && self.handler.is_none() {
                        // The first bytes of a head: the head timeout
                        // replaces the keep-alive timeout.
                        self.deadline = self.config.header_read_timeout.map(|t| Instant::now() + t);
                    }
                    self.conn.receive(&self.read_buf[..n]);
                }
            }
            Woke::Demand => self.awaiting_demand = false,
            Woke::Deadline | Woke::Stuck => {
                // An idle or slow peer: close without a response.
                self.conn.close();
            }
        }
        Ok(())
    }

    fn send_response(&mut self, response: Response<Body>) -> Result<(), Error> {
        self.awaiting_demand = false;
        let (mut head, body) = response.into_parts();
        let status = head.status;
        let switching = status == StatusCode::SWITCHING_PROTOCOLS
            || (self.request_method == Method::CONNECT && status.is_success());
        if status.is_informational() && !switching {
            // A service answers with its final response; an interim one
            // would leave the request unanswered.
            return self.internal_error(hypertxt_h1::Error::from(hypertxt_h1::ErrorKind::User(
                hypertxt_h1::UserError::InvalidHead,
            )));
        }
        let has_body = response_has_body(&self.request_method, status);
        if has_body
            && !head.headers.contains(HeaderName::CONTENT_LENGTH)
            && !head.headers.contains(HeaderName::TRANSFER_ENCODING)
            && let Some(length) = body.length()
        {
            head.headers
                .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
        }
        if self.config.date_header && !head.headers.contains(HeaderName::DATE) {
            let date = crate::date::imf_fixdate(SystemTime::now());
            if let Ok(value) = HeaderValue::try_from(date) {
                head.headers.append(HeaderName::DATE, value);
            }
        }
        if status != StatusCode::SWITCHING_PROTOCOLS
            && !(self.request_method == Method::CONNECT && status.is_success())
        {
            self.upgrade_request = None;
        }
        if let Err(error) = self.conn.send_response(head) {
            return self.internal_error(error);
        }
        if switching {
            // The switch takes effect once the request is read.
            return Ok(());
        }
        if !has_body {
            self.conn.finish(&HeaderMap::new())?;
            return Ok(());
        }
        self.response_body = Some(body);
        Ok(())
    }

    /// Answers a response the service made invalid for HTTP/1.1 with 500
    /// and closes.
    fn internal_error(&mut self, error: hypertxt_h1::Error) -> Result<(), Error> {
        let mut head = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
        self.conn.send_response(head)?;
        self.conn.finish(&HeaderMap::new())?;
        self.error = Some(error.into());
        Ok(())
    }

    fn send_frame(&mut self, frame: Option<Result<Frame, Error>>) -> Result<(), Error> {
        match frame {
            Some(Ok(Frame::Data(data))) => self.conn.send_data(&data)?,
            Some(Ok(Frame::Trailers(trailers))) => {
                self.response_body = None;
                self.conn.finish(&trailers)?;
            }
            None => {
                self.response_body = None;
                self.conn.finish(&HeaderMap::new())?;
            }
            Some(Err(error)) => {
                // The body failed: the response cannot be completed, so
                // the connection closes and the peer sees it truncated.
                self.response_body = None;
                self.conn.close();
                self.error = Some(error);
            }
        }
        Ok(())
    }

    /// Arms a deadline between requests: the keep-alive timeout while no
    /// input is buffered, the head timeout once part of the next head is.
    /// A deadline set earlier between the same requests stays.
    fn update_deadline(&mut self) {
        let between = self.conn.is_awaiting_request()
            && self.handler.is_none()
            && self.response_body.is_none();
        if !between || self.deadline.is_some() {
            return;
        }
        let timeout = if self.conn.is_idle() {
            self.config.keep_alive_timeout
        } else {
            self.config.header_read_timeout
        };
        self.deadline = timeout.map(|t| Instant::now() + t);
    }
}

enum Woke {
    Response(Response<Body>),
    Room(bool),
    Frame(Option<Result<Frame, Error>>),
    Read(std::io::Result<usize>),
    Demand,
    Deadline,
    Stuck,
}
