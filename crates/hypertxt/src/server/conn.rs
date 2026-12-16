//! Serving one HTTP/1.1 connection.

use std::future::Future;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode,
};
use whitetext_h1::conn::{ServerConnection, ServerEvent};
use whitetext_h1::framing::{Framing, request_framing, response_has_body};

use super::{Config, Service, Upgraded};
use crate::body::{Body, BodySender, Frame};
use crate::error::Error;

/// Frames buffered between the connection and a request body.
const BODY_CHANNEL: usize = 4;
const READ_BUF: usize = 16 * 1024;
/// How long, and for how many bytes, a connection closed after a peer
/// error still reads what the peer sends.
const LINGER: std::time::Duration = std::time::Duration::from_secs(2);
const LINGER_BYTES: usize = 1 << 20;

type Handler<'a> = Pin<Box<dyn Future<Output = Response<Body>> + Send + 'a>>;

/// Serves one connection with `service` until it closes, and returns the
/// transport if it switched protocols.
///
/// `io` is any transport, such as a TCP or TLS stream. Peer errors are
/// answered with the status [`whitetext_h1::Error::status`] suggests
/// before the connection closes, and also returned.
pub async fn serve_connection<'a, T, S>(
    #[cfg_attr(not(feature = "h2"), allow(unused_mut))] mut io: T,
    service: &'a S,
    config: &'a Config,
) -> Result<Option<Upgraded<T>>, Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Service + ?Sized,
{
    #[cfg(feature = "h2")]
    let prefix = match &config.http2 {
        Some(h2_config) => match sniff(&mut io, config).await? {
            Sniffed::Http2(input) => {
                let conn = whitetext_h2::Connection::server(h2_config.clone());
                super::h2::serve(io, service, config, conn, &input).await?;
                return Ok(None);
            }
            Sniffed::Http1(input, deadline) => (input, deadline),
            Sniffed::Closed => {
                let _ = io.shutdown().await;
                return Ok(None);
            }
        },
        None => (Vec::new(), None),
    };
    #[cfg(not(feature = "h2"))]
    let prefix: (Vec<u8>, Option<Instant>) = (Vec::new(), None);
    let (prefix, head_deadline) = prefix;
    let mut driver = Driver {
        io,
        conn: ServerConnection::with_limits(config.limits),
        config,
        read_buf: vec![0; READ_BUF],
        handler: None,
        request_body: None,
        pending: None,
        response_body: None,
        informational: None,
        upgrade_request: None,
        claim: None,
        request_method: Method::GET,
        deadline: None,
        awaiting_demand: false,
        error: None,
        linger: false,
        #[cfg(feature = "h2")]
        h2_upgrade: None,
    };
    if !prefix.is_empty() {
        // The head timeout started with the first byte.
        driver.deadline = head_deadline;
        driver.conn.receive(&prefix);
    }
    driver.run(service).await
}

#[cfg(feature = "h2")]
enum Sniffed {
    /// The connection starts with the HTTP/2 preface (prior knowledge);
    /// the input read so far, preface included.
    Http2(Vec<u8>),
    /// HTTP/1.1, the input read so far, and when the head that it starts
    /// must be complete.
    Http1(Vec<u8>, Option<Instant>),
    /// The peer sent nothing in time, or closed.
    Closed,
}

/// Reads until the input is known to start with the HTTP/2 connection
/// preface or not. The wait for the first byte is the keep-alive timeout,
/// and for the rest of the preface the head timeout.
#[cfg(feature = "h2")]
async fn sniff<T: AsyncRead + Unpin>(io: &mut T, config: &Config) -> Result<Sniffed, Error> {
    let preface = whitetext_h2::frame::PREFACE;
    let mut input = Vec::new();
    let mut chunk = vec![0; READ_BUF];
    let mut deadline = config.keep_alive_timeout.map(|t| Instant::now() + t);
    loop {
        let n = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, io.read(&mut chunk)).await {
                Ok(read) => read?,
                Err(_) => return Ok(Sniffed::Closed),
            },
            None => io.read(&mut chunk).await?,
        };
        if n == 0 {
            return Ok(Sniffed::Closed);
        }
        if input.is_empty() {
            deadline = config.header_read_timeout.map(|t| Instant::now() + t);
        }
        input.extend_from_slice(&chunk[..n]);
        let m = input.len().min(preface.len());
        if input[..m] != preface[..m] {
            return Ok(Sniffed::Http1(input, deadline));
        }
        if m == preface.len() {
            return Ok(Sniffed::Http2(input));
        }
    }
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
    /// The interim responses the service sends before its final one.
    informational: Option<mpsc::Receiver<ResponseHead>>,
    upgrade_request: Option<RequestHead>,
    /// Where the response that switched protocols asked the connection
    /// to go.
    claim: Option<crate::body::Claim>,
    request_method: Method,
    /// When the peer must have sent the next request head.
    deadline: Option<Instant>,
    /// The request expects `100-continue`: its body is not read from the
    /// connection, which would send the 100 response, until the service
    /// reads it.
    awaiting_demand: bool,
    error: Option<Error>,
    /// The connection closes after a peer error, possibly with unread
    /// request bytes: read them for a while after the close, so that the
    /// error response is not lost to a reset (RFC 9112 §9.6).
    linger: bool,
    /// The HTTP/2 connection that takes over once the 101 response to an
    /// `Upgrade: h2c` request is sent.
    #[cfg(feature = "h2")]
    h2_upgrade: Option<whitetext_h2::Connection>,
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
                #[cfg(feature = "h2")]
                if let Some(conn) = self.h2_upgrade.take() {
                    let config = self.config;
                    super::h2::serve(self.io, service, config, conn, &upgraded.input).await?;
                    return Ok(None);
                }
                let Some(request) = self.upgrade_request.take() else {
                    return Ok(None);
                };
                return Ok(Some(Upgraded {
                    request,
                    io: self.io,
                    read_buf: upgraded.input,
                    claim: self.claim.take(),
                }));
            }
            if self.conn.is_closed() {
                self.io.flush().await?;
                let _ = self.io.shutdown().await;
                if self.linger {
                    self.drain().await;
                }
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

    /// Reads and drops what the peer still sends, until it closes, for at
    /// most `LINGER` (or the head timeout, if shorter) and `LINGER_BYTES`.
    /// Without a head timeout the server uses no timer, which the runtime
    /// may lack, and closes at once.
    async fn drain(&mut self) {
        let Some(head_timeout) = self.config.header_read_timeout else {
            return;
        };
        let drain = async {
            let mut total = 0;
            while total < LINGER_BYTES {
                match self.io.read(&mut self.read_buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => total += n,
                }
            }
        };
        let _ = tokio::time::timeout(LINGER.min(head_timeout), drain).await;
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
        #[cfg(feature = "h2")]
        if self.upgrade_to_h2(&head) {
            return;
        }
        self.request_method = head.method.clone();
        let length = match request_framing(&head) {
            Ok(Framing::Length(n)) => Some(n),
            Ok(Framing::Empty) => Some(0),
            _ => None,
        };
        self.awaiting_demand = head.version == whitetext_core::Version::Http11
            && length != Some(0)
            && head
                .headers
                .get(HeaderName::EXPECT)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
        if head.headers.contains(HeaderName::UPGRADE) || head.method == Method::CONNECT {
            self.upgrade_request = Some(head.clone());
        }
        let (sender, mut body) = Body::channel_with_length(BODY_CHANNEL, length);
        self.request_body = Some(sender);
        self.informational = Some(super::informational::channel(&mut body));
        self.handler = Some(Box::pin(service.call(Request::new(head, body))));
    }

    /// Answers an acceptable `Upgrade: h2c` request with 101 (Switching
    /// Protocols) instead of passing it to the service, which then sees it
    /// in HTTP/2. Other requests that ask for it are served in HTTP/1.1,
    /// ignoring the upgrade.
    #[cfg(feature = "h2")]
    fn upgrade_to_h2(&mut self, head: &RequestHead) -> bool {
        let Some(h2_config) = &self.config.http2 else {
            return false;
        };
        if !head.headers.contains(HeaderName::UPGRADE) {
            return false;
        }
        let Ok(conn) = whitetext_h2::Connection::server_upgraded(h2_config.clone(), head.clone())
        else {
            return false;
        };
        let mut response = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
        response
            .headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
        response
            .headers
            .append(HeaderName::UPGRADE, HeaderValue::from_static("h2c"));
        if self.conn.send_response(response).is_err() {
            return false;
        }
        self.request_method = head.method.clone();
        self.h2_upgrade = Some(conn);
        true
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

    fn on_peer_error(&mut self, error: whitetext_h1::Error) -> Result<(), Error> {
        if !error.is_peer() {
            return Err(error.into());
        }
        self.linger = true;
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
            // An origin server with a clock dates its error responses too
            // (RFC 9110 §6.6.1).
            if self.config.date_header {
                head.headers
                    .append(HeaderName::DATE, crate::clock::now().to_header_value());
            }
            if self.conn.send_response(head).is_ok() {
                let _ = self.conn.finish(&HeaderMap::new());
            }
        }
        self.handler = None;
        self.response_body = None;
        self.informational = None;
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
        let has_informational = self.informational.is_some();
        let awaiting_demand = self.awaiting_demand;
        let deadline = self.deadline;
        let woke = {
            let handler = &mut self.handler;
            let request_body = &self.request_body;
            let response_body = &mut self.response_body;
            let informational = &mut self.informational;
            let io = &mut self.io;
            let read_buf = &mut self.read_buf;
            tokio::select! {
                response = async {
                    match handler {
                        Some(handler) => handler.await,
                        None => std::future::pending().await,
                    }
                }, if has_handler => Woke::Response(response),
                head = async {
                    match informational {
                        Some(rx) => rx.recv().await,
                        None => None,
                    }
                }, if has_informational => Woke::Informational(head),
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
                // What the service sent before answering goes first.
                if let Some(mut rx) = self.informational.take() {
                    // Closed first, so that the drain is bounded and a send
                    // that comes after it fails rather than vanishing.
                    rx.close();
                    while let Ok(head) = rx.try_recv() {
                        self.send_informational(head);
                    }
                }
                self.send_response(response)?;
            }
            Woke::Informational(Some(head)) => self.send_informational(head),
            Woke::Informational(None) => self.informational = None,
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
            Woke::Demand => {
                // Interim responses the service sent before it read the
                // body go before the 100 (Continue) that reading sends,
                // whichever the wait saw first.
                let mut queued = Vec::new();
                if let Some(rx) = &mut self.informational {
                    while let Ok(head) = rx.try_recv() {
                        queued.push(head);
                    }
                }
                for head in queued {
                    self.send_informational(head);
                }
                self.awaiting_demand = false;
            }
            Woke::Deadline | Woke::Stuck => {
                // An idle or slow peer: close without a response.
                self.conn.close();
            }
        }
        Ok(())
    }

    /// Sends an interim response of the service. One the connection
    /// refuses, such as one to an HTTP/1.0 request or with framing fields,
    /// is dropped: interim responses are advisory.
    fn send_informational(&mut self, head: ResponseHead) {
        let _ = self.conn.send_response(head);
    }

    fn send_response(&mut self, response: Response<Body>) -> Result<(), Error> {
        self.awaiting_demand = false;
        let (mut head, mut body) = response.into_parts();
        let status = head.status;
        let switching = status == StatusCode::SWITCHING_PROTOCOLS
            || (self.request_method == Method::CONNECT && status.is_success());
        if status.is_informational() && !switching {
            // A service answers with its final response; an interim one
            // would leave the request unanswered.
            return self.internal_error(whitetext_h1::Error::from(whitetext_h1::ErrorKind::User(
                whitetext_h1::UserError::InvalidHead,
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
            head.headers
                .append(HeaderName::DATE, crate::clock::now().to_header_value());
        }
        #[cfg(feature = "alt-svc")]
        if let Some((_, value)) = &self.config.alt_svc
            && advertises(&head, self.request_method == Method::CONNECT)
        {
            head.headers.append(HeaderName::ALT_SVC, value.clone());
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
            self.claim = body.take_upgrade();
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
    fn internal_error(&mut self, error: whitetext_h1::Error) -> Result<(), Error> {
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
    Informational(Option<ResponseHead>),
    Room(bool),
    Frame(Option<Result<Frame, Error>>),
    Read(std::io::Result<usize>),
    Demand,
    Deadline,
    Stuck,
}

/// Whether the advertised alternative services go into `head` (RFC 7838):
/// not when it has its own `Alt-Svc`, nor in 421 (Misdirected Request),
/// whose field clients ignore (§6), nor in interim responses, nor in the
/// 2xx response to a plain `CONNECT`, which opens a tunnel to another
/// origin.
#[cfg(feature = "alt-svc")]
pub(super) fn advertises(head: &ResponseHead, plain_connect: bool) -> bool {
    !head.headers.contains(HeaderName::ALT_SVC)
        && head.status != StatusCode::MISDIRECTED_REQUEST
        && !head.status.is_informational()
        && !(plain_connect && head.status.is_success())
}

#[cfg(all(test, feature = "alt-svc"))]
mod tests {
    use super::advertises;
    use whitetext_core::{HeaderName, HeaderValue, ResponseHead, StatusCode};

    #[test]
    fn which_responses_advertise() {
        let ok = ResponseHead::new(StatusCode::OK);
        assert!(advertises(&ok, false));
        // A tunnel, not a response a client reads fields of.
        assert!(!advertises(&ok, true));
        assert!(advertises(&ResponseHead::new(StatusCode::NOT_FOUND), true));
        let misdirected = ResponseHead::new(StatusCode::MISDIRECTED_REQUEST);
        assert!(!advertises(&misdirected, false));
        let early = ResponseHead::new(StatusCode::CONTINUE);
        assert!(!advertises(&early, false));
        let mut own = ResponseHead::new(StatusCode::OK);
        own.headers
            .append(HeaderName::ALT_SVC, HeaderValue::from_static("clear"));
        assert!(!advertises(&own, false));
    }
}
