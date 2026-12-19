//! Serving one connection in HTTP/2 over cleartext (`h2c`).
//!
//! Each request runs its service call, then streams its response body,
//! in a future of its own that the connection task polls together with
//! the transport; the connection moves what became ready. Request data is
//! released to the peer's flow control as it enters the body's channel of
//! a few frames, so the peer sends about as fast as the service reads.

use std::collections::{BTreeMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Sleep, sleep_until};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode,
};
use whitetext_h2::frame::{ErrorCode, StreamId};
#[cfg(feature = "priority")]
use whitetext_h2::priority::{Priority, PriorityParams, Scheduler};
use whitetext_h2::{Connection, Event};

use super::{Config, Service};
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::http2::{self, BODY_CHANNEL, Inbox, Outbox, Pushed, Transport};

/// Interim responses of a stream taken from its service but not sent yet.
const INTERIM_QUEUE: usize = 4;

/// The head of a response and the length of its body, if known.
type Head = (ResponseHead, Option<u64>);
type Handler<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Serves `conn` over `io` with `service` until the connection ends.
/// `input` is what was already read from the peer.
pub(super) async fn serve<'a, T, S>(
    io: T,
    service: &'a S,
    config: &'a Config,
    conn: Connection,
    input: &[u8],
) -> Result<(), Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Service + ?Sized,
{
    let mut driver = Driver {
        transport: Transport::new(io),
        conn,
        config,
        streams: BTreeMap::new(),
        idle: None,
        #[cfg(feature = "priority")]
        scheduler: Scheduler::new(),
        #[cfg(feature = "priority")]
        ready: Vec::new(),
        #[cfg(feature = "alt-svc")]
        advertised: Vec::new(),
    };
    if !input.is_empty() {
        let _ = driver.conn.recv(input);
    }
    driver.run(service).await
}

struct Driver<'a, T> {
    transport: Transport<T>,
    conn: Connection,
    config: &'a Config,
    streams: BTreeMap<StreamId, Exchange<'a>>,
    /// Ends the connection when no request comes for a while.
    idle: Option<Pin<Box<Sleep>>>,
    /// Orders the responses to send (RFC 9218 §10).
    #[cfg(feature = "priority")]
    scheduler: Scheduler,
    /// The responses with data to send, kept to reuse its memory.
    #[cfg(feature = "priority")]
    ready: Vec<(StreamId, Priority)>,
    /// The authorities whose alternative services an `ALTSVC` frame
    /// advertised on this connection (RFC 7838 §4), and when.
    #[cfg(feature = "alt-svc")]
    advertised: Vec<(String, Instant)>,
}

/// One request and its response.
struct Exchange<'a> {
    method: Method,
    request: Inbox,
    /// The service call, then the streaming of its response body.
    handler: Option<Handler<'a>>,
    response: Answer,
    body: Outbox,
    /// The interim responses the service sends before its final one, and
    /// those received but not sent yet.
    informational: Option<mpsc::Receiver<ResponseHead>>,
    interim: VecDeque<ResponseHead>,
    /// The parameters of the response's `Priority` field (RFC 9218 §8).
    #[cfg(feature = "priority")]
    priority: Option<PriorityParams>,
    /// The authority of the request, in lowercase, when the server
    /// advertises alternative services.
    #[cfg(feature = "alt-svc")]
    authority: Option<String>,
    /// Whether the request is a plain `CONNECT`, whose 2xx response
    /// starts a tunnel rather than answering for an origin.
    #[cfg(feature = "alt-svc")]
    plain_connect: bool,
}

enum Answer {
    /// The service has not answered yet.
    Waiting(oneshot::Receiver<Head>),
    /// The head is ready to be sent.
    Ready(Head),
    /// The head was sent; the body follows.
    Sending,
    /// The response was sent completely.
    Done,
    /// The service gave up without an answer, or its body failed: the
    /// stream is reset with the code.
    Failed(ErrorCode),
}

impl Exchange<'_> {
    /// Moves what the response body has in hand into the connection.
    fn push_body(&mut self, conn: &mut Connection, id: StreamId) {
        if let Answer::Sending = self.response {
            loop {
                match self.body.push(conn, id) {
                    Ok(Pushed::Some) => continue,
                    Ok(Pushed::Nothing) => break,
                    Ok(Pushed::Done) => {
                        self.response = Answer::Done;
                        break;
                    }
                    Err(_) => {
                        self.response = Answer::Failed(ErrorCode::INTERNAL_ERROR);
                        break;
                    }
                }
            }
        }
    }
}

impl<'a, T: AsyncRead + AsyncWrite + Unpin> Driver<'a, T> {
    async fn run<S: Service + ?Sized>(mut self, service: &'a S) -> Result<(), Error> {
        loop {
            self.process_events(service);
            self.advance();
            if self.conn.is_closed() || self.transport.is_read_closed() {
                return self.finish().await;
            }
            self.update_idle();
            poll_fn(|cx| self.poll(cx)).await?;
        }
    }

    /// Ends the connection: the streams left fail, and what the connection
    /// has for the peer (such as `GOAWAY`) is sent.
    async fn finish(mut self) -> Result<(), Error> {
        for (_, mut exchange) in std::mem::take(&mut self.streams) {
            exchange
                .request
                .fail(Error::new(ErrorKind::ConnectionClosed));
        }
        if !self.conn.is_closed() {
            // The peer ended its input. HTTP/2 has no half-closed
            // connections, so the responses in progress are given up.
            self.conn.abort(ErrorCode::NO_ERROR, "peer closed");
        }
        let closed = self.transport.close(&mut self.conn, true).await;
        match self.conn.error() {
            Some(error) if error.code != ErrorCode::NO_ERROR => Err(error.clone().into()),
            _ => closed,
        }
    }

    fn process_events<S: Service + ?Sized>(&mut self, service: &'a S) {
        while let Some(event) = self.conn.poll_event() {
            match event {
                Event::Request {
                    stream_id,
                    head,
                    end_stream,
                } => self.start(service, stream_id, head, end_stream),
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => match self.streams.get_mut(&stream_id) {
                    Some(exchange) => exchange.request.push(data, end_stream),
                    None => self.conn.release_capacity(stream_id, data.len()),
                },
                Event::Trailers {
                    stream_id,
                    trailers,
                } => {
                    if let Some(exchange) = self.streams.get_mut(&stream_id) {
                        exchange.request.push_end(trailers);
                    }
                }
                Event::Reset {
                    stream_id,
                    error_code,
                    ..
                } => {
                    if let Some(mut exchange) = self.streams.remove(&stream_id) {
                        exchange.request.fail(http2::reset_error(error_code));
                    }
                }
                _ => {}
            }
        }
    }

    fn start<S: Service + ?Sized>(
        &mut self,
        service: &'a S,
        id: StreamId,
        head: RequestHead,
        end_stream: bool,
    ) {
        // The HTTP/2 layer checked the value.
        let length = if end_stream {
            Some(0)
        } else {
            head.headers
                .get(HeaderName::CONTENT_LENGTH)
                .and_then(|v| std::str::from_utf8(v.as_bytes()).ok()?.parse().ok())
        };
        let (sender, mut body) = Body::channel_with_length(BODY_CHANNEL, length);
        let informational = super::informational::channel(&mut body);
        let mut request = Inbox::new(sender);
        if end_stream {
            request.push_end(HeaderMap::new());
        }
        let (head_tx, head_rx) = oneshot::channel();
        let (body_tx, outbox) = http2::outbox();
        let method = head.method.clone();
        #[cfg(feature = "alt-svc")]
        let authority = self.config.alt_svc.as_ref().and(
            head.authority
                .as_ref()
                .map(|a| a.as_str().to_ascii_lowercase()),
        );
        #[cfg(feature = "alt-svc")]
        let plain_connect = head.method == Method::CONNECT && head.protocol.is_none();
        let call = service.call(Request::new(head, body));
        let handler = Box::pin(async move {
            let response: Response<Body> = call.await;
            let (head, body) = response.into_parts();
            if head_tx.send((head, body.length())).is_ok() {
                http2::forward(body, body_tx).await;
            }
        });
        self.streams.insert(
            id,
            Exchange {
                method,
                request,
                handler: Some(handler),
                response: Answer::Waiting(head_rx),
                body: outbox,
                informational: Some(informational),
                interim: VecDeque::new(),
                #[cfg(feature = "priority")]
                priority: None,
                #[cfg(feature = "alt-svc")]
                authority,
                #[cfg(feature = "alt-svc")]
                plain_connect,
            },
        );
    }

    /// Moves what is ready on every stream through the connection, and
    /// forgets the exchanges that are over.
    fn advance(&mut self) {
        for (&id, exchange) in &mut self.streams {
            exchange.request.deliver(&mut self.conn, id);
            // Interim responses go out as the output has room, and before
            // the final response. They are advisory: one HTTP/2 cannot
            // carry is dropped.
            while !exchange.interim.is_empty()
                && self.conn.pending_transmit().len() < http2::WRITE_HIGH_WATER
            {
                if let Some(head) = exchange.interim.pop_front() {
                    let _ = self.conn.send_response(id, &head, false);
                }
            }
            if exchange.interim.is_empty()
                && let Answer::Ready(_) = exchange.response
                && let Answer::Ready(head) =
                    std::mem::replace(&mut exchange.response, Answer::Sending)
            {
                #[cfg(feature = "priority")]
                {
                    exchange.priority = PriorityParams::from_headers(&head.0.headers);
                }
                #[cfg(feature = "alt-svc")]
                let mut head = head;
                #[cfg(feature = "alt-svc")]
                advertise(
                    &mut self.conn,
                    self.config,
                    &mut self.advertised,
                    id,
                    exchange.authority.as_deref(),
                    exchange.plain_connect,
                    &mut head.0,
                );
                let answer = send_head(&mut self.conn, self.config, id, &exchange.method, head);
                exchange.response = answer;
            }
        }
        self.send_bodies();
        let mut over = Vec::new();
        for (&id, exchange) in &mut self.streams {
            match exchange.response {
                Answer::Failed(code) => {
                    // The peer sees the response cut short.
                    let _ = self.conn.reset_stream(id, code);
                    exchange.request.fail(http2::reset_error(code));
                    over.push(id);
                }
                Answer::Done if exchange.request.is_done() || exchange.request.is_abandoned() => {
                    if !exchange.request.has_ended() {
                        // The rest of the request is not needed (RFC 9113
                        // §8.1).
                        let _ = self.conn.reset_stream(id, ErrorCode::NO_ERROR);
                    }
                    over.push(id);
                }
                _ => {}
            }
        }
        for id in over {
            self.streams.remove(&id);
        }
    }

    /// Moves the response bodies that have data in hand into the
    /// connection, in the order of the streams.
    #[cfg(not(feature = "priority"))]
    fn send_bodies(&mut self) {
        for (&id, exchange) in &mut self.streams {
            exchange.push_body(&mut self.conn, id);
        }
    }

    /// Moves the response bodies that have data in hand into the
    /// connection, more important responses first (RFC 9218 §10): each
    /// stream's priority is the one the client asked for, refined by the
    /// `Priority` field of the response (§8). Once the output buffer is
    /// full, the streams that come later wait for the next turn.
    #[cfg(feature = "priority")]
    fn send_bodies(&mut self) {
        let mut ready = std::mem::take(&mut self.ready);
        ready.clear();
        for (&id, exchange) in &self.streams {
            if let Answer::Sending = exchange.response
                && exchange.body.has_data()
            {
                let asked = self.conn.stream_priority(id).unwrap_or_default();
                let priority = exchange.priority.map_or(asked, |p| p.over(asked));
                ready.push((id, priority));
            }
        }
        if ready.len() > 1 {
            self.scheduler.order(&mut ready);
        }
        for &(id, _) in &ready {
            if let Some(exchange) = self.streams.get_mut(&id) {
                exchange.push_body(&mut self.conn, id);
            }
        }
        self.ready = ready;
    }

    /// Arms the idle timer while no request is in progress.
    fn update_idle(&mut self) {
        if !self.streams.is_empty() {
            self.idle = None;
        } else if self.idle.is_none()
            && let Some(timeout) = self.config.keep_alive_timeout
        {
            self.idle = Some(Box::pin(sleep_until(Instant::now() + timeout)));
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let mut progress = match self.transport.poll(&mut self.conn, cx) {
            Poll::Ready(Ok(())) => true,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => false,
        };
        for (&id, exchange) in &mut self.streams {
            if let Some(handler) = &mut exchange.handler
                && handler.as_mut().poll(cx).is_ready()
            {
                exchange.handler = None;
                progress = true;
            }
            // Interim responses are taken before the final response, which
            // the service sends after them.
            while exchange.interim.len() < INTERIM_QUEUE
                && let Some(rx) = &mut exchange.informational
            {
                match rx.poll_recv(cx) {
                    Poll::Ready(Some(head)) => {
                        exchange.interim.push_back(head);
                        progress = true;
                    }
                    Poll::Ready(None) => exchange.informational = None,
                    Poll::Pending => break,
                }
            }
            if let Answer::Waiting(rx) = &mut exchange.response
                && let Poll::Ready(head) = Pin::new(rx).poll(cx)
            {
                // No interim response may follow the final one; those the
                // service sent before it still go first.
                if let Some(mut rx) = exchange.informational.take() {
                    // Closed first, so that the drain is bounded and a send
                    // that comes after it fails rather than vanishing.
                    rx.close();
                    while let Ok(head) = rx.try_recv() {
                        exchange.interim.push_back(head);
                    }
                }
                exchange.response = match head {
                    Ok(head) => Answer::Ready(head),
                    Err(_) => Answer::Failed(ErrorCode::INTERNAL_ERROR),
                };
                progress = true;
            }
            if let Answer::Sending = exchange.response {
                match exchange.body.poll_next(cx) {
                    Ok(moved) => progress |= moved,
                    Err(error) => {
                        let code = http2::reset_code(&error, ErrorCode::INTERNAL_ERROR);
                        exchange.response = Answer::Failed(code);
                        progress = true;
                    }
                }
            }
            progress |= exchange.request.poll_room(&mut self.conn, id, cx);
            if let Answer::Done = exchange.response {
                // The reader may drop the body anywhere, such as in a task
                // of its own, and the rest of the request is then stopped.
                progress |= exchange.request.poll_abandoned(cx);
            }
        }
        if let Some(idle) = &mut self.idle
            && idle.as_mut().poll(cx).is_ready()
        {
            // Idle: no new request is accepted, and the connection closes
            // once the peer saw `GOAWAY`.
            self.idle = None;
            let _ = self.conn.go_away();
            progress = true;
        }
        if progress {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

/// Sends the head of a response and returns where the response stands.
fn send_head(
    conn: &mut Connection,
    config: &Config,
    id: StreamId,
    method: &Method,
    (mut head, length): Head,
) -> Answer {
    if head.status.is_informational() {
        // A service answers with its final response; HTTP/2 has no 101.
        return internal_error(conn, id);
    }
    let status = head.status.as_u16();
    let tunnel = *method == Method::CONNECT && head.status.is_success();
    let has_body = *method != Method::HEAD && status != 204 && status != 304;
    if tunnel {
        // The data that follows is the tunnel's, not content (RFC 9110
        // §9.3.6).
        head.headers.remove(HeaderName::CONTENT_LENGTH);
        head.headers.remove(HeaderName::TRANSFER_ENCODING);
    }
    // A declared length that the body cannot match would make the
    // response malformed (RFC 9113 §8.1.1): answer 500 instead.
    if has_body
        && !tunnel
        && let Some(length) = length
        && let Some(declared) = head.headers.get(HeaderName::CONTENT_LENGTH)
        && declared_length(declared.as_bytes()).is_some_and(|declared| declared != length)
    {
        return internal_error(conn, id);
    }
    if has_body
        && !tunnel
        && !head.headers.contains(HeaderName::CONTENT_LENGTH)
        && let Some(length) = length
    {
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
    }
    if config.date_header && !head.headers.contains(HeaderName::DATE) {
        head.headers
            .append(HeaderName::DATE, crate::clock::now().to_header_value());
    }
    let end = !has_body || length == Some(0);
    match conn.send_response(id, &head, end) {
        Ok(()) if end => Answer::Done,
        Ok(()) => Answer::Sending,
        // The head cannot be sent in HTTP/2.
        Err(_) => internal_error(conn, id),
    }
}

/// The length a `content-length` value declares: digits, or a list of
/// equal ones (RFC 9110 §8.6), as the connection reads it. `None` when it
/// is not valid, which the connection refuses by itself.
fn declared_length(value: &[u8]) -> Option<u64> {
    let mut declared = None;
    for part in value.split(|&b| b == b',') {
        let part = part.trim_ascii();
        if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n = std::str::from_utf8(part).ok()?.parse::<u64>().ok()?;
        if declared.replace(n).is_some_and(|d| d != n) {
            return None;
        }
    }
    declared
}

/// Answers with 500 and no content, or resets the stream when even that
/// cannot be sent.
fn internal_error(conn: &mut Connection, id: StreamId) -> Answer {
    let mut head = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
    match conn.send_response(id, &head, true) {
        Ok(()) => Answer::Done,
        Err(_) => Answer::Failed(ErrorCode::INTERNAL_ERROR),
    }
}

/// The most authorities of a connection that get an `ALTSVC` frame; the
/// responses for others carry the field.
#[cfg(feature = "alt-svc")]
const MAX_ADVERTISED: usize = 16;

/// Advertises the configured alternative services for the response on
/// `id` (RFC 7838): with an `ALTSVC` frame on its stream the first time
/// its authority is answered on the connection, and again once half the
/// shortest `ma` passed, so that clients keep them fresh (§3.1); or else
/// with the field.
#[cfg(feature = "alt-svc")]
fn advertise(
    conn: &mut Connection,
    config: &Config,
    advertised: &mut Vec<(String, Instant)>,
    id: StreamId,
    authority: Option<&str>,
    plain_connect: bool,
    head: &mut ResponseHead,
) {
    use whitetext_core::alt_svc::AltSvc;

    let Some((alt_svc, value)) = &config.alt_svc else {
        return;
    };
    if !super::conn::advertises(head, plain_connect) {
        return;
    }
    if let Some(authority) = authority {
        let now = Instant::now();
        let refresh = match alt_svc {
            AltSvc::Alternatives(list) => list.iter().map(|a| a.max_age() / 2).min(),
            AltSvc::Clear => None,
        };
        let known = advertised.iter().position(|(a, _)| a == authority);
        if let Some(i) = known {
            let stale =
                refresh.is_some_and(|secs| now.duration_since(advertised[i].1).as_secs() >= secs);
            if !stale {
                return;
            }
        }
        if (known.is_some() || advertised.len() < MAX_ADVERTISED)
            && conn.send_altsvc(id, None, alt_svc).is_ok()
        {
            match known {
                Some(i) => advertised[i].1 = now,
                None => advertised.push((authority.to_owned(), now)),
            }
            return;
        }
    }
    head.headers.append(HeaderName::ALT_SVC, value.clone());
}
