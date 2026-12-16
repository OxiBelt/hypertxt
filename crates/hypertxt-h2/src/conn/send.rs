//! What the application sends.

use whitetext_core::{HeaderMap, HeaderName, Method, RequestHead, ResponseHead};

use super::fields;
use super::stream::{Half, Stream};
use super::{Connection, Role, SendError, State};
use crate::frame::{self, ErrorCode, StreamId};
use crate::hpack::FieldRef;

impl Connection {
    /// Encodes a field block and queues it in `HEADERS` and `CONTINUATION`
    /// frames. The caller checked that it can be sent: an encoded block
    /// must reach the peer.
    fn queue_fields(&mut self, id: StreamId, fields: Vec<FieldRef<'_>>, end_stream: bool) {
        let mut block = Vec::new();
        self.encoder.encode(fields, &mut block);
        // `id` is never 0.
        let _ = frame::encode_headers(
            &mut self.send_buf,
            id,
            &block,
            end_stream,
            self.peer.max_frame_size,
        );
    }

    fn check_open(&self) -> Result<(), SendError> {
        if self.error.is_some() || self.state == State::Closed {
            Err(SendError::Closed)
        } else {
            Ok(())
        }
    }

    /// Whether the peer allows extended `CONNECT` (RFC 8441 §3).
    fn check_extended_connect(&self) -> Result<(), SendError> {
        #[cfg(feature = "extended-connect")]
        return if self.peer.enable_connect_protocol {
            Ok(())
        } else {
            Err(SendError::ExtendedConnectDisabled)
        };
        #[cfg(not(feature = "extended-connect"))]
        Err(SendError::InvalidHead(
            "extended CONNECT needs the extended-connect feature",
        ))
    }

    /// Opens a stream with a request (client only) and returns its
    /// identifier. With `end_stream`, the request has no content.
    ///
    /// The head needs a scheme and a path, or an authority for `CONNECT`.
    /// A head with a [`protocol`](RequestHead::protocol) is an extended
    /// `CONNECT` request (RFC 8441), which needs a scheme, a path and an
    /// authority, the `extended-connect` feature, and the server's
    /// consent (`SendError::ExtendedConnectDisabled` otherwise).
    /// Its authority, or else its `host` field, is sent as `:authority`;
    /// connection-specific fields (`connection`, `keep-alive`,
    /// `proxy-connection`, `transfer-encoding`, `upgrade`, and `te` other
    /// than `trailers`) are dropped, as HTTP/2 does not carry them.
    pub fn send_request(
        &mut self,
        head: &RequestHead,
        end_stream: bool,
    ) -> Result<StreamId, SendError> {
        if self.role != Role::Client {
            return Err(SendError::WrongRole);
        }
        self.check_open()?;
        if self.goaway_received.is_some() || self.goaway_sent.is_some() {
            return Err(SendError::Closed);
        }
        let id = StreamId::new(self.next_local_id).ok_or(SendError::StreamIdsExhausted)?;
        if self.open_streams(Role::Client) >= self.peer.max_concurrent_streams {
            return Err(SendError::ConcurrencyLimit);
        }
        if head.protocol.is_some() {
            self.check_extended_connect()?;
        }
        // RFC 9110 §9.3.6: a CONNECT request has no content.
        if head.method == Method::CONNECT
            && fields::content_length(&head.headers)
                .map_err(SendError::InvalidHead)?
                .is_some_and(|n| n > 0)
        {
            return Err(SendError::InvalidHead(
                "content-length in a CONNECT request",
            ));
        }
        let list = fields::request_fields(head).map_err(SendError::InvalidHead)?;
        let declared = declared_length(&head.headers, false, end_stream)?;
        let mut stream = Stream::new(self.peer.initial_window_size, self.recv_initial_window);
        stream.send = if end_stream { Half::Closed } else { Half::Open };
        stream.no_content = head.method == Method::HEAD;
        stream.send_remaining = declared;
        stream.connect = head.method == Method::CONNECT;
        self.queue_fields(id, list, end_stream);
        self.streams.insert(id, stream);
        self.next_local_id += 2;
        Ok(id)
    }

    /// Sends a response head on a request's stream (server only). An
    /// interim (1xx) response can come before the final one, never with
    /// `end_stream`. With `end_stream`, the final response has no content.
    /// Connection-specific fields are dropped as for requests.
    ///
    /// A final response that declares a `content-length` must send that
    /// much content (none for `HEAD`, 204 and 304): with `end_stream` and
    /// a length above 0 it fails with [`SendError::ContentLength`], as do
    /// later [`send_data`](Self::send_data) and
    /// [`send_trailers`](Self::send_trailers) calls that would not match
    /// it (RFC 9113 §8.1.1). Requests are held to their `content-length`
    /// the same way.
    pub fn send_response(
        &mut self,
        stream_id: StreamId,
        head: &ResponseHead,
        end_stream: bool,
    ) -> Result<(), SendError> {
        if self.role != Role::Server {
            return Err(SendError::WrongRole);
        }
        self.check_open()?;
        let interim = head.status.is_informational();
        if interim && end_stream {
            return Err(SendError::InvalidHead("interim response with end_stream"));
        }
        let s = self
            .streams
            .get(&stream_id)
            .ok_or(SendError::InvalidStream)?;
        if s.reset || s.send != Half::Idle {
            return Err(SendError::InvalidStream);
        }
        let tunnel = s.connect && head.status.is_success();
        if tunnel
            && (head.headers.contains(HeaderName::CONTENT_LENGTH)
                || head.headers.contains(HeaderName::TRANSFER_ENCODING))
        {
            // RFC 9110 §9.3.6.
            return Err(SendError::InvalidHead(
                "content-length or transfer-encoding in a 2xx response to CONNECT",
            ));
        }
        let status = head.status.as_digits();
        let list = fields::response_fields(head, &status).map_err(SendError::InvalidHead)?;
        let no_content = s.head_request || matches!(head.status.as_u16(), 204 | 304);
        let declared = if interim || tunnel {
            // A 2xx to CONNECT has no content-length (checked above): the
            // tunnel carries any number of octets.
            None
        } else {
            declared_length(&head.headers, no_content, end_stream)?
        };
        self.queue_fields(stream_id, list, end_stream);
        if let Some(s) = self.streams.get_mut(&stream_id)
            && !interim
        {
            s.send = if end_stream { Half::Closed } else { Half::Open };
            s.send_remaining = declared;
            s.tunnel = tunnel;
        }
        if end_stream {
            self.on_stream_progress(stream_id);
        }
        Ok(())
    }

    /// How much data [`send_data`](Self::send_data) can send on a stream
    /// now: the smaller of its window and the connection's.
    pub fn send_capacity(&self, stream_id: StreamId) -> usize {
        let Some(s) = self.streams.get(&stream_id) else {
            return 0;
        };
        if s.reset || s.send != Half::Open {
            return 0;
        }
        let window = s.send_window.min(self.conn_send_window).max(0);
        usize::try_from(window).unwrap_or(usize::MAX)
    }

    /// Sends content on a stream whose head was sent, as much of `data` as
    /// flow control allows, and returns how much it took. `END_STREAM` is
    /// sent with the last octet when all of `data` was taken and
    /// `end_stream` is set; `data` may be empty to end the stream.
    ///
    /// When it takes less than `data`, send the rest once the peer opened
    /// the windows: after a later [`recv`](Self::recv), when
    /// [`send_capacity`](Self::send_capacity) is not 0.
    pub fn send_data(
        &mut self,
        stream_id: StreamId,
        data: &[u8],
        end_stream: bool,
    ) -> Result<usize, SendError> {
        self.check_open()?;
        let s = self
            .streams
            .get(&stream_id)
            .ok_or(SendError::InvalidStream)?;
        if s.reset || s.send != Half::Open {
            return Err(SendError::InvalidStream);
        }
        if let Some(remaining) = s.send_remaining {
            let len = data.len() as u64;
            if len > remaining || (end_stream && len < remaining) {
                return Err(SendError::ContentLength);
            }
        }
        let n = data.len().min(self.send_capacity(stream_id));
        let end = end_stream && n == data.len();
        if n == 0 && !end {
            return Ok(0);
        }
        let max = self.peer.max_frame_size as usize;
        let mut chunks = data[..n].chunks(max).peekable();
        if n == 0 {
            let _ = frame::encode_data(&mut self.send_buf, stream_id, &[], true);
        }
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            let _ = frame::encode_data(&mut self.send_buf, stream_id, chunk, end && last);
        }
        self.conn_send_window -= n as i64;
        if let Some(s) = self.streams.get_mut(&stream_id) {
            s.send_window -= n as i64;
            if let Some(remaining) = &mut s.send_remaining {
                *remaining -= n as u64;
            }
            if end {
                s.send = Half::Closed;
            }
        }
        if end {
            self.on_stream_progress(stream_id);
        }
        Ok(n)
    }

    /// Ends a stream with a trailer section. Pseudo-header fields cannot
    /// be sent as trailers; connection-specific fields are dropped.
    pub fn send_trailers(
        &mut self,
        stream_id: StreamId,
        trailers: &HeaderMap,
    ) -> Result<(), SendError> {
        self.check_open()?;
        let s = self
            .streams
            .get(&stream_id)
            .ok_or(SendError::InvalidStream)?;
        if s.reset || s.send != Half::Open {
            return Err(SendError::InvalidStream);
        }
        // A tunnel carries DATA only (RFC 9113 §8.5).
        if s.tunnel || (self.role == Role::Client && s.connect) {
            return Err(SendError::InvalidHead("trailers on a CONNECT stream"));
        }
        if s.send_remaining.is_some_and(|n| n > 0) {
            return Err(SendError::ContentLength);
        }
        let list = fields::trailer_fields(trailers).map_err(SendError::InvalidHead)?;
        self.queue_fields(stream_id, list, true);
        if let Some(s) = self.streams.get_mut(&stream_id) {
            s.send = Half::Closed;
        }
        self.on_stream_progress(stream_id);
        Ok(())
    }

    /// Resets a stream, for example with `CANCEL` when the application no
    /// longer wants it. Data received on it and not yet released is
    /// released. Resetting a stream that is already closed does nothing.
    pub fn reset_stream(&mut self, stream_id: StreamId, code: ErrorCode) -> Result<(), SendError> {
        self.check_open()?;
        let s = self
            .streams
            .get(&stream_id)
            .ok_or(SendError::InvalidStream)?;
        if s.is_closed() {
            // Forget it if only unreleased data kept it.
            self.close_reset(stream_id);
            return Ok(());
        }
        let _ = frame::encode_rst_stream(&mut self.send_buf, stream_id, code);
        self.close_reset(stream_id);
        Ok(())
    }

    /// Sends a `PING`; the peer's acknowledgement comes as
    /// [`Event::PingAck`](super::Event::PingAck).
    pub fn ping(&mut self, payload: [u8; 8]) -> Result<(), SendError> {
        self.check_open()?;
        frame::encode_ping(&mut self.send_buf, payload, false);
        Ok(())
    }

    /// Starts a graceful shutdown (RFC 9113 §6.8): sends `GOAWAY` with
    /// `NO_ERROR` and the last stream the peer opened. Streams already open
    /// complete; newer ones are ignored and no new request can be sent.
    /// [`is_closed`](Self::is_closed) turns true when all are done.
    pub fn go_away(&mut self) -> Result<(), SendError> {
        self.check_open()?;
        if self.goaway_sent.is_none() {
            let last = self.last_peer_id;
            let _ = frame::encode_goaway(&mut self.send_buf, last, ErrorCode::NO_ERROR, b"");
            self.goaway_sent = Some(last);
        }
        Ok(())
    }

    /// Ends the connection at once with `GOAWAY` and `code`. Every later
    /// call fails; send what is pending, then close the transport.
    pub fn abort(&mut self, code: ErrorCode, reason: &str) {
        let _ = self.fail(code, reason);
    }
}

/// What the content of a message sent with `headers` must add up to: its
/// `content-length`, or 0 when the message has no content whatever that
/// says (`no_content`, RFC 9110 §8.6). A message that ends with its head
/// cannot declare content.
fn declared_length(
    headers: &HeaderMap,
    no_content: bool,
    end_stream: bool,
) -> Result<Option<u64>, SendError> {
    let declared = fields::content_length(headers)
        .map_err(|_| SendError::InvalidHead("invalid content-length"))?;
    if no_content {
        return Ok(Some(0));
    }
    if end_stream && declared.is_some_and(|n| n > 0) {
        return Err(SendError::ContentLength);
    }
    Ok(declared)
}
