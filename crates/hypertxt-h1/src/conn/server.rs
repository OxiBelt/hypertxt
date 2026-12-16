//! The server side of an HTTP/1.1 connection.

use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Version,
};

use super::Upgraded;
use super::common::{
    BodyReader, BodyWriter, Input, Read, append_connection_option, has_connection_option,
    input_has_room, wants_keep_alive,
};
use crate::error::{Error, UserError};
use crate::framing::{Framing, request_framing, response_has_body};
use crate::limits::Limits;
use crate::parse::parse_request;
use crate::write::write_response_head;

/// What a [`ServerConnection`] received.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerEvent {
    /// The head of a request. Its body follows as [`ServerEvent::Data`]
    /// events and ends with [`ServerEvent::End`], also when it is empty.
    Request(RequestHead),
    /// A piece of the request body.
    Data(Vec<u8>),
    /// The end of the request body, with its trailer section (empty unless
    /// the body was chunked and had trailers).
    End(HeaderMap),
}

/// The server side of an HTTP/1.1 connection, without I/O.
///
/// The caller moves bytes between the connection and the transport:
///
/// 1. [`receive`](Self::receive) the bytes read from the peer, or
///    [`receive_eof`](Self::receive_eof) when the peer closed its side;
/// 2. take [`ServerEvent`]s from [`poll_event`](Self::poll_event) until it
///    returns `None`;
/// 3. answer each request with [`send_response`](Self::send_response),
///    [`send_data`](Self::send_data) and [`finish`](Self::finish);
/// 4. write [`take_output`](Self::take_output) to the peer.
///
/// Requests are answered one at a time, in order: the next request of a
/// persistent connection is parsed once the response to the current one
/// is finished, and pipelined requests wait in the input buffer.
/// [`wants_read`](Self::wants_read) turns false while that buffer is full.
///
/// When reading a request body that expects `100-continue`, the
/// connection queues a 100 (Continue) response by itself the first time
/// [`poll_event`](Self::poll_event) finds no body data buffered, unless a
/// response was already started (RFC 9110 §10.1.1). A caller that may
/// refuse the body polls for it only after deciding, and otherwise sends
/// the final response first. A 101 response to such a request sends no
/// 100: the client sends its body when the switch is accepted.
///
/// If the response ends before the request body was read, the caller
/// keeps polling to read or drop the rest of the body, and the connection
/// then persists; or closes the transport. A request that expects
/// `100-continue` and got no 100 response closes the connection instead,
/// since its client may never send the body.
///
/// A response that refuses a `CONNECT` request closes the connection, and
/// no request that follows it on the connection is read (RFC 9931 §8): a
/// client may have sent tunnel data before the response, which must not be
/// taken for requests of that client. There is no switch to turn this off,
/// although RFC 9931 allows it for clients known to wait for the 2xx
/// response. A refused `Upgrade` keeps the connection in HTTP/1.1, as
/// RFC 9931 §5 advises. Bytes a client sent early for the new protocol are
/// then read as HTTP/1.1; for `TLS/1.x` and `h2c`, for example, they fail
/// to parse as a request and close the connection (RFC 9931 §6.1, RFC 9113
/// §3.4).
///
/// After an error from `poll_event`, the connection reads nothing more.
/// If no response was started, the caller may still send one, such as the
/// one [`Error::status`] suggests, after which the connection closes.
#[derive(Debug)]
pub struct ServerConnection {
    limits: Limits,
    input: Input,
    output: Vec<u8>,
    read: ReadState,
    write: WriteState,
    exchange: Option<Exchange>,
    /// Whether the connection closes after the current response.
    closing: bool,
}

#[derive(Debug)]
enum ReadState {
    Head,
    Body(BodyReader),
    /// The request has no body: the next event is its end.
    EmptyBody,
    /// The request was read; waiting for the response to finish.
    Done,
    Failed,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteState {
    /// No request to answer.
    Idle,
    /// A request was received and no final response was started.
    AwaitingResponse,
    Body(BodyWriter),
    /// The response was finished; the request is still being read.
    Finished,
    /// The final response was sent; the connection switches protocols
    /// once the request is read.
    Switching,
    Upgraded,
    Closed,
}

/// The request being answered.
#[derive(Debug)]
struct Exchange {
    method: Method,
    version: Version,
    keep_alive: bool,
    expects_continue: bool,
    continue_sent: bool,
    upgrade: bool,
}

impl ServerConnection {
    /// A connection with the default [`Limits`].
    pub fn new() -> Self {
        Self::with_limits(Limits::DEFAULT)
    }

    /// A connection with `limits`.
    pub fn with_limits(limits: Limits) -> Self {
        Self {
            limits,
            input: Input::default(),
            output: Vec::new(),
            read: ReadState::Head,
            write: WriteState::Idle,
            exchange: None,
            closing: false,
        }
    }

    /// Adds bytes received from the peer.
    pub fn receive(&mut self, bytes: &[u8]) {
        if !self.input.eof {
            self.input.push(bytes);
        }
    }

    /// Records that the peer closed its sending side.
    pub fn receive_eof(&mut self) {
        self.input.eof = true;
    }

    /// Whether the connection can take more bytes from the peer: it is
    /// still reading and its input buffer is below
    /// [`Limits::max_head_size`].
    pub fn wants_read(&self) -> bool {
        !self.input.eof
            && !matches!(self.read, ReadState::Failed | ReadState::Closed)
            && !matches!(self.write, WriteState::Upgraded | WriteState::Closed)
            && input_has_room(&self.input, &self.limits)
    }

    /// The next event, or `None` when more input is needed, or when the
    /// current response must be finished first.
    pub fn poll_event(&mut self) -> Result<Option<ServerEvent>, Error> {
        let result = self.next_event();
        if let Err(error) = &result
            && error.is_peer()
        {
            self.read = ReadState::Failed;
            self.closing = true;
            if let Some(exchange) = &mut self.exchange {
                exchange.keep_alive = false;
            }
            if matches!(self.write, WriteState::Finished | WriteState::Switching) {
                self.complete();
            } else if self.write == WriteState::Idle {
                // Let the caller send an error response. The request's
                // version is unknown: a response without `Content-Length`
                // is delimited by the close, which every client reads.
                self.write = WriteState::AwaitingResponse;
                self.exchange = Some(Exchange {
                    method: Method::GET,
                    version: Version::Http10,
                    keep_alive: false,
                    expects_continue: false,
                    continue_sent: false,
                    upgrade: false,
                });
            }
        }
        result
    }

    fn next_event(&mut self) -> Result<Option<ServerEvent>, Error> {
        match &mut self.read {
            ReadState::Head => {
                if self.write != WriteState::Idle {
                    return Ok(None);
                }
                let parsed = parse_request(self.input.bytes(), &self.limits)?;
                let Some((head, len)) = parsed else {
                    if self.input.eof {
                        if self.input.len() > 0 {
                            return Err(crate::ErrorKind::UnexpectedEof.into());
                        }
                        self.read = ReadState::Closed;
                        self.write = WriteState::Closed;
                    }
                    return Ok(None);
                };
                self.input.consume(len);
                self.start_request(&head)?;
                Ok(Some(ServerEvent::Request(head)))
            }
            ReadState::EmptyBody => {
                self.read = ReadState::Done;
                self.after_read();
                Ok(Some(ServerEvent::End(HeaderMap::new())))
            }
            ReadState::Body(reader) => {
                let read = reader.read(&mut self.input)?;
                match read {
                    Read::Data(data) => Ok(Some(ServerEvent::Data(data))),
                    Read::End(trailers) => {
                        self.read = ReadState::Done;
                        self.after_read();
                        Ok(Some(ServerEvent::End(trailers)))
                    }
                    Read::NeedMore => {
                        self.send_continue();
                        Ok(None)
                    }
                }
            }
            ReadState::Done | ReadState::Failed | ReadState::Closed => Ok(None),
        }
    }

    /// Records the request, then checks its framing: an error response to a
    /// request with invalid framing still fits its method and version.
    fn start_request(&mut self, head: &RequestHead) -> Result<(), Error> {
        let expects_continue = head.version == Version::Http11
            && head
                .headers
                .get(HeaderName::EXPECT)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
        self.exchange = Some(Exchange {
            method: head.method.clone(),
            version: head.version,
            keep_alive: wants_keep_alive(head.version, &head.headers),
            expects_continue,
            continue_sent: false,
            // Upgrade is ignored in HTTP/1.0 (RFC 9110 §7.8).
            upgrade: head.version == Version::Http11
                && head.headers.contains(HeaderName::UPGRADE)
                && has_connection_option(&head.headers, "upgrade"),
        });
        self.write = WriteState::AwaitingResponse;
        let framing = request_framing(head)?;
        self.read = match framing {
            Framing::Empty => ReadState::EmptyBody,
            Framing::Length(n) => ReadState::Body(BodyReader::Length(n)),
            Framing::Chunked => ReadState::Body(BodyReader::Chunked(
                crate::chunked::ChunkedDecoder::new(self.limits),
            )),
            // Requests are never close-delimited.
            Framing::Close => ReadState::Body(BodyReader::Length(0)),
        };
        Ok(())
    }

    fn send_continue(&mut self) {
        if let (Some(exchange), WriteState::AwaitingResponse) = (&mut self.exchange, self.write)
            && exchange.expects_continue
            && !exchange.continue_sent
        {
            exchange.continue_sent = true;
            self.output
                .extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
    }

    /// Sends a response head.
    ///
    /// A 1xx status other than 101 is an interim response: it is sent at
    /// once and a final response must follow. A 101 (Switching Protocols)
    /// response is allowed only for a request with `Upgrade` and
    /// `Connection: upgrade`, and a 2xx response to `CONNECT` turns the
    /// connection into a tunnel; both take effect once the request is
    /// read, after which [`take_upgraded`](Self::take_upgraded) returns
    /// the transport's remaining bytes.
    ///
    /// The status line always says HTTP/1.1 (RFC 9110 §2.5). The body is
    /// framed by the head's `Content-Length` or `Transfer-Encoding:
    /// chunked`; without either, `Transfer-Encoding: chunked` is added for
    /// an HTTP/1.1 request, and an HTTP/1.0 request gets a body that ends
    /// when the connection closes. `Connection: close` is added when the
    /// connection will not persist.
    pub fn send_response(&mut self, mut head: ResponseHead) -> Result<(), Error> {
        if self.write != WriteState::AwaitingResponse {
            return Err(Error::user(match self.write {
                WriteState::Idle | WriteState::Finished => UserError::NoMessage,
                WriteState::Closed | WriteState::Upgraded => UserError::Closed,
                _ => UserError::MessageInProgress,
            }));
        }
        let Some(exchange) = &mut self.exchange else {
            return Err(Error::user(UserError::NoMessage));
        };
        head.version = Version::Http11;
        let status = head.status;

        // 1xx and 204 responses, and 2xx responses to CONNECT, must not
        // have framing fields (RFC 9110 §8.6, RFC 9112 §6.1, RFC 9110
        // §9.3.6): a lenient client could read a body.
        let framing_forbidden = status.is_informational()
            || status == StatusCode::NO_CONTENT
            || (exchange.method == Method::CONNECT && status.is_success());
        if framing_forbidden
            && (head.headers.contains(HeaderName::CONTENT_LENGTH)
                || head.headers.contains(HeaderName::TRANSFER_ENCODING))
        {
            return Err(Error::user(UserError::InvalidHead));
        }

        if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
            if exchange.version == Version::Http10 {
                // HTTP/1.0 clients do not expect interim responses.
                return Ok(());
            }
            write_response_head(&head, &mut self.output)?;
            exchange.continue_sent |= status == StatusCode::CONTINUE;
            return Ok(());
        }
        // A 101 names the protocols it switches to (RFC 9110 §15.2.2).
        if status == StatusCode::SWITCHING_PROTOCOLS
            && !head
                .headers
                .get_all(HeaderName::UPGRADE)
                .any(|value| !value.as_bytes().trim_ascii().is_empty())
        {
            return Err(Error::user(UserError::InvalidHead));
        }
        let switching = (status == StatusCode::SWITCHING_PROTOCOLS && exchange.upgrade)
            || (exchange.method == Method::CONNECT && status.is_success());
        // No switch for a request that was refused (its framing failed).
        if (status == StatusCode::SWITCHING_PROTOCOLS && !switching)
            || (switching && matches!(self.read, ReadState::Failed))
        {
            return Err(Error::user(UserError::InvalidHead));
        }

        let writer = if !response_has_body(&exchange.method, status) {
            // Checked against the request's version: no
            // `Transfer-Encoding` to an HTTP/1.0 client (RFC 9112 §6.1).
            BodyWriter::from_fields(&head.headers, exchange.version)?;
            BodyWriter::Empty
        } else {
            match BodyWriter::from_fields(&head.headers, exchange.version)? {
                Some(writer) => writer,
                None if exchange.version == Version::Http11 => {
                    head.headers.append(
                        HeaderName::TRANSFER_ENCODING,
                        HeaderValue::from_static("chunked"),
                    );
                    BodyWriter::Chunked
                }
                None => BodyWriter::Close,
            }
        };

        // A client waiting for 100 (Continue) that gets a final response
        // instead may never send the body (RFC 9110 §10.1.1); a refused
        // CONNECT may be followed by tunnel bytes sent early, which must not
        // be read as requests (RFC 9931 §8). Both close, whatever the
        // request's `Connection` options. The decision is committed only
        // once the head is written.
        let refused_body = (exchange.expects_continue
            && !exchange.continue_sent
            && matches!(self.read, ReadState::Body(_)))
            || (exchange.method == Method::CONNECT && !switching);
        let keep_alive = exchange.keep_alive
            && !self.closing
            && !refused_body
            && writer != BodyWriter::Close
            && !has_connection_option(&head.headers, "close");
        let closing = !keep_alive && !switching;
        if closing {
            if !has_connection_option(&head.headers, "close") {
                append_connection_option(&mut head.headers, "close");
            }
        } else if exchange.version == Version::Http10
            && !switching
            && !has_connection_option(&head.headers, "keep-alive")
        {
            append_connection_option(&mut head.headers, "keep-alive");
        }

        write_response_head(&head, &mut self.output)?;
        self.closing |= closing;
        self.write = if switching {
            WriteState::Switching
        } else {
            WriteState::Body(writer)
        };
        self.after_write();
        Ok(())
    }

    /// Sends a piece of the response body.
    pub fn send_data(&mut self, data: &[u8]) -> Result<(), Error> {
        match &mut self.write {
            WriteState::Body(writer) => writer.write(data, &mut self.output),
            WriteState::Closed | WriteState::Upgraded => Err(Error::user(UserError::Closed)),
            _ => Err(Error::user(UserError::NoMessage)),
        }
    }

    /// Ends the response, with a trailer section if the body is chunked
    /// (an empty map otherwise).
    pub fn finish(&mut self, trailers: &HeaderMap) -> Result<(), Error> {
        let WriteState::Body(writer) = self.write else {
            return Err(Error::user(match self.write {
                WriteState::Closed | WriteState::Upgraded => UserError::Closed,
                _ => UserError::NoMessage,
            }));
        };
        writer.finish(trailers, &mut self.output)?;
        if writer == BodyWriter::Close {
            self.closing = true;
        }
        self.write = WriteState::Finished;
        self.after_write();
        Ok(())
    }

    /// Moves to the next request once both directions of the current one
    /// are done.
    fn after_read(&mut self) {
        if self.write == WriteState::Finished || self.write == WriteState::Switching {
            self.complete();
        }
    }

    fn after_write(&mut self) {
        if self.write != WriteState::Finished && self.write != WriteState::Switching {
            return;
        }
        match self.read {
            ReadState::Done | ReadState::Failed => self.complete(),
            // The response ended before the request body was read. A client
            // that waits for 100 (Continue) may never send the body, so the
            // connection closes; otherwise the caller keeps polling to read
            // (or drop) the rest of the body, or closes the transport.
            ReadState::Body(_)
                if self.write == WriteState::Finished
                    && self
                        .exchange
                        .as_ref()
                        .is_some_and(|e| e.expects_continue && !e.continue_sent) =>
            {
                self.closing = true;
                self.read = ReadState::Closed;
                self.complete();
            }
            _ => {}
        }
    }

    fn complete(&mut self) {
        if self.write == WriteState::Switching {
            match self.read {
                ReadState::Done => {
                    self.write = WriteState::Upgraded;
                    self.read = ReadState::Closed;
                    self.exchange = None;
                }
                ReadState::Failed => self.write = WriteState::Closed,
                _ => {}
            }
            return;
        }
        self.exchange = None;
        if self.closing {
            self.read = ReadState::Closed;
            self.write = WriteState::Closed;
        } else {
            self.read = ReadState::Head;
            self.write = WriteState::Idle;
        }
    }

    /// Takes the bytes to send to the peer.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Whether there are bytes to send to the peer.
    pub fn has_output(&self) -> bool {
        !self.output.is_empty()
    }

    /// Whether the connection is done: the caller writes the remaining
    /// output and closes the transport.
    pub fn is_closed(&self) -> bool {
        self.write == WriteState::Closed
    }

    /// Whether the connection switched protocols (101 or a `CONNECT`
    /// tunnel).
    pub fn is_upgraded(&self) -> bool {
        self.write == WriteState::Upgraded
    }

    /// Whether no request is in progress, whatever input is buffered: the
    /// connection waits for (the rest of) the next request head.
    pub fn is_awaiting_request(&self) -> bool {
        self.write == WriteState::Idle && matches!(self.read, ReadState::Head)
    }

    /// Whether no request is in progress and no input is buffered.
    pub fn is_idle(&self) -> bool {
        self.write == WriteState::Idle
            && matches!(self.read, ReadState::Head)
            && self.input.len() == 0
    }

    /// Closes the connection, such as to stop reading a request body after
    /// the response. Nothing more is read or sent.
    pub fn close(&mut self) {
        self.read = ReadState::Closed;
        self.write = WriteState::Closed;
    }

    /// The transport's remaining bytes after a protocol switch, once: the
    /// output still to write and the input received after the request. The
    /// connection is closed afterwards.
    pub fn take_upgraded(&mut self) -> Option<Upgraded> {
        if !self.is_upgraded() {
            return None;
        }
        self.read = ReadState::Closed;
        self.write = WriteState::Closed;
        Some(Upgraded {
            output: std::mem::take(&mut self.output),
            input: self.input.take(),
        })
    }
}

impl Default for ServerConnection {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
