//! The client side of an HTTP/1.1 connection.

use whitetext_core::{
    HeaderMap, HeaderName, Method, RequestHead, ResponseHead, StatusCode, Version,
};

use super::Upgraded;
use super::common::{
    BodyReader, BodyWriter, Input, Read, has_connection_option, input_has_room, wants_keep_alive,
};
use crate::chunked::ChunkedDecoder;
use crate::error::{Error, ErrorKind, UserError};
use crate::framing::{Framing, response_framing};
use crate::limits::Limits;
use crate::parse::parse_response;
use crate::write::{TargetForm, write_request_head};

/// What a [`ClientConnection`] received.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientEvent {
    /// An interim (1xx) response, such as 100 (Continue) or 103 (Early
    /// Hints). The final response follows.
    Informational(ResponseHead),
    /// The head of the final response. Its body follows as
    /// [`ClientEvent::Data`] events and ends with [`ClientEvent::End`],
    /// also when it is empty; a 101 (Switching Protocols) response and a
    /// 2xx response to `CONNECT` have neither.
    Response(ResponseHead),
    /// A piece of the response body.
    Data(Vec<u8>),
    /// The end of the response body, with its trailer section.
    End(HeaderMap),
}

/// The client side of an HTTP/1.1 connection, without I/O.
///
/// The caller sends a request with [`send_request`](Self::send_request),
/// [`send_data`](Self::send_data) and [`finish`](Self::finish), writes
/// [`take_output`](Self::take_output) to the server, feeds the bytes read
/// back to [`receive`](Self::receive) (or [`receive_eof`](Self::receive_eof))
/// and takes [`ClientEvent`]s from [`poll_event`](Self::poll_event).
///
/// One request is in flight at a time: the next one can be sent once the
/// previous response was read and the connection persists
/// ([`is_ready`](Self::is_ready)). The response can arrive while the
/// request body is still being sent, as with `Expect: 100-continue`.
///
/// The request body is framed by the head's `Content-Length` or
/// `Transfer-Encoding: chunked`; a request with neither has no body.
///
/// A protocol switch is never optimistic (RFC 9931): the bytes of the new
/// protocol can be sent only through the transport that
/// [`take_upgraded`](Self::take_upgraded) hands over after a 101
/// (Switching Protocols) response to an `Upgrade` request or a 2xx response
/// to `CONNECT`. Until then nothing but the framed request is written, and
/// a `CONNECT` request has no content at all (RFC 9110 §9.3.6), so a
/// server that refuses the switch never reads the caller's data as another
/// request. A refused `Upgrade` leaves an HTTP/1.1 connection that can
/// persist (RFC 9931 §5); a refused `CONNECT` closes it, as the server does
/// (RFC 9931 §8).
#[derive(Debug)]
pub struct ClientConnection {
    limits: Limits,
    form: TargetForm,
    input: Input,
    output: Vec<u8>,
    read: ReadState,
    write: WriteState,
    exchange: Option<Exchange>,
    switching: bool,
}

#[derive(Debug)]
enum ReadState {
    /// No request was sent.
    Idle,
    Head,
    Body(BodyReader),
    EmptyBody,
    Done,
    Failed,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Idle,
    Body(BodyWriter),
    Finished,
    Closed,
    Upgraded,
}

#[derive(Debug)]
struct Exchange {
    method: Method,
    keep_alive: bool,
    upgrade: bool,
}

impl ClientConnection {
    /// A connection with the default [`Limits`] that writes targets in
    /// origin form.
    pub fn new() -> Self {
        Self::with_options(Limits::DEFAULT, TargetForm::Origin)
    }

    /// A connection with `limits` that writes targets in `form`
    /// ([`TargetForm::Absolute`] for a forward proxy).
    pub fn with_options(limits: Limits, form: TargetForm) -> Self {
        Self {
            limits,
            form,
            input: Input::default(),
            output: Vec::new(),
            read: ReadState::Idle,
            write: WriteState::Idle,
            exchange: None,
            switching: false,
        }
    }

    /// Whether a request can be sent now.
    ///
    /// A connection with unread bytes from the server or whose server
    /// closed its side is not ready: [`send_request`](Self::send_request)
    /// then fails and closes it, so that a response the server sent early
    /// is never taken for the answer to the next request.
    pub fn is_ready(&self) -> bool {
        self.write == WriteState::Idle
            && matches!(self.read, ReadState::Idle)
            && self.input.len() == 0
            && !self.input.eof
    }

    /// Sends a request head. The version is HTTP/1.1 unless the head says
    /// HTTP/1.0.
    pub fn send_request(&mut self, mut head: RequestHead) -> Result<(), Error> {
        if self.write == WriteState::Idle && matches!(self.read, ReadState::Idle) {
            if self.input.len() > 0 {
                self.close();
                return Err(ErrorKind::UnexpectedData.into());
            }
            if self.input.eof {
                self.close();
                return Err(Error::user(UserError::Closed));
            }
        }
        if !self.is_ready() {
            return Err(Error::user(match self.write {
                WriteState::Closed | WriteState::Upgraded => UserError::Closed,
                _ => UserError::MessageInProgress,
            }));
        }
        if head.version != Version::Http10 {
            head.version = Version::Http11;
        }
        // A CONNECT request has no content (RFC 9110 §9.3.6): any byte sent
        // after its head before a 2xx response could be read by the server
        // as another request once it refuses the tunnel (RFC 9931 §8).
        if head.method == Method::CONNECT
            && (head.headers.contains(HeaderName::CONTENT_LENGTH)
                || head.headers.contains(HeaderName::TRANSFER_ENCODING))
        {
            return Err(Error::user(UserError::InvalidHead));
        }
        let writer =
            BodyWriter::from_fields(&head.headers, head.version)?.unwrap_or(BodyWriter::Empty);
        write_request_head(&head, self.form, &mut self.output)?;
        self.exchange = Some(Exchange {
            keep_alive: wants_keep_alive(head.version, &head.headers),
            upgrade: head.version == Version::Http11
                && head.headers.contains(HeaderName::UPGRADE)
                && has_connection_option(&head.headers, "upgrade"),
            method: head.method,
        });
        self.write = WriteState::Body(writer);
        self.read = ReadState::Head;
        Ok(())
    }

    /// Sends a piece of the request body.
    pub fn send_data(&mut self, data: &[u8]) -> Result<(), Error> {
        match &mut self.write {
            WriteState::Body(writer) => writer.write(data, &mut self.output),
            WriteState::Closed | WriteState::Upgraded => Err(Error::user(UserError::Closed)),
            _ => Err(Error::user(UserError::NoMessage)),
        }
    }

    /// Ends the request, with a trailer section if the body is chunked (an
    /// empty map otherwise).
    pub fn finish(&mut self, trailers: &HeaderMap) -> Result<(), Error> {
        let WriteState::Body(writer) = self.write else {
            return Err(Error::user(match self.write {
                WriteState::Closed | WriteState::Upgraded => UserError::Closed,
                _ => UserError::NoMessage,
            }));
        };
        writer.finish(trailers, &mut self.output)?;
        self.write = WriteState::Finished;
        self.try_complete();
        Ok(())
    }

    /// Adds bytes received from the server.
    pub fn receive(&mut self, bytes: &[u8]) {
        if !self.input.eof {
            self.input.push(bytes);
        }
    }

    /// Records that the server closed its sending side.
    pub fn receive_eof(&mut self) {
        self.input.eof = true;
    }

    /// Whether the connection can take more bytes from the server.
    pub fn wants_read(&self) -> bool {
        !self.input.eof
            && !matches!(self.read, ReadState::Failed | ReadState::Closed)
            && !matches!(self.write, WriteState::Upgraded | WriteState::Closed)
            && input_has_room(&self.input, &self.limits)
    }

    /// The next event, or `None` when more input is needed.
    pub fn poll_event(&mut self) -> Result<Option<ClientEvent>, Error> {
        let result = self.next_event();
        if let Err(error) = &result
            && error.is_peer()
        {
            self.read = ReadState::Failed;
            self.write = WriteState::Closed;
        }
        result
    }

    fn next_event(&mut self) -> Result<Option<ClientEvent>, Error> {
        match &mut self.read {
            ReadState::Idle => {
                if self.input.len() > 0 {
                    return Err(ErrorKind::UnexpectedData.into());
                }
                if self.input.eof {
                    self.read = ReadState::Closed;
                    self.write = WriteState::Closed;
                }
                Ok(None)
            }
            ReadState::Head => {
                let Some((head, len)) = parse_response(self.input.bytes(), &self.limits)? else {
                    if self.input.eof {
                        return Err(ErrorKind::UnexpectedEof.into());
                    }
                    return Ok(None);
                };
                self.input.consume(len);
                self.start_response(head).map(Some)
            }
            ReadState::EmptyBody => {
                self.read = ReadState::Done;
                self.try_complete();
                Ok(Some(ClientEvent::End(HeaderMap::new())))
            }
            ReadState::Body(reader) => match reader.read(&mut self.input)? {
                Read::Data(data) => Ok(Some(ClientEvent::Data(data))),
                Read::End(trailers) => {
                    self.read = ReadState::Done;
                    self.try_complete();
                    Ok(Some(ClientEvent::End(trailers)))
                }
                Read::NeedMore => Ok(None),
            },
            ReadState::Done | ReadState::Failed | ReadState::Closed => Ok(None),
        }
    }

    fn start_response(&mut self, head: ResponseHead) -> Result<ClientEvent, Error> {
        let Some(exchange) = &mut self.exchange else {
            return Err(ErrorKind::UnexpectedData.into());
        };
        let status = head.status;
        if status == StatusCode::SWITCHING_PROTOCOLS {
            if !exchange.upgrade {
                return Err(ErrorKind::UnexpectedData.into());
            }
            self.switching = true;
            self.read = ReadState::Done;
            self.try_complete();
            return Ok(ClientEvent::Response(head));
        }
        if status.is_informational() {
            return Ok(ClientEvent::Informational(head));
        }
        if exchange.method == Method::CONNECT && status.is_success() {
            self.switching = true;
            self.read = ReadState::Done;
            self.try_complete();
            return Ok(ClientEvent::Response(head));
        }
        // A server closes the connection after refusing a CONNECT request
        // (RFC 9931 §8), so the connection is not kept for another request.
        if exchange.method == Method::CONNECT {
            exchange.keep_alive = false;
        }
        let framing = response_framing(&exchange.method, &head)?;
        exchange.keep_alive &=
            framing != Framing::Close && wants_keep_alive(head.version, &head.headers);
        self.read = match framing {
            Framing::Empty => ReadState::EmptyBody,
            Framing::Length(n) => ReadState::Body(BodyReader::Length(n)),
            Framing::Chunked => {
                ReadState::Body(BodyReader::Chunked(ChunkedDecoder::new(self.limits)))
            }
            Framing::Close => ReadState::Body(BodyReader::Close),
        };
        Ok(ClientEvent::Response(head))
    }

    /// Ends the exchange once the request was sent and the response read.
    fn try_complete(&mut self) {
        if !matches!(self.read, ReadState::Done) || self.write != WriteState::Finished {
            return;
        }
        let keep_alive = self.exchange.take().is_some_and(|e| e.keep_alive);
        if self.switching {
            self.write = WriteState::Upgraded;
            self.read = ReadState::Closed;
        } else if keep_alive {
            self.write = WriteState::Idle;
            self.read = ReadState::Idle;
        } else {
            self.write = WriteState::Closed;
            self.read = ReadState::Closed;
        }
    }

    /// Takes the bytes to send to the server.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Whether there are bytes to send to the server.
    pub fn has_output(&self) -> bool {
        !self.output.is_empty()
    }

    /// Whether the connection is done: the caller writes the remaining
    /// output and closes the transport. An idle connection notices that
    /// the server closed it, or sent unsolicited bytes, at the next
    /// [`poll_event`](Self::poll_event); until then
    /// [`is_ready`](Self::is_ready) is already false.
    pub fn is_closed(&self) -> bool {
        self.write == WriteState::Closed
    }

    /// Whether the connection switched protocols (101 or a `CONNECT`
    /// tunnel).
    pub fn is_upgraded(&self) -> bool {
        self.write == WriteState::Upgraded
    }

    /// Closes the connection, such as to abandon a request whose body the
    /// server refused with a final response. Nothing more is read or sent.
    pub fn close(&mut self) {
        self.read = ReadState::Closed;
        self.write = WriteState::Closed;
    }

    /// The transport's remaining bytes after a protocol switch, once; the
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

impl Default for ClientConnection {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
