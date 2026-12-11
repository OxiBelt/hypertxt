//! A WebSocket connection after the opening handshake (RFC 6455 §5 to
//! §7), for clients and servers, without I/O.
//!
//! The caller feeds the bytes read from the transport to
//! [`Connection::recv`], takes [`Event`]s with [`Connection::poll_event`],
//! sends with the `send_*` methods, and writes
//! [`Connection::pending_transmit`] to the transport. A [`Connection`]
//! checks every rule of the protocol that a peer can break and fails the
//! connection with the close code RFC 6455 names (§7.1.7); it answers
//! pings and the closing handshake on its own.
//!
//! The peer is untrusted: a message is bounded by
//! [`Config::max_message_size`], and the automatic answers by one close
//! frame and two pongs, one in the output and the latest waiting for it to
//! be written, whatever the peer sends and however often the output is
//! looked at. Events are queued for all the input given to one
//! [`Connection::recv`] call, so poll them after each call, and keep the
//! pieces given to it bounded.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::frame::{CloseCode, ClosePayload, FrameHeader, MAX_CONTROL_PAYLOAD, OpCode, apply_mask};

/// Which end of the connection this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The end that sent the opening handshake; it masks what it sends.
    Client,
    /// The end that accepted it.
    Server,
}

/// The limits of a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// The largest message received, all fragments together, in octets;
    /// a larger one fails the connection with
    /// [`CloseCode::MESSAGE_TOO_BIG`]. Default 16 MiB.
    pub max_message_size: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_message_size: 16 << 20,
        }
    }
}

/// A complete data message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A text message, valid UTF-8.
    Text(String),
    /// A binary message.
    Binary(Vec<u8>),
}

/// What happened on the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A data message arrived, all its fragments together.
    Message(Message),
    /// A ping arrived with this application data; the pong is queued
    /// already (§5.5.2), even after this endpoint sent a close frame.
    Ping(Vec<u8>),
    /// A pong arrived with this application data (§5.5.3).
    Pong(Vec<u8>),
    /// The peer sent a close frame (§5.5.1): its status code
    /// ([`CloseCode::NO_STATUS`] for none) and reason. If this endpoint
    /// had not sent one, the answer is queued, with the same code. The
    /// closing handshake is then complete: nothing more is received, and
    /// once the output is written the transport is closed, by the server
    /// first (§7.1.1).
    Close {
        /// The status code.
        code: CloseCode,
        /// The reason, possibly empty.
        reason: String,
    },
}

/// How the peer broke the protocol. The connection failed (§7.1.7): a
/// close frame with `code` is queued for the peer, unless one was sent
/// before, and nothing more is received or sent. Write the output and
/// close the transport.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Error {
    /// The status code sent to the peer.
    pub code: CloseCode,
    /// What the peer did.
    pub reason: &'static str,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WebSocket connection failed ({}): {}",
            self.code, self.reason
        )
    }
}

impl core::error::Error for Error {}

/// Why something cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// This endpoint sent a close frame, or the connection failed: no
    /// more frames may be sent (§5.5.1).
    Closed,
    /// A ping or pong payload longer than 125 octets (§5.5).
    ControlTooLong,
    /// A close code that may not be sent (§7.4), or a reason too long
    /// for a control frame.
    InvalidClose,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "WebSocket connection closed",
            Self::ControlTooLong => "WebSocket control frame payload over 125 octets",
            Self::InvalidClose => "invalid WebSocket close code or reason",
        })
    }
}

impl core::error::Error for SendError {}

/// A data message being received.
#[derive(Debug)]
struct Partial {
    text: bool,
    data: Vec<u8>,
    /// How many octets of a text message are checked UTF-8.
    checked: usize,
}

/// The frame whose payload is being received.
#[derive(Debug)]
struct Current {
    header: FrameHeader,
    /// Payload octets received so far.
    received: u64,
    /// The payload of a control frame, at most 125 octets.
    control: Vec<u8>,
}

/// The masking keys of a client: a source the server cannot predict
/// (§5.3).
type Keys = Box<dyn FnMut() -> [u8; 4] + Send>;

/// One endpoint of a WebSocket connection.
pub struct Connection {
    role: Role,
    config: Config,
    keys: Option<Keys>,
    /// Received octets of a frame header not complete yet.
    header_buf: Vec<u8>,
    current: Option<Current>,
    partial: Option<Partial>,
    events: VecDeque<Event>,
    send_buf: Vec<u8>,
    /// The payload of the pong answering the latest ping, while it waits
    /// (§5.5.3 lets an endpoint answer only the latest).
    pong: Option<Vec<u8>>,
    /// Where the automatic pong in `send_buf` is, until it is written.
    pong_mark: Option<PongMark>,
    close_sent: bool,
    close_received: bool,
    error: Option<Error>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("role", &self.role)
            .field("config", &self.config)
            .field("close_sent", &self.close_sent)
            .field("close_received", &self.close_received)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// A client connection, which masks every frame with a key from
    /// `keys`: four octets drawn for each frame from a source of
    /// randomness the server and intermediaries cannot predict (§5.3,
    /// §10.3).
    pub fn client(config: Config, keys: impl FnMut() -> [u8; 4] + Send + 'static) -> Self {
        Self::new(Role::Client, config, Some(Box::new(keys)))
    }

    /// A server connection.
    pub fn server(config: Config) -> Self {
        Self::new(Role::Server, config, None)
    }

    fn new(role: Role, config: Config, keys: Option<Keys>) -> Self {
        Self {
            role,
            config,
            keys,
            header_buf: Vec::new(),
            current: None,
            partial: None,
            events: VecDeque::new(),
            send_buf: Vec::new(),
            pong: None,
            pong_mark: None,
            close_sent: false,
            close_received: false,
            error: None,
        }
    }

    /// Which end this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The error that failed the connection, if one did.
    pub fn error(&self) -> Option<&Error> {
        self.error.as_ref()
    }

    /// Whether this endpoint sent a close frame (or failed the
    /// connection): nothing more can be sent.
    pub fn close_sent(&self) -> bool {
        self.close_sent
    }

    /// Whether the peer's close frame arrived: nothing more is received.
    pub fn close_received(&self) -> bool {
        self.close_received
    }

    /// Whether the connection is over: the closing handshake completed or
    /// the connection failed. Write the output, then close the transport.
    pub fn is_closed(&self) -> bool {
        self.error.is_some() || (self.close_sent && self.close_received)
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Processes octets read from the transport. Fails, and keeps failing,
    /// once the peer broke the protocol. Input after the peer's close
    /// frame is ignored.
    pub fn recv(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        while !bytes.is_empty() && !self.close_received {
            let used = if self.current.is_some() {
                self.recv_payload(bytes)?
            } else {
                self.recv_header(bytes)?
            };
            bytes = &bytes[used..];
        }
        Ok(())
    }

    /// Takes octets of a frame header; how many.
    fn recv_header(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let before = self.header_buf.len();
        let take = bytes.len().min(crate::frame::MAX_HEADER_LEN - before);
        self.header_buf.extend_from_slice(&bytes[..take]);
        let (header, len) = match FrameHeader::decode(&self.header_buf) {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(take),
            Err(_) => return Err(self.fail(CloseCode::PROTOCOL_ERROR, "invalid frame header")),
        };
        self.header_buf.clear();
        self.start_frame(header)?;
        Ok(len - before)
    }

    /// Checks a frame header against the state of the connection.
    fn start_frame(&mut self, header: FrameHeader) -> Result<(), Error> {
        let protocol = |reason| (CloseCode::PROTOCOL_ERROR, reason);
        let problem = if header.rsv != 0 {
            Some(protocol("reserved bits set without an extension"))
        } else if header.opcode.is_reserved() {
            Some(protocol("reserved opcode"))
        } else if header.mask.is_some() != (self.role == Role::Server) {
            Some(protocol(match self.role {
                Role::Server => "unmasked frame from a client",
                Role::Client => "masked frame from a server",
            }))
        } else if header.opcode.is_control() {
            if !header.fin {
                Some(protocol("fragmented control frame"))
            } else if header.payload_len > MAX_CONTROL_PAYLOAD as u64 {
                Some(protocol("control frame over 125 octets"))
            } else {
                None
            }
        } else if header.opcode == OpCode::CONTINUATION {
            self.partial
                .is_none()
                .then(|| protocol("continuation without a message"))
        } else if self.partial.is_some() {
            Some(protocol("new message before the last one ended"))
        } else {
            None
        };
        if let Some((code, reason)) = problem {
            return Err(self.fail(code, reason));
        }
        if !header.opcode.is_control() {
            let so_far = self.partial.as_ref().map_or(0, |p| p.data.len());
            let room = self.config.max_message_size.saturating_sub(so_far) as u64;
            if header.payload_len > room {
                return Err(self.fail(CloseCode::MESSAGE_TOO_BIG, "message too big"));
            }
            if header.opcode != OpCode::CONTINUATION {
                self.partial = Some(Partial {
                    text: header.opcode == OpCode::TEXT,
                    data: Vec::new(),
                    checked: 0,
                });
            }
        }
        self.current = Some(Current {
            header,
            received: 0,
            control: Vec::new(),
        });
        if header.payload_len == 0 {
            self.end_frame()?;
        }
        Ok(())
    }

    /// Takes octets of the current frame's payload; how many.
    fn recv_payload(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let Some(current) = &mut self.current else {
            return Ok(0);
        };
        let left = current.header.payload_len - current.received;
        let take = usize::try_from(left).unwrap_or(usize::MAX).min(bytes.len());
        let offset = current.received;
        current.received += take as u64;
        let header = current.header;
        let target = if header.opcode.is_control() {
            &mut current.control
        } else {
            match &mut self.partial {
                Some(partial) => &mut partial.data,
                None => return Ok(take),
            }
        };
        let start = target.len();
        target.extend_from_slice(&bytes[..take]);
        if let Some(key) = header.mask {
            apply_mask(&mut target[start..], key, offset);
        }
        if !header.opcode.is_control() {
            self.check_text(false)?;
        }
        if current_done(&self.current) {
            self.end_frame()?;
        }
        Ok(take)
    }

    /// Checks the UTF-8 of a text message received so far, allowing an
    /// incomplete last character unless the message `ended`, so that
    /// invalid text fails as soon as it arrives (§8.1).
    fn check_text(&mut self, ended: bool) -> Result<(), Error> {
        let Some(partial) = &mut self.partial else {
            return Ok(());
        };
        if !partial.text {
            return Ok(());
        }
        match core::str::from_utf8(&partial.data[partial.checked..]) {
            Ok(_) => partial.checked = partial.data.len(),
            Err(e) if e.error_len().is_none() && !ended => partial.checked += e.valid_up_to(),
            Err(_) => return Err(self.fail(CloseCode::INVALID_DATA, "text that is not UTF-8")),
        }
        Ok(())
    }

    /// Finishes the current frame, whose payload is complete.
    fn end_frame(&mut self) -> Result<(), Error> {
        let Some(current) = self.current.take() else {
            return Ok(());
        };
        let header = current.header;
        match header.opcode {
            OpCode::PING => {
                // Answered until the peer's close frame, even after ours
                // (§5.5.2 forbids only data frames after it, §5.5.1).
                self.pong = Some(current.control.clone());
                self.events.push_back(Event::Ping(current.control));
            }
            OpCode::PONG => self.events.push_back(Event::Pong(current.control)),
            OpCode::CLOSE => self.on_close(&current.control)?,
            _ if header.fin => {
                self.check_text(true)?;
                if let Some(partial) = self.partial.take() {
                    let message = if partial.text {
                        // Checked above.
                        Message::Text(String::from_utf8(partial.data).unwrap_or_default())
                    } else {
                        Message::Binary(partial.data)
                    };
                    self.events.push_back(Event::Message(message));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn on_close(&mut self, payload: &[u8]) -> Result<(), Error> {
        let (code, reason) = match ClosePayload::decode(payload) {
            Ok(ClosePayload::Empty) => (CloseCode::NO_STATUS, String::new()),
            Ok(ClosePayload::Status(code, reason)) => (code, reason.into()),
            Err(code) => return Err(self.fail(code, "invalid close frame")),
        };
        self.close_received = true;
        self.partial = None;
        if !self.close_sent {
            // Echo the status code (§5.5.1); none when none came.
            let echo = if code == CloseCode::NO_STATUS {
                ClosePayload::Empty
            } else {
                ClosePayload::Status(code, "")
            };
            self.queue_close(echo);
        }
        self.events.push_back(Event::Close { code, reason });
        Ok(())
    }

    /// Fails the connection (§7.1.7): queues a close frame with `code`
    /// unless one was sent, and stops.
    fn fail(&mut self, code: CloseCode, reason: &'static str) -> Error {
        if !self.close_sent {
            self.queue_close(ClosePayload::Status(code, ""));
        }
        self.current = None;
        self.partial = None;
        self.header_buf = Vec::new();
        self.pong = None;
        let error = Error { code, reason };
        self.error = Some(error.clone());
        error
    }

    fn queue_close(&mut self, payload: ClosePayload<'_>) {
        let mut data = Vec::new();
        // The callers pass sendable codes and short reasons.
        let _ = payload.encode(&mut data);
        self.flush_pong();
        self.write_frame(OpCode::CLOSE, &data);
        self.close_sent = true;
    }

    /// Writes a final frame with `payload`, masked by a client.
    fn write_frame(&mut self, opcode: OpCode, payload: &[u8]) {
        let mask = self.keys.as_mut().map(|keys| keys());
        let header = FrameHeader {
            fin: true,
            rsv: 0,
            opcode,
            mask,
            payload_len: payload.len() as u64,
        };
        // Lengths of a slice are below 2^63.
        let _ = header.encode(&mut self.send_buf);
        let start = self.send_buf.len();
        self.send_buf.extend_from_slice(payload);
        if let Some(key) = mask {
            apply_mask(&mut self.send_buf[start..], key, 0);
        }
    }

    /// Moves the waiting pong to the output: in place of the automatic
    /// pong there if nothing of it was written and nothing follows it,
    /// after the output once that one is written, or at the end if there
    /// is none. So the output holds at most one automatic pong.
    fn flush_pong(&mut self) {
        let Some(data) = self.pong.take() else {
            return;
        };
        let start = match self.pong_mark {
            None => self.send_buf.len(),
            Some(PongMark {
                start: Some(start),
                end,
            }) if end == self.send_buf.len() => {
                self.send_buf.truncate(start);
                start
            }
            Some(_) => {
                self.pong = Some(data);
                return;
            }
        };
        self.write_frame(OpCode::PONG, &data);
        self.pong_mark = Some(PongMark {
            start: Some(start),
            end: self.send_buf.len(),
        });
    }

    fn check_open(&self) -> Result<(), SendError> {
        if self.close_sent {
            Err(SendError::Closed)
        } else {
            Ok(())
        }
    }

    /// Sends a text message in one frame.
    pub fn send_text(&mut self, text: &str) -> Result<(), SendError> {
        self.check_open()?;
        self.flush_pong();
        self.write_frame(OpCode::TEXT, text.as_bytes());
        Ok(())
    }

    /// Sends a binary message in one frame.
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), SendError> {
        self.check_open()?;
        self.flush_pong();
        self.write_frame(OpCode::BINARY, data);
        Ok(())
    }

    /// Sends a ping with at most 125 octets of application data.
    pub fn send_ping(&mut self, data: &[u8]) -> Result<(), SendError> {
        self.send_control(OpCode::PING, data)
    }

    /// Sends an unsolicited pong, a unidirectional heartbeat (§5.5.3).
    pub fn send_pong(&mut self, data: &[u8]) -> Result<(), SendError> {
        self.send_control(OpCode::PONG, data)
    }

    fn send_control(&mut self, opcode: OpCode, data: &[u8]) -> Result<(), SendError> {
        self.check_open()?;
        if data.len() > MAX_CONTROL_PAYLOAD {
            return Err(SendError::ControlTooLong);
        }
        self.flush_pong();
        self.write_frame(opcode, data);
        Ok(())
    }

    /// Starts the closing handshake (§7.1.2) with `code` and `reason`, or
    /// with no status code for `None`; or completes it after
    /// [`Event::Close`], which already queued an answer, so this then
    /// fails with [`SendError::Closed`]. Nothing can be sent afterwards;
    /// messages keep arriving until the peer's close frame.
    pub fn close(&mut self, status: Option<(CloseCode, &str)>) -> Result<(), SendError> {
        self.check_open()?;
        let payload = match status {
            Some((code, reason)) => ClosePayload::Status(code, reason),
            None => ClosePayload::Empty,
        };
        let mut data = Vec::new();
        payload
            .encode(&mut data)
            .map_err(|_| SendError::InvalidClose)?;
        self.queue_close(payload);
        Ok(())
    }

    /// The octets to write to the transport, with the pong answering the
    /// latest ping unless the one before is still in them.
    pub fn pending_transmit(&mut self) -> &[u8] {
        self.flush_pong();
        &self.send_buf
    }

    /// Marks the first `n` octets of
    /// [`pending_transmit`](Self::pending_transmit) as written.
    pub fn consume_transmit(&mut self, n: usize) {
        let n = n.min(self.send_buf.len());
        self.send_buf.drain(..n);
        if let Some(mark) = &mut self.pong_mark {
            if mark.end <= n {
                self.pong_mark = None;
            } else {
                mark.end -= n;
                // A pong written in part can no longer be replaced.
                mark.start = mark.start.and_then(|s| s.checked_sub(n));
            }
        }
    }
}

/// The automatic pong in the output: where it starts, unless part of it
/// was written, and where it ends.
#[derive(Clone, Copy, Debug)]
struct PongMark {
    start: Option<usize>,
    end: usize,
}

fn current_done(current: &Option<Current>) -> bool {
    current
        .as_ref()
        .is_some_and(|c| c.received == c.header.payload_len)
}

#[cfg(test)]
#[path = "conn_tests.rs"]
mod tests;
