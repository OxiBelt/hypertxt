//! `h2_server_conn` and `h2_client_conn`: the HTTP/2 connection state
//! machine of `whitetext-h2`, driven by a program of operations.
//!
//! Input: a configuration selector, a start mode, then operations, each an
//! operation byte and its arguments: peer bytes in fuzzed pieces, polling,
//! transmitting all or part of the output, sending heads, data and
//! trailers, resets, pings, graceful and abrupt shutdowns, and releasing
//! received data.
//!
//! The peer's preface (the client preface and an empty `SETTINGS` frame,
//! or the server's `SETTINGS` frame) comes first, so that the fuzzed bytes
//! reach the frame handling. A server can also start from an HTTP/1.1
//! upgrade to `h2c` with a fuzzed or a generated `HTTP2-Settings` field.
//!
//! Besides not panicking, the connection must:
//!
//! - send only frames that decode without error;
//! - report requests on new client streams in increasing order (server),
//!   and responses only on streams this endpoint opened (client);
//! - keep the data delivered and not released within the connection's
//!   flow-control window;
//! - keep what it queues in answer to the peer within the control backlog
//!   plus a constant factor of what the peer sent.

#[path = "h2_conn/seeds.rs"]
mod seeds;

use std::collections::{BTreeMap, BTreeSet};

use whitetext_core::{
    Authority, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, ResponseHead,
    Scheme, StatusCode,
};
use whitetext_h2::frame::{
    self, DEFAULT_INITIAL_WINDOW_SIZE, ErrorCode, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, PREFACE,
    StreamId,
};
use whitetext_h2::origin::OriginSet;
use whitetext_h2::{Config, Connection, Event, Role};

use crate::input::Input;

pub(crate) use seeds::{client_seeds, server_seeds};

/// The most operations one input runs.
const MAX_OPS: usize = 4096;
/// Bytes of answers a peer may cause beyond the control backlog, for
/// frames the backlog does not count (window updates, `GOAWAY`).
const ANSWER_SLACK: usize = 1024;

/// Operation bytes.
mod op {
    pub(super) const RECV_SHORT: u8 = 0;
    pub(super) const RECV: u8 = 1;
    pub(super) const POLL: u8 = 2;
    pub(super) const TRANSMIT: u8 = 3;
    pub(super) const TRANSMIT_PART: u8 = 4;
    pub(super) const SEND_HEAD: u8 = 5;
    pub(super) const SEND_DATA: u8 = 6;
    pub(super) const SEND_TRAILERS: u8 = 7;
    pub(super) const RESET: u8 = 8;
    pub(super) const PING: u8 = 9;
    pub(super) const GO_AWAY: u8 = 10;
    pub(super) const RELEASE: u8 = 11;
    pub(super) const ABORT: u8 = 12;
    pub(super) const COUNT: u8 = 13;
}

/// The `h2_server_conn` fuzz target.
pub fn h2_server_conn(data: &[u8]) {
    let mut input = Input::new(data);
    let config = config(&mut input);
    let mode = input.byte();
    let conn = if mode & 1 != 0 {
        let fuzzed = mode & 2 != 0;
        let settings = if fuzzed {
            input.short_field().to_vec()
        } else {
            let mut client = Input::new(input.bytes(16));
            self::config(&mut client).upgrade_settings().into_bytes()
        };
        let Ok(value) = HeaderValue::from_vec(settings) else {
            return;
        };
        match Connection::server_upgraded(config.clone(), upgrade_request(value)) {
            Ok(conn) => conn,
            Err(error) => {
                assert!(fuzzed, "generated HTTP2-Settings refused: {error}");
                return;
            }
        }
    } else {
        Connection::server(config.clone())
    };
    let mut driver = Driver::new(conn, &config);
    let mut preface = PREFACE.to_vec();
    frame::encode_settings(&mut preface, &[]).unwrap();
    driver.recv(&preface);
    driver.run(&mut input);
}

/// The `h2_client_conn` fuzz target.
pub fn h2_client_conn(data: &[u8]) {
    let mut input = Input::new(data);
    let config = config(&mut input);
    let _mode = input.byte();
    let mut driver = Driver::new(Connection::client(config.clone()), &config);
    let mut preface = Vec::new();
    frame::encode_settings(&mut preface, &[]).unwrap();
    driver.recv(&preface);
    driver.run(&mut input);
}

/// A configuration chosen by the next bytes: the default for a zero
/// selector, the default with an initial origin (`ORIGIN` frames
/// processed, as on an `h2` client) for 2, small limits otherwise.
fn config(input: &mut Input<'_>) -> Config {
    let mut config = Config::default();
    let selector = input.byte();
    if selector == 0 || selector == 2 {
        if selector == 2 {
            config.initial_origin = Some("https://example.com".into());
        }
        return config;
    }
    config.header_table_size = u32::from(input.u16());
    config.max_concurrent_streams = u32::from(input.byte() % 8);
    config.initial_window_size = *input.pick(&[0, 1, 100, 65_535, 1 << 20, u32::MAX]);
    config.connection_window_size = *input.pick(&[0, 65_535, 100_000, 1 << 20, u32::MAX]);
    config.max_frame_size = *input.pick(&[0, 16_384, 20_000, MAX_MAX_FRAME_SIZE, u32::MAX]);
    config.max_header_list_size = *input.pick(&[0, 40, 100, 4096, 64 << 10]);
    config.max_field_block_size = *input.pick(&[0, 10, 100, 4096, 128 << 10]);
    config.max_encoder_table_size = usize::from(input.u16());
    config.max_cancelled_streams = u32::from(input.byte() % 8);
    config.max_error_resets = u32::from(input.byte() % 8);
    config.max_control_backlog = *input.pick(&[0, 9, 100, 4096, 64 << 10]);
    config.max_empty_frames = u32::from(input.byte() % 8);
    // A client on an `h2` connection processes `ORIGIN` frames.
    if input.byte() & 1 == 1 {
        config.initial_origin = Some("https://example.com".into());
    }
    config
}

/// An HTTP/1.1 request asking to upgrade to `h2c` with `settings`.
fn upgrade_request(settings: HeaderValue) -> RequestHead {
    let mut head = RequestHead::new(Method::GET, PathAndQuery::ROOT);
    head.authority = Some(Authority::from_bytes(b"example.com").unwrap());
    let headers = &mut head.headers;
    headers.append(HeaderName::HOST, HeaderValue::from_static("example.com"));
    headers.append(
        HeaderName::CONNECTION,
        HeaderValue::from_static("Upgrade, HTTP2-Settings"),
    );
    headers.append(HeaderName::UPGRADE, HeaderValue::from_static("h2c"));
    headers.append(HeaderName::from_static("http2-settings"), settings);
    head
}

/// A connection under test and what the harness knows about it.
struct Driver {
    conn: Connection,
    role: Role,
    /// Bytes taken from the connection's output and not yet decoded as
    /// whole frames.
    sent: Vec<u8>,
    /// The client preface still to skip in `sent`.
    preface_left: usize,
    /// Streams with a message from the peer or opened by this endpoint.
    streams: BTreeSet<StreamId>,
    /// The highest request stream reported (server).
    last_request: Option<StreamId>,
    /// Received data not yet released, per stream.
    unreleased: BTreeMap<StreamId, u64>,
    /// The connection's flow-control window for received data.
    window: u64,
    /// Bytes received and answer bytes queued since the output was last
    /// taken whole.
    received: usize,
    answered: usize,
    max_control_backlog: usize,
}

impl Driver {
    fn new(conn: Connection, config: &Config) -> Self {
        let role = conn.role();
        Self {
            conn,
            role,
            sent: Vec::new(),
            preface_left: if role == Role::Client {
                PREFACE.len()
            } else {
                0
            },
            streams: BTreeSet::new(),
            last_request: None,
            unreleased: BTreeMap::new(),
            window: u64::from(
                config
                    .connection_window_size
                    .clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE),
            ),
            received: 0,
            answered: 0,
            max_control_backlog: config.max_control_backlog,
        }
    }

    fn run(&mut self, input: &mut Input<'_>) {
        for _ in 0..MAX_OPS {
            if input.is_empty() {
                break;
            }
            self.step(input);
        }
        self.poll();
        self.transmit(usize::MAX);
        if let Some(set) = self.conn.origin_set() {
            assert_eq!(self.role, Role::Client);
            assert!(set.origins().count() <= OriginSet::MAX_ORIGINS);
            assert!(set.origins().all(|o| o.starts_with("http")));
        }
    }

    fn step(&mut self, input: &mut Input<'_>) {
        match input.byte() % op::COUNT {
            op::RECV_SHORT => self.recv(input.short_field()),
            op::RECV => self.recv(input.field()),
            op::POLL => self.poll(),
            op::TRANSMIT => self.transmit(usize::MAX),
            op::TRANSMIT_PART => self.transmit(usize::from(input.u16())),
            op::SEND_HEAD => self.send_head(input),
            op::SEND_DATA => {
                let id = self.pick_stream(input);
                let data = input.short_field();
                let end = input.bool();
                if let Ok(n) = self.conn.send_data(id, data, end) {
                    assert!(n <= data.len());
                }
            }
            op::SEND_TRAILERS => {
                let id = self.pick_stream(input);
                let mut trailers = HeaderMap::new();
                if input.bool() {
                    trailers.append(
                        HeaderName::from_static("x-checksum"),
                        HeaderValue::from_static("1"),
                    );
                }
                let _ = self.conn.send_trailers(id, &trailers);
            }
            op::RESET => {
                let id = self.pick_stream(input);
                let code = ErrorCode(u32::from(input.byte() % 16));
                if self.conn.reset_stream(id, code).is_ok() {
                    // Its unreleased data is released.
                    self.unreleased.remove(&id);
                }
            }
            op::PING => {
                let _ = self.conn.ping(input.array::<8>());
            }
            op::GO_AWAY => {
                let _ = self.conn.go_away();
            }
            op::RELEASE => {
                // Everything delivered is polled first, so that the
                // connection and the harness count the same data.
                self.poll();
                let id = self.pick_stream(input);
                if let Some(n) = self.unreleased.remove(&id) {
                    self.conn.release_capacity(id, usize::try_from(n).unwrap());
                }
            }
            // Rarely: the byte after the operation must be 0xff.
            op::ABORT if input.byte() == 0xff => {
                self.conn.abort(ErrorCode::INTERNAL_ERROR, "fuzz");
                assert!(self.conn.error().is_some());
            }
            _ => {}
        }
    }

    /// One of the known streams, or a small stream identifier.
    fn pick_stream(&self, input: &mut Input<'_>) -> StreamId {
        let b = input.byte();
        if b < 0xf0
            && let Some(id) = self
                .streams
                .iter()
                .nth(usize::from(b) % self.streams.len().max(1))
        {
            return *id;
        }
        StreamId::new(u32::from(b & 0x0f)).unwrap()
    }

    fn send_head(&mut self, input: &mut Input<'_>) {
        let end_stream = input.bool();
        match self.role {
            Role::Client => {
                let head = request_head(input);
                if let Ok(id) = self.conn.send_request(&head, end_stream) {
                    assert!(id.is_client_initiated());
                    assert!(self.streams.insert(id), "stream {id} opened twice");
                }
            }
            Role::Server => {
                let id = self.pick_stream(input);
                let status = *input.pick(&[200, 100, 103, 204, 304, 404, 500]);
                let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
                if input.bool() {
                    head.headers
                        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(4));
                }
                let _ = self.conn.send_response(id, &head, end_stream);
            }
        }
    }

    /// Gives `bytes` to the connection as the peer's.
    fn recv(&mut self, bytes: &[u8]) {
        let before = self.conn.pending_transmit().len();
        let _ = self.conn.recv(bytes);
        let after = self.conn.pending_transmit().len();
        self.received += bytes.len();
        self.answered += after.saturating_sub(before);
        assert!(
            self.answered <= self.max_control_backlog + 2 * self.received + ANSWER_SLACK,
            "answers to the peer grow beyond the backlog: {} for {} bytes",
            self.answered,
            self.received
        );
        if self.conn.error().is_some() {
            assert!(!self.conn.can_open_stream());
        }
    }

    fn poll(&mut self) {
        while let Some(event) = self.conn.poll_event() {
            self.check_event(event);
        }
    }

    fn check_event(&mut self, event: Event) {
        match event {
            Event::Request { stream_id, .. } => {
                assert_eq!(self.role, Role::Server);
                assert!(stream_id.is_client_initiated());
                assert!(
                    self.last_request.is_none_or(|last| stream_id > last),
                    "request on stream {stream_id} after {:?}",
                    self.last_request
                );
                self.last_request = Some(stream_id);
                self.streams.insert(stream_id);
            }
            Event::Informational { stream_id, head } => {
                assert_eq!(self.role, Role::Client);
                assert!(self.streams.contains(&stream_id));
                assert!(head.status.is_informational());
            }
            Event::Response {
                stream_id, head, ..
            } => {
                assert_eq!(self.role, Role::Client);
                assert!(self.streams.contains(&stream_id));
                assert!(!head.status.is_informational());
            }
            Event::Data {
                stream_id, data, ..
            } => {
                assert!(self.streams.contains(&stream_id), "data on {stream_id}");
                *self.unreleased.entry(stream_id).or_default() += data.len() as u64;
                let total: u64 = self.unreleased.values().sum();
                assert!(total <= self.window, "{total} octets beyond the window");
            }
            Event::Trailers { stream_id, .. } => {
                assert!(self.streams.contains(&stream_id));
            }
            Event::Reset { stream_id, .. } => {
                self.unreleased.remove(&stream_id);
            }
            Event::AltSvc {
                stream_id,
                origin,
                alt_svc,
            } => {
                assert_eq!(self.role, Role::Client);
                if stream_id.is_zero() {
                    assert!(origin.is_some_and(|o| o.starts_with("http")));
                } else {
                    assert!(origin.is_none());
                    assert!(self.streams.contains(&stream_id));
                }
                if let whitetext_core::alt_svc::AltSvc::Alternatives(list) = alt_svc {
                    assert!(!list.is_empty());
                    assert!(list.len() <= whitetext_core::alt_svc::Cache::MAX_ALTERNATIVES);
                }
            }
            Event::PriorityUpdate { stream_id, .. } => {
                assert_eq!(self.role, Role::Server);
                assert!(self.streams.contains(&stream_id));
            }
            _ => {}
        }
    }

    /// Takes up to `n` bytes of output and checks the frames completed.
    fn transmit(&mut self, n: usize) {
        let pending = self.conn.pending_transmit();
        let n = n.min(pending.len());
        self.sent.extend_from_slice(&pending[..n]);
        let whole = n == pending.len();
        self.conn.consume_transmit(n);
        if whole {
            self.received = 0;
            self.answered = 0;
        }
        let skip = self.preface_left.min(self.sent.len());
        assert_eq!(
            self.sent[..skip],
            PREFACE[PREFACE.len() - self.preface_left..][..skip]
        );
        self.sent.drain(..skip);
        self.preface_left -= skip;
        let mut pos = 0;
        while let Some((len, result)) = frame::decode_frame(&self.sent[pos..], MAX_MAX_FRAME_SIZE) {
            if let Err(error) = result {
                panic!("sent an invalid frame: {error}");
            }
            pos += len;
        }
        self.sent.drain(..pos);
    }
}

/// A request head chosen by the next byte.
fn request_head(input: &mut Input<'_>) -> RequestHead {
    let choice = input.byte();
    let path = PathAndQuery::from_bytes(b"/index?q=1").unwrap();
    let mut head = match choice % 4 {
        0 => RequestHead::new(Method::GET, path),
        1 => RequestHead::new(Method::HEAD, path),
        2 => {
            let mut head = RequestHead::new(Method::POST, path);
            head.headers
                .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(4));
            head
        }
        _ => {
            let mut head = RequestHead::new(Method::CONNECT, PathAndQuery::ROOT);
            head.path = None;
            head
        }
    };
    if head.method != Method::CONNECT {
        head.scheme = Some(Scheme::HTTPS);
    }
    head.authority = Some(Authority::from_bytes(b"example.com:443").unwrap());
    if choice & 0x10 != 0 {
        head.headers
            .append(HeaderName::TE, HeaderValue::from_static("trailers"));
    }
    head
}
