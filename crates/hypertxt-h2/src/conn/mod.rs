//! The HTTP/2 connection state machine (RFC 9113 §3 to §8), without I/O.
//!
//! A [`Connection`] is one endpoint of one connection, client or server.
//! The caller moves bytes: what arrives from the peer goes to
//! [`Connection::recv`], and what [`Connection::pending_transmit`] returns
//! goes to the peer, followed by [`Connection::consume_transmit`]. Received
//! requests, responses, data and resets come out of
//! [`Connection::poll_event`] as [`Event`]s, and the `send_*` methods queue
//! the application's messages.
//!
//! Flow control is driven by the application: received data counts against
//! the windows until the application calls
//! [`Connection::release_capacity`] for it, which is how a slow reader
//! pushes back on the peer. Server push is not supported: a client
//! disables it in its settings and a server never sends `PUSH_PROMISE`.
//!
//! The peer is untrusted. Every limit of [`Config`] bounds what it can make
//! this endpoint buffer or do, and abuse that RFC 9113 cannot forbid
//! (floods of resets, of streams it makes this endpoint reset, or of empty
//! frames, and pings or settings whose answers it does not read) ends the
//! connection with `ENHANCE_YOUR_CALM`. Pings and settings whose answers
//! the peer reads are answered without a count: an application that wants
//! a rate limit applies it around the connection.

#[cfg(feature = "alt-svc")]
mod altsvc;
#[cfg(any(feature = "priority", feature = "alt-svc", feature = "origin-frame"))]
mod extension;
mod fields;
#[cfg(feature = "origin-frame")]
mod origin;
#[cfg(feature = "priority")]
mod priority;
mod recv;
mod send;
mod stream;
mod upgrade;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use whitetext_core::{HeaderMap, RequestHead, ResponseHead};

use crate::frame::{
    self, DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE,
    ErrorCode, PREFACE, Setting, SettingId, StreamId,
};
use crate::hpack::{Decoder, Encoder};
use stream::Stream;
pub use upgrade::UpgradeError;

/// Which end of the connection this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The client: it sends the connection preface and opens odd streams.
    Client,
    /// The server: it receives the preface and answers requests.
    Server,
}

/// The settings this endpoint advertises and the limits it applies to the
/// peer.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Config {
    /// `SETTINGS_HEADER_TABLE_SIZE`: the HPACK table the peer may use to
    /// compress what it sends. Default 4,096.
    pub header_table_size: u32,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS`: how many streams the peer may
    /// open at once. Default 100.
    pub max_concurrent_streams: u32,
    /// `SETTINGS_INITIAL_WINDOW_SIZE`: how much data the peer may send on
    /// each stream before the application releases it. Default 65,535.
    pub initial_window_size: u32,
    /// How much data the peer may send on the whole connection before the
    /// application releases it. Default 1 MiB; at least 65,535.
    pub connection_window_size: u32,
    /// `SETTINGS_MAX_FRAME_SIZE`: the largest frame payload accepted.
    /// Default 16,384.
    pub max_frame_size: u32,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE`: the largest field section accepted,
    /// as RFC 9113 counts it. Default 64 KiB.
    pub max_header_list_size: u32,
    /// The largest encoded field block (a `HEADERS` fragment and its
    /// `CONTINUATION` fragments) this endpoint buffers. A larger one ends
    /// the connection, since it cannot be skipped without losing the HPACK
    /// state. Default 128 KiB.
    pub max_field_block_size: usize,
    /// The HPACK table this endpoint uses to compress what it sends, at
    /// most; the peer chooses up to this. Default 4,096.
    pub max_encoder_table_size: usize,
    /// How many streams the peer may cancel beyond the ones completed,
    /// before the connection ends with `ENHANCE_YOUR_CALM` (the "rapid
    /// reset" attack). Streams the peer makes this endpoint reset before
    /// it answered them count too ("MadeYouReset"). Default 100.
    pub max_cancelled_streams: u32,
    /// How many streams this endpoint may reset because of errors of the
    /// peer, before the connection ends with `ENHANCE_YOUR_CALM`. Default
    /// 1,024.
    pub max_error_resets: u32,
    /// How many octets of frames answering the peer (acknowledgements and
    /// resets) may wait unsent, before the connection ends with
    /// `ENHANCE_YOUR_CALM`: a peer that sends pings or settings and reads
    /// nothing cannot grow the queue without bound. Default 64 KiB.
    pub max_control_backlog: usize,
    /// How many `DATA` frames without data or `END_STREAM`, or
    /// `CONTINUATION` frames without data or `END_HEADERS`, may arrive in a
    /// row. Default 100.
    pub max_empty_frames: u32,
    /// Whether a server accepts extended `CONNECT` requests (RFC 8441):
    /// it sends `SETTINGS_ENABLE_CONNECT_PROTOCOL` 1, and requests with a
    /// `:protocol` pseudo-header field reach the application with
    /// [`RequestHead::protocol`](whitetext_core::RequestHead::protocol)
    /// set. A client ignores it: whether it may send such requests is the
    /// server's setting, see [`Connection::peer_enables_connect_protocol`].
    /// Default off.
    #[cfg(feature = "extended-connect")]
    pub enable_connect_protocol: bool,
    /// The initial origin of a client's Origin Set (RFC 8336 §2.3), on an
    /// `h2` connection that does not go through a proxy; see
    /// [`OriginSet::new`](crate::origin::OriginSet::new). With one, the
    /// client processes `ORIGIN` frames into
    /// [`Connection::origin_set`]. `None` (the default), or an origin
    /// that `OriginSet::new` refuses (then `Connection::origin_set` is
    /// `None`), ignores them, as a client MUST over `h2c` and from a proxy
    /// (§2.2). A server ignores it.
    #[cfg(feature = "origin-frame")]
    pub initial_origin: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            max_concurrent_streams: 100,
            initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            connection_window_size: 1 << 20,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: 64 << 10,
            max_field_block_size: 128 << 10,
            max_encoder_table_size: DEFAULT_HEADER_TABLE_SIZE as usize,
            max_cancelled_streams: 100,
            max_error_resets: 1024,
            max_control_backlog: 64 << 10,
            max_empty_frames: 100,
            #[cfg(feature = "extended-connect")]
            enable_connect_protocol: false,
            #[cfg(feature = "origin-frame")]
            initial_origin: None,
        }
    }
}

impl Config {
    /// The configuration with every setting in its allowed range.
    fn clamped(mut self) -> Self {
        self.max_frame_size = self
            .max_frame_size
            .clamp(DEFAULT_MAX_FRAME_SIZE, frame::MAX_MAX_FRAME_SIZE);
        self.initial_window_size = self.initial_window_size.min(frame::MAX_WINDOW_SIZE);
        self.connection_window_size = self
            .connection_window_size
            .clamp(DEFAULT_INITIAL_WINDOW_SIZE, frame::MAX_WINDOW_SIZE);
        self
    }

    /// The settings an endpoint with this (clamped) configuration sends.
    fn settings(&self, role: Role) -> Vec<Setting> {
        let mut settings = vec![
            Setting::new(
                SettingId::MAX_CONCURRENT_STREAMS,
                self.max_concurrent_streams,
            ),
            Setting::new(SettingId::INITIAL_WINDOW_SIZE, self.initial_window_size),
            Setting::new(SettingId::MAX_HEADER_LIST_SIZE, self.max_header_list_size),
        ];
        if self.header_table_size != DEFAULT_HEADER_TABLE_SIZE {
            settings.push(Setting::new(
                SettingId::HEADER_TABLE_SIZE,
                self.header_table_size,
            ));
        }
        if self.max_frame_size != DEFAULT_MAX_FRAME_SIZE {
            settings.push(Setting::new(SettingId::MAX_FRAME_SIZE, self.max_frame_size));
        }
        if role == Role::Client {
            settings.push(Setting::new(SettingId::ENABLE_PUSH, 0));
        }
        // This endpoint ignores the priority signals of RFC 7540, which
        // RFC 9113 §5.3.2 deprecates, and uses those of RFC 9218.
        #[cfg(feature = "priority")]
        settings.push(Setting::new(SettingId::NO_RFC7540_PRIORITIES, 1));
        #[cfg(feature = "extended-connect")]
        if role == Role::Server && self.enable_connect_protocol {
            settings.push(Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 1));
        }
        settings
    }

    /// Whether this endpoint accepts `:protocol` in requests it receives.
    fn accepts_extended_connect(&self, role: Role) -> bool {
        #[cfg(feature = "extended-connect")]
        return role == Role::Server && self.enable_connect_protocol;
        #[cfg(not(feature = "extended-connect"))]
        {
            let _ = role;
            false
        }
    }
}

/// Something that happened on the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A server received a request head on a new stream.
    Request {
        /// The stream.
        stream_id: StreamId,
        /// The head. Its version is HTTP/2.
        head: RequestHead,
        /// Whether the request has no content and no trailers.
        end_stream: bool,
    },
    /// A client received an interim (1xx) response.
    Informational {
        /// The stream.
        stream_id: StreamId,
        /// The head.
        head: ResponseHead,
    },
    /// A client received the final response head.
    Response {
        /// The stream.
        stream_id: StreamId,
        /// The head. Its version is HTTP/2.
        head: ResponseHead,
        /// Whether the response has no content and no trailers.
        end_stream: bool,
    },
    /// Content arrived. Release it with [`Connection::release_capacity`]
    /// once consumed, so the peer can send more.
    Data {
        /// The stream.
        stream_id: StreamId,
        /// The data, possibly empty.
        data: Vec<u8>,
        /// Whether this ends the message.
        end_stream: bool,
    },
    /// A trailer section arrived; it ends the message.
    Trailers {
        /// The stream.
        stream_id: StreamId,
        /// The trailer fields.
        trailers: HeaderMap,
    },
    /// A stream was reset, by the peer or by this endpoint because the
    /// peer broke the protocol on it. No more events come for it, and
    /// events of an incomplete message that were not taken yet are
    /// dropped. A server gets none for a request it never took.
    Reset {
        /// The stream.
        stream_id: StreamId,
        /// The error code.
        error_code: ErrorCode,
        /// Whether the peer reset it.
        remote: bool,
    },
    /// The peer is closing the connection: streams above `last_stream_id`
    /// that this endpoint opened were not processed (each also gets a
    /// [`Event::Reset`] with `REFUSED_STREAM`, safe to retry), and no new
    /// stream can be opened.
    GoAway {
        /// The last stream the peer may process.
        last_stream_id: StreamId,
        /// Why the peer closes the connection.
        error_code: ErrorCode,
        /// The peer's diagnostic data.
        debug_data: Vec<u8>,
    },
    /// The peer acknowledged a [`Connection::ping`].
    PingAck {
        /// The payload of the ping.
        payload: [u8; 8],
    },
    /// The peer's settings arrived or changed; see
    /// [`Connection::peer_max_concurrent_streams`].
    SettingsChanged,
    /// A server received a `PRIORITY_UPDATE` for a request (RFC 9218
    /// §7.1), possibly before the request itself, then reported after it:
    /// the client now asks for `priority`, which replaces the request's
    /// `Priority` field. Updates are coalesced: a stream has at most one
    /// such event queued, which carries its latest priority when polled;
    /// it is dropped if the stream is over by then. See
    /// [`Connection::stream_priority`].
    #[cfg(feature = "priority")]
    PriorityUpdate {
        /// The stream of the request.
        stream_id: StreamId,
        /// The priority now asked for.
        priority: whitetext_core::priority::Priority,
    },
    /// A client received an `ALTSVC` frame (RFC 7838 §4): the server
    /// advertises `alt_svc`, which replaces what the origin advertised
    /// before (§3.1). On stream 0 it is for `origin`, which the client
    /// must ignore unless it considers the connection authoritative for
    /// it; on another stream it is for the origin of that stream's
    /// request, and `origin` is `None`. At most
    /// [`Cache::MAX_ALTERNATIVES`](whitetext_core::alt_svc::Cache::MAX_ALTERNATIVES)
    /// alternatives are kept, the first ones.
    #[cfg(feature = "alt-svc")]
    AltSvc {
        /// The stream of the frame: 0, or a request's.
        stream_id: StreamId,
        /// The origin, in its ASCII serialization
        /// ([`whitetext_core::alt_svc::origin`]), for stream 0.
        origin: Option<String>,
        /// The alternative services.
        alt_svc: whitetext_core::alt_svc::AltSvc,
    },
}

/// An error that ends the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionError {
    /// The code sent in, or received with, `GOAWAY`.
    pub code: ErrorCode,
    /// What happened.
    pub reason: String,
    /// Whether the peer ended the connection with an error. Otherwise the
    /// peer broke the protocol and this endpoint sent `GOAWAY`.
    pub remote: bool,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let who = if self.remote { "peer" } else { "local" };
        write!(
            f,
            "HTTP/2 connection error ({who}) {}: {}",
            self.code, self.reason
        )
    }
}

impl std::error::Error for ConnectionError {}

/// Why something cannot be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// The connection is closed or going away, so no stream can be opened,
    /// or has failed.
    Closed,
    /// The peer's `SETTINGS_MAX_CONCURRENT_STREAMS` is reached; retry once
    /// a stream closes.
    ConcurrencyLimit,
    /// Every stream identifier was used; open a new connection.
    StreamIdsExhausted,
    /// The stream does not exist, or this endpoint has no right to send
    /// this on it now (for example data before headers, or anything after
    /// `END_STREAM`).
    InvalidStream,
    /// This endpoint's role cannot send this (a server opening a request,
    /// a client sending a response).
    WrongRole,
    /// The head or trailers cannot be sent in HTTP/2.
    InvalidHead(&'static str),
    /// The content sent would not match the message's `content-length`
    /// (RFC 9113 §8.1.1): more data than it declares, or an end before
    /// all of it.
    ContentLength,
    /// An extended `CONNECT` request (a head with a `protocol`) needs the
    /// server's `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441 §3), which
    /// has not arrived: either the server's settings did not come yet
    /// ([`Connection::peer_settings_received`]) or it does not support
    /// extended `CONNECT`.
    #[cfg(feature = "extended-connect")]
    ExtendedConnectDisabled,
    /// An `ALTSVC` frame cannot carry this origin or value; see
    /// [`Connection::send_altsvc`].
    #[cfg(feature = "alt-svc")]
    InvalidAltSvc,
    /// An `ORIGIN` frame cannot carry these origins; see
    /// [`Connection::send_origin`].
    #[cfg(feature = "origin-frame")]
    InvalidOrigin,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("HTTP/2 connection closed"),
            Self::ConcurrencyLimit => f.write_str("HTTP/2 concurrent stream limit reached"),
            Self::StreamIdsExhausted => f.write_str("HTTP/2 stream identifiers exhausted"),
            Self::InvalidStream => f.write_str("HTTP/2 stream cannot send this now"),
            Self::WrongRole => f.write_str("wrong HTTP/2 role for this message"),
            Self::InvalidHead(why) => write!(f, "invalid HTTP/2 message head: {why}"),
            Self::ContentLength => f.write_str("HTTP/2 content does not match content-length"),
            #[cfg(feature = "extended-connect")]
            Self::ExtendedConnectDisabled => {
                f.write_str("the HTTP/2 server did not enable extended CONNECT")
            }
            #[cfg(feature = "alt-svc")]
            Self::InvalidAltSvc => f.write_str("invalid HTTP/2 ALTSVC frame"),
            #[cfg(feature = "origin-frame")]
            Self::InvalidOrigin => f.write_str("invalid HTTP/2 ORIGIN frame"),
        }
    }
}

impl std::error::Error for SendError {}

/// The settings of the peer this endpoint applies to what it sends.
#[derive(Clone, Copy, Debug)]
struct PeerSettings {
    max_concurrent_streams: u32,
    initial_window_size: u32,
    max_frame_size: u32,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441 §3).
    #[cfg(feature = "extended-connect")]
    enable_connect_protocol: bool,
}

/// A field block being received across `CONTINUATION` frames.
#[derive(Debug)]
struct PartialBlock {
    stream_id: StreamId,
    end_stream: bool,
    /// A dependency of the stream on itself (RFC 7540 §5.3.1), reported
    /// once the block is decoded.
    self_dependent: bool,
    block: Vec<u8>,
    empty_continuations: u32,
}

/// Where the connection stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// A server waiting for the client preface.
    AwaitingPreface,
    /// Waiting for the peer's first frame, which must be `SETTINGS`.
    AwaitingSettings,
    Open,
    /// Failed or closed: nothing more is accepted.
    Closed,
}

/// How a stream closed, which tells what the peer may still send on it
/// (RFC 9113 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closure {
    /// This endpoint reset it: frames the peer sent before learning of the
    /// reset are expected and ignored.
    Local,
    /// The peer reset it or ended its side: anything but `PRIORITY`,
    /// `WINDOW_UPDATE` and `RST_STREAM` from the peer is an error.
    Peer,
}

/// Recently closed streams this endpoint remembers, so that frames the
/// peer sent before learning of the closure are ignored (RFC 9113 §5.1).
const RECENTLY_CLOSED: usize = 1024;

/// One endpoint of an HTTP/2 connection.
#[derive(Debug)]
pub struct Connection {
    role: Role,
    config: Config,
    state: State,
    peer: PeerSettings,
    /// Whether the peer acknowledged our settings.
    settings_acked: bool,
    /// Whether the peer's first `SETTINGS` frame arrived.
    peer_settings_seen: bool,
    /// The initial stream window the peer applies to what it sends: until
    /// it acknowledges our settings, the larger of 65,535 and ours.
    recv_initial_window: u32,
    encoder: Encoder,
    decoder: Decoder,
    /// Received bytes not yet processed: at most one partial frame.
    recv_buf: Vec<u8>,
    /// Bytes for the peer.
    send_buf: Vec<u8>,
    /// Octets of answers to the peer queued and not yet sent.
    control_backlog: usize,
    /// Where each answer to the peer ends in the output, counted from the
    /// start of the connection, with its length.
    control_marks: VecDeque<(u64, usize)>,
    /// Octets of output sent so far.
    sent_total: u64,
    streams: BTreeMap<StreamId, Stream>,
    /// Streams this endpoint ended or reset lately, oldest first, and the
    /// same as a set.
    recently_closed: VecDeque<StreamId>,
    recently_closed_set: BTreeMap<StreamId, Closure>,
    /// The next stream this endpoint opens.
    next_local_id: u32,
    /// The highest stream the peer opened.
    last_peer_id: StreamId,
    conn_send_window: i64,
    conn_recv_window: i64,
    conn_unannounced: u32,
    partial: Option<PartialBlock>,
    events: VecDeque<Event>,
    /// How many events of each stream are queued.
    queued: BTreeMap<StreamId, u32>,
    /// Streams whose queued events are dropped as they are polled.
    dropped: BTreeSet<StreamId>,
    /// The last stream the peer may still open processing for, once we
    /// sent `GOAWAY`.
    goaway_sent: Option<StreamId>,
    /// The last of our streams the peer processes, once it sent `GOAWAY`.
    goaway_received: Option<StreamId>,
    #[cfg(feature = "priority")]
    priorities: priority::Priorities,
    #[cfg(feature = "origin-frame")]
    origin_set: Option<crate::origin::OriginSet>,
    cancelled_streams: u32,
    completed_streams: u32,
    error_resets: u32,
    empty_frames: u32,
    error: Option<ConnectionError>,
}

impl Connection {
    /// A client connection. Its preface and settings are queued for
    /// transmission at once.
    pub fn client(config: Config) -> Self {
        let mut conn = Self::new(Role::Client, config);
        conn.send_buf.extend_from_slice(PREFACE);
        conn.queue_settings();
        conn.state = State::AwaitingSettings;
        conn
    }

    /// A server connection, which expects the client preface first. Its
    /// settings are queued for transmission at once.
    pub fn server(config: Config) -> Self {
        let mut conn = Self::new(Role::Server, config);
        conn.queue_settings();
        conn
    }

    fn new(role: Role, config: Config) -> Self {
        let config = config.clamped();
        let encoder = Encoder::new(config.max_encoder_table_size);
        // Increases of our settings apply at once, since the peer may use
        // them before its acknowledgement reaches us; decreases apply on
        // the acknowledgement.
        let mut decoder = Decoder::new();
        if config.header_table_size > DEFAULT_HEADER_TABLE_SIZE {
            decoder.set_max_table_size(config.header_table_size as usize);
        }
        let recv_initial_window = config.initial_window_size.max(DEFAULT_INITIAL_WINDOW_SIZE);
        Self {
            role,
            state: State::AwaitingPreface,
            peer: PeerSettings {
                // Unlimited until the peer says otherwise (RFC 9113 §6.5.2).
                max_concurrent_streams: u32::MAX,
                initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
                max_frame_size: DEFAULT_MAX_FRAME_SIZE,
                #[cfg(feature = "extended-connect")]
                enable_connect_protocol: false,
            },
            settings_acked: false,
            peer_settings_seen: false,
            recv_initial_window,
            encoder,
            decoder,
            recv_buf: Vec::new(),
            send_buf: Vec::new(),
            control_backlog: 0,
            control_marks: VecDeque::new(),
            sent_total: 0,
            streams: BTreeMap::new(),
            recently_closed: VecDeque::new(),
            recently_closed_set: BTreeMap::new(),
            next_local_id: match role {
                Role::Client => 1,
                Role::Server => 2,
            },
            last_peer_id: StreamId::ZERO,
            conn_send_window: i64::from(DEFAULT_INITIAL_WINDOW_SIZE),
            conn_recv_window: i64::from(DEFAULT_INITIAL_WINDOW_SIZE),
            conn_unannounced: 0,
            partial: None,
            events: VecDeque::new(),
            queued: BTreeMap::new(),
            dropped: BTreeSet::new(),
            goaway_sent: None,
            goaway_received: None,
            #[cfg(feature = "priority")]
            priorities: priority::Priorities::default(),
            #[cfg(feature = "origin-frame")]
            origin_set: match role {
                Role::Client => config
                    .initial_origin
                    .as_deref()
                    .and_then(crate::origin::OriginSet::new),
                Role::Server => None,
            },
            cancelled_streams: 0,
            completed_streams: 0,
            error_resets: 0,
            empty_frames: 0,
            error: None,
            config,
        }
    }

    fn queue_settings(&mut self) {
        // The values were clamped to their ranges in `new`.
        let _ = frame::encode_settings(&mut self.send_buf, &self.config.settings(self.role));
        let extra = self.config.connection_window_size - DEFAULT_INITIAL_WINDOW_SIZE;
        if extra > 0 {
            let _ = frame::encode_window_update(&mut self.send_buf, StreamId::ZERO, extra);
            self.conn_recv_window += i64::from(extra);
        }
    }

    /// Which end of the connection this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The bytes waiting to be sent to the peer.
    pub fn pending_transmit(&self) -> &[u8] {
        &self.send_buf
    }

    /// Removes the first `n` bytes of
    /// [`pending_transmit`](Self::pending_transmit) once they were written
    /// to the peer.
    pub fn consume_transmit(&mut self, n: usize) {
        let n = n.min(self.send_buf.len());
        self.send_buf.drain(..n);
        self.sent_total += n as u64;
        while let Some(&(end, len)) = self.control_marks.front() {
            if end > self.sent_total {
                break;
            }
            self.control_marks.pop_front();
            self.control_backlog -= len;
        }
    }

    /// Whether bytes wait to be sent.
    pub fn wants_transmit(&self) -> bool {
        !self.send_buf.is_empty()
    }

    /// The next event, if any. Poll until `None` after each
    /// [`recv`](Self::recv): queued events hold data whose window may
    /// already be returned to the peer, so an endpoint that does not poll
    /// lets its memory grow.
    pub fn poll_event(&mut self) -> Option<Event> {
        loop {
            let event = self.events.pop_front()?;
            let Some(id) = event_stream(&event) else {
                return Some(event);
            };
            if let Some(count) = self.queued.get_mut(&id) {
                *count -= 1;
                if *count == 0 {
                    self.queued.remove(&id);
                }
            }
            if self.dropped.contains(&id) {
                if !self.queued.contains_key(&id) {
                    self.dropped.remove(&id);
                }
                continue;
            }
            if let (Event::Request { .. }, Some(s)) = (&event, self.streams.get_mut(&id)) {
                s.request_taken = true;
            }
            #[cfg(feature = "priority")]
            let mut event = event;
            #[cfg(feature = "priority")]
            if let Event::PriorityUpdate { priority, .. } = &mut event
                && !self.polled_priority(id, priority)
            {
                continue;
            }
            return Some(event);
        }
    }

    fn push_event(&mut self, event: Event) {
        if let Some(id) = event_stream(&event) {
            *self.queued.entry(id).or_default() += 1;
        }
        self.events.push_back(event);
    }

    /// Drops the queued events of a stream, as they come up.
    fn drop_events(&mut self, id: StreamId) {
        if self.queued.contains_key(&id) {
            self.dropped.insert(id);
        }
    }

    /// The error that ended the connection, if any.
    pub fn error(&self) -> Option<&ConnectionError> {
        self.error.as_ref()
    }

    /// Whether the connection is over: failed, or going away (by either
    /// side) with no stream left open. Once what
    /// [`pending_transmit`](Self::pending_transmit) returns is sent, the
    /// transport can be closed.
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
            || ((self.goaway_sent.is_some() || self.goaway_received.is_some())
                && self.streams.values().all(Stream::is_closed))
    }

    /// Whether the peer's first `SETTINGS` frame arrived. Until then the
    /// peer's settings have their initial values.
    pub fn peer_settings_received(&self) -> bool {
        self.peer_settings_seen
    }

    /// Whether the peer, a server, allows extended `CONNECT` requests
    /// (`SETTINGS_ENABLE_CONNECT_PROTOCOL` 1, RFC 8441 §3). A client must
    /// not send them before; it can tell with
    /// [`peer_settings_received`](Self::peer_settings_received) whether
    /// the answer may still change.
    #[cfg(feature = "extended-connect")]
    pub fn peer_enables_connect_protocol(&self) -> bool {
        self.peer.enable_connect_protocol
    }

    /// The peer's `SETTINGS_MAX_CONCURRENT_STREAMS` (`u32::MAX` until it
    /// sends one).
    pub fn peer_max_concurrent_streams(&self) -> u32 {
        self.peer.max_concurrent_streams
    }

    /// Whether a new stream can be opened now (client only): the
    /// connection is open, not going away, and below the peer's
    /// concurrency limit.
    pub fn can_open_stream(&self) -> bool {
        self.role == Role::Client
            && self.error.is_none()
            && self.state != State::Closed
            && self.goaway_received.is_none()
            && self.goaway_sent.is_none()
            && self.next_local_id <= StreamId::MAX.value()
            && self.open_streams(Role::Client) < self.peer.max_concurrent_streams
    }

    /// How many streams that `initiator` opened are not closed.
    fn open_streams(&self, initiator: Role) -> u32 {
        let client = initiator == Role::Client;
        let n = self
            .streams
            .iter()
            .filter(|(id, s)| id.is_client_initiated() == client && !s.is_closed())
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Whether `id` belongs to streams this endpoint opens.
    fn is_local(&self, id: StreamId) -> bool {
        id.is_client_initiated() == (self.role == Role::Client)
    }

    /// Ends the connection because the peer broke the protocol: queues
    /// `GOAWAY` and returns the error.
    fn fail(&mut self, code: ErrorCode, reason: &str) -> ConnectionError {
        let err = ConnectionError {
            code,
            reason: reason.to_owned(),
            remote: false,
        };
        if self.state != State::Closed {
            let last = self.goaway_sent.unwrap_or(self.last_peer_id);
            let _ = frame::encode_goaway(&mut self.send_buf, last, code, b"");
            self.state = State::Closed;
            self.error = Some(err.clone());
        }
        self.partial = None;
        self.recv_buf.clear();
        err
    }

    /// Adds the last `n` octets queued, answers to the peer, to the
    /// backlog, failing the connection when the peer stops reading them.
    fn note_control(&mut self, n: usize) -> Result<(), ConnectionError> {
        let end = self.sent_total + self.send_buf.len() as u64;
        self.control_marks.push_back((end, n));
        self.control_backlog += n;
        if self.control_backlog > self.config.max_control_backlog {
            return Err(self.fail(
                ErrorCode::ENHANCE_YOUR_CALM,
                "peer does not read the answers to its frames",
            ));
        }
        Ok(())
    }

    /// Remembers a closed stream, to tell late frames from errors.
    fn remember_closed(&mut self, id: StreamId, how: Closure) {
        // The first closure stands: a later reset of a stream the peer
        // closed does not excuse more of its frames.
        if self.recently_closed_set.contains_key(&id) {
            return;
        }
        self.recently_closed_set.insert(id, how);
        if self.recently_closed.len() == RECENTLY_CLOSED
            && let Some(old) = self.recently_closed.pop_front()
        {
            self.recently_closed_set.remove(&old);
        }
        self.recently_closed.push_back(id);
    }

    /// Forgets streams that are done, remembering the closed ones.
    fn collect(&mut self, id: StreamId) {
        if let Some(s) = self.streams.get(&id)
            && s.is_done()
        {
            let how = if s.reset && !s.reset_by_peer {
                Closure::Local
            } else {
                Closure::Peer
            };
            self.streams.remove(&id);
            self.remember_closed(id, how);
        }
    }

    /// Counts a peer stream ended before this endpoint finished answering
    /// it against [`Config::max_cancelled_streams`].
    fn note_cancelled(&mut self, id: StreamId) -> Result<(), ConnectionError> {
        let unanswered = self
            .streams
            .get(&id)
            .is_some_and(|s| !s.reset && s.send != stream::Half::Closed);
        if self.is_local(id) || !unanswered {
            return Ok(());
        }
        self.cancelled_streams = self.cancelled_streams.saturating_add(1);
        let budget = self
            .config
            .max_cancelled_streams
            .saturating_add(self.completed_streams);
        if self.cancelled_streams > budget {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many cancelled streams"));
        }
        Ok(())
    }

    /// Resets a stream because of an error of the peer: queues `RST_STREAM`
    /// and reports it. Too many such resets end the connection.
    fn stream_error(&mut self, id: StreamId, code: ErrorCode) -> Result<(), ConnectionError> {
        self.error_resets = self.error_resets.saturating_add(1);
        if self.error_resets > self.config.max_error_resets {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many stream errors"));
        }
        // A peer can make this endpoint reset a stream as surely as reset
        // it itself ("MadeYouReset", CVE-2025-8671): such a stream counts
        // as cancelled too.
        self.note_cancelled(id)?;
        let before = self.send_buf.len();
        let _ = frame::encode_rst_stream(&mut self.send_buf, id, code);
        let n = self.send_buf.len() - before;
        // A server says nothing of a request the application never took.
        let seen =
            self.role == Role::Client || self.streams.get(&id).is_some_and(|s| s.request_taken);
        let known = self.close_reset(id);
        if known && seen {
            self.push_event(Event::Reset {
                stream_id: id,
                error_code: code,
                remote: false,
            });
        }
        self.note_control(n)
    }

    /// Marks a stream reset, drops its queued events and releases what the
    /// application will never read; returns whether the stream was known.
    fn close_reset(&mut self, id: StreamId) -> bool {
        self.close_reset_keeping(id, false)
    }

    /// As `close_reset`, but with `keep`, the queued events stay: a
    /// complete message received before the reset is still delivered
    /// (RFC 9113 §8.1).
    fn close_reset_keeping(&mut self, id: StreamId, keep: bool) -> bool {
        let Some(s) = self.streams.get_mut(&id) else {
            self.remember_closed(id, Closure::Local);
            return false;
        };
        s.reset = true;
        let unreleased = core::mem::take(&mut s.unreleased);
        self.release_connection(unreleased);
        if !keep {
            self.drop_events(id);
        }
        self.collect(id);
        true
    }

    /// Returns `n` octets of the connection window to the peer once enough
    /// accumulated. The window grows when the update is sent, so that the
    /// peer cannot overrun what it was told.
    fn release_connection(&mut self, n: u64) {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        self.conn_unannounced = self.conn_unannounced.saturating_add(n);
        if self.conn_unannounced >= self.config.connection_window_size / 2 {
            let inc = core::mem::take(&mut self.conn_unannounced);
            self.conn_recv_window += i64::from(inc);
            let _ = frame::encode_window_update(&mut self.send_buf, StreamId::ZERO, inc);
        }
    }

    /// Returns released octets of a stream window to the peer once enough
    /// accumulated, while the peer may still send on the stream.
    fn announce_stream(&mut self, id: StreamId) {
        let threshold = (self.config.initial_window_size / 2).max(1);
        if let Some(s) = self.streams.get_mut(&id)
            && s.recv == stream::Half::Open
            && !s.reset
            && s.unannounced >= threshold
        {
            let inc = core::mem::take(&mut s.unannounced);
            s.recv_window += i64::from(inc);
            let _ = frame::encode_window_update(&mut self.send_buf, id, inc);
        }
    }

    /// Gives back `n` octets of received data that the application
    /// consumed, so the peer can send more on `stream_id` and on the
    /// connection. More than what was delivered and not yet released is
    /// ignored.
    pub fn release_capacity(&mut self, stream_id: StreamId, n: usize) {
        if self.state == State::Closed {
            return;
        }
        let Some(s) = self.streams.get_mut(&stream_id) else {
            return;
        };
        let n = (n as u64).min(s.unreleased);
        if n == 0 {
            return;
        }
        s.unreleased -= n;
        s.unannounced = s
            .unannounced
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        self.announce_stream(stream_id);
        self.release_connection(n);
        self.collect(stream_id);
    }
}

fn event_stream(e: &Event) -> Option<StreamId> {
    match e {
        Event::Request { stream_id, .. }
        | Event::Informational { stream_id, .. }
        | Event::Response { stream_id, .. }
        | Event::Data { stream_id, .. }
        | Event::Trailers { stream_id, .. } => Some(*stream_id),
        #[cfg(feature = "priority")]
        Event::PriorityUpdate { stream_id, .. } => Some(*stream_id),
        #[cfg(feature = "alt-svc")]
        Event::AltSvc { stream_id, .. } if !stream_id.is_zero() => Some(*stream_id),
        _ => None,
    }
}
