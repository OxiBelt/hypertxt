//! The state of one stream (RFC 9113 §5.1) and its flow-control windows
//! (§5.2, §6.9).

/// Where a stream stands in one direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Half {
    /// No field section yet: the stream has not started in this
    /// direction.
    Idle,
    /// Headers were sent or received and the direction is open.
    Open,
    /// `END_STREAM` was sent or received.
    Closed,
}

/// One stream.
#[derive(Debug)]
pub(super) struct Stream {
    /// What we receive.
    pub(super) recv: Half,
    /// What we send.
    pub(super) send: Half,
    /// Whether the stream was reset, by either side. A reset stream is
    /// closed in both directions.
    pub(super) reset: bool,
    /// Whether the peer reset it.
    pub(super) reset_by_peer: bool,
    /// Our send window, which can go negative when the peer lowers
    /// `SETTINGS_INITIAL_WINDOW_SIZE` (RFC 9113 §6.9.2).
    pub(super) send_window: i64,
    /// What the peer may still send, as the peer counts it.
    pub(super) recv_window: i64,
    /// Data delivered to the application and not yet released by it.
    pub(super) unreleased: u64,
    /// Data released by the application and not yet announced with a
    /// `WINDOW_UPDATE`.
    pub(super) unannounced: u32,
    /// The `content-length` of the message being received, if any.
    pub(super) expected_len: Option<u64>,
    /// The data received so far.
    pub(super) received_len: u64,
    /// On a client stream, whether the response has no content whatever
    /// its `content-length` says: the request was `HEAD`, or the status
    /// is 204 or 304.
    pub(super) no_content: bool,
    /// What may still be sent on the stream as its `content-length`
    /// declares, if it does (RFC 9113 §8.1.1).
    pub(super) send_remaining: Option<u64>,
    /// On a server stream, whether the request was `HEAD`, so that the
    /// response has no content.
    pub(super) head_request: bool,
    /// On a server stream, whether the application took the request.
    pub(super) request_taken: bool,
    /// Whether this endpoint answered or refused the stream by itself
    /// (431), so that it does not count as completed work.
    pub(super) refused: bool,
    /// On a client stream, whether a final (non-1xx) response arrived.
    pub(super) final_response: bool,
    /// Whether the stream carries a `CONNECT` request, plain or extended,
    /// whose data after a 2xx response is the tunnel's.
    pub(super) connect: bool,
    /// Whether a 2xx response to `CONNECT` was sent or received: from
    /// then on the stream carries the tunnel's data only.
    pub(super) tunnel: bool,
    /// On a server stream, the priority of the response (RFC 9218).
    #[cfg(feature = "priority")]
    pub(super) priority: whitetext_core::priority::Priority,
    /// Whether an `Event::PriorityUpdate` of the stream is queued.
    #[cfg(feature = "priority")]
    pub(super) priority_queued: bool,
}

impl Stream {
    pub(super) fn new(send_window: u32, recv_window: u32) -> Self {
        Self {
            recv: Half::Idle,
            send: Half::Idle,
            reset: false,
            reset_by_peer: false,
            send_window: i64::from(send_window),
            recv_window: i64::from(recv_window),
            unreleased: 0,
            unannounced: 0,
            expected_len: None,
            received_len: 0,
            no_content: false,
            send_remaining: None,
            head_request: false,
            request_taken: false,
            refused: false,
            final_response: false,
            connect: false,
            tunnel: false,
            #[cfg(feature = "priority")]
            priority: whitetext_core::priority::Priority::DEFAULT,
            #[cfg(feature = "priority")]
            priority_queued: false,
        }
    }

    /// Whether both directions are closed: the stream no longer counts
    /// towards the concurrency limits (RFC 9113 §5.1.2).
    pub(super) fn is_closed(&self) -> bool {
        self.reset || (self.recv == Half::Closed && self.send == Half::Closed)
    }

    /// Whether the stream can be forgotten: closed, with every delivered
    /// octet released.
    pub(super) fn is_done(&self) -> bool {
        self.is_closed() && self.unreleased == 0
    }
}
