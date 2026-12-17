//! Pieces shared by the HTTP/2 drivers of the client and the server: the
//! transport, bodies received on a stream, and bodies sent on one.
//!
//! A driver runs one connection in one task. It polls the transport, the
//! streams' bodies and handlers together, then moves what became ready
//! through the sans-I/O `whitetext_h2::Connection`.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use whitetext_core::HeaderMap;
use whitetext_h2::Connection;
use whitetext_h2::frame::StreamId;

use crate::body::{Body, BodySender, Frame};
use crate::error::{Error, ErrorKind};

/// Frames buffered between a stream and its body.
pub(crate) const BODY_CHANNEL: usize = 4;
const READ_BUF: usize = 16 * 1024;
/// Body data moves into the connection only while less than this waits to
/// be written, so a peer that stops reading holds back bodies, not memory.
pub(crate) const WRITE_HIGH_WATER: usize = 64 * 1024;
/// Input is read only while less than this waits to be written.
const READ_HIGH_WATER: usize = 4 * WRITE_HIGH_WATER;
/// How long a closing connection may take to send what is left, such as
/// `GOAWAY`, to a peer that does not read.
const CLOSE_LINGER: Duration = Duration::from_secs(5);
/// How long, and for how many bytes, a closed connection still reads what
/// the peer sends.
const DRAIN: Duration = Duration::from_secs(1);
const DRAIN_BYTES: usize = 1 << 20;

type Item = Result<Frame, Error>;
type Room = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<Item>, mpsc::error::SendError<()>>> + Send>,
>;

/// The transport of a connection.
pub(crate) struct Transport<T> {
    io: T,
    buf: Vec<u8>,
    /// Whether the peer may still send: no end of input yet.
    read_open: bool,
    needs_flush: bool,
    /// Whether writing failed: the output is dropped from then on, and
    /// what the peer sent before it closed is still read.
    write_failed: bool,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Transport<T> {
    pub(crate) fn new(io: T) -> Self {
        Self {
            io,
            buf: vec![0; READ_BUF],
            read_open: true,
            needs_flush: false,
            write_failed: false,
        }
    }

    /// Whether the peer ended its input.
    pub(crate) fn is_read_closed(&self) -> bool {
        !self.read_open
    }

    /// Writes what the connection has for the peer and reads what the
    /// peer sent into the connection, as far as the transport allows
    /// without waiting. `Ready` when anything moved; errors of the peer's
    /// input are the connection's (see `Connection::error`).
    pub(crate) fn poll(
        &mut self,
        conn: &mut Connection,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        let mut progress = false;
        while conn.wants_transmit() {
            if self.write_failed {
                conn.consume_transmit(conn.pending_transmit().len());
                break;
            }
            match Pin::new(&mut self.io).poll_write(cx, conn.pending_transmit()) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    conn.consume_transmit(n);
                    self.needs_flush = true;
                }
                // The peer is gone, but what it sent before may still
                // complete responses: reading goes on until its end.
                Poll::Ready(_) => {
                    self.write_failed = true;
                    self.needs_flush = false;
                }
                Poll::Pending => break,
            }
            progress = true;
        }
        if self.needs_flush && !conn.wants_transmit() {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.needs_flush = false,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => {}
            }
        }
        // A peer that does not read its answers is not read either, so it
        // cannot make the output grow without bound.
        if self.read_open && conn.pending_transmit().len() < READ_HIGH_WATER {
            let mut buf = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut self.io).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len();
                    if n == 0 {
                        self.read_open = false;
                    } else {
                        // A connection error is queued as GOAWAY and kept.
                        let _ = conn.recv(&self.buf[..n]);
                    }
                    progress = true;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => {}
            }
        }
        if progress {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    /// Writes what is left for the peer, for at most a few seconds, then
    /// shuts the transport down. With `drain` (a server), it then reads
    /// what the peer still sends, briefly.
    pub(crate) async fn close(&mut self, conn: &mut Connection, drain: bool) -> Result<(), Error> {
        use tokio::io::AsyncWriteExt;
        let io = &mut self.io;
        let failed = self.write_failed;
        let send = async {
            while conn.wants_transmit() && !failed {
                let n = io.write(conn.pending_transmit()).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                conn.consume_transmit(n);
            }
            io.flush().await
        };
        let sent = tokio::time::timeout(CLOSE_LINGER, send).await;
        let _ = self.io.shutdown().await;
        // Read what the peer still sends (requests that crossed our
        // `GOAWAY`) until it closes too, briefly: closing with unread input
        // resets the connection, and the peer could lose the `GOAWAY`
        // before it reads it (RFC 9113 §6.8).
        let read_rest = async {
            use tokio::io::AsyncReadExt;
            let mut buf = [0; 8192];
            let mut total = 0;
            while total < DRAIN_BYTES {
                match self.io.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => total += n,
                }
            }
        };
        if drain && matches!(sent, Ok(Ok(()))) && self.read_open {
            let _ = tokio::time::timeout(DRAIN, read_rest).await;
        }
        match sent {
            Ok(result) => Ok(result?),
            Err(_) => Err(Error::new(ErrorKind::Timeout)),
        }
    }
}

enum Piece {
    Data(Vec<u8>),
    End(HeaderMap),
}

/// A body received on a stream, on its way to its reader. Data is released
/// to the peer's flow control once it is in the body's channel, so the
/// peer sends only as fast as the body is read.
pub(crate) struct Inbox {
    /// The body's channel, until the body ends or its reader drops it.
    sender: Option<BodySender>,
    queue: VecDeque<Piece>,
    /// Waits for room in the channel.
    room: Option<Room>,
    /// Whether the end of the body arrived.
    ended: bool,
    /// Waits for the reader to drop the body, while nothing else would
    /// tell. It holds a clone of the channel, so it is dropped before the
    /// body is finished.
    watch: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Inbox {
    pub(crate) fn new(sender: BodySender) -> Self {
        Self {
            sender: Some(sender),
            queue: VecDeque::new(),
            room: None,
            ended: false,
            watch: None,
        }
    }

    /// Queues received data, which ends the body with `end`.
    pub(crate) fn push(&mut self, data: Vec<u8>, end: bool) {
        // Data waiting for the reader joins the piece before it, so that
        // tiny frames cost memory in proportion to their bytes, which the
        // flow-control window bounds, and not to their number.
        if let Some(Piece::Data(last)) = self.queue.back_mut() {
            last.extend_from_slice(&data);
        } else if !data.is_empty() {
            self.queue.push_back(Piece::Data(data));
        }
        if end {
            self.push_end(HeaderMap::new());
        }
    }

    /// Queues the end of the body, with its trailers.
    pub(crate) fn push_end(&mut self, trailers: HeaderMap) {
        self.ended = true;
        self.watch = None;
        self.queue.push_back(Piece::End(trailers));
    }

    /// Whether nothing is left to deliver: the whole body reached its
    /// reader, or the reader dropped it and what came was released.
    pub(crate) fn is_done(&self) -> bool {
        self.sender.is_none() && self.room.is_none() && self.queue.is_empty()
    }

    /// Whether the end of the body arrived from the peer.
    pub(crate) fn has_ended(&self) -> bool {
        self.ended
    }

    /// Whether the reader dropped the body before its end.
    pub(crate) fn is_abandoned(&self) -> bool {
        !self.ended && self.sender.as_ref().is_none_or(BodySender::is_closed)
    }

    /// Moves queued pieces into the body's channel while it has room;
    /// whether anything moved.
    pub(crate) fn deliver(&mut self, conn: &mut Connection, id: StreamId) -> bool {
        let mut moved = false;
        if !self.queue.is_empty() {
            self.watch = None;
        }
        while self.room.is_none() && !self.queue.is_empty() {
            let Some(sender) = &self.sender else {
                // No reader: the data is released and dropped.
                if let Some(Piece::Data(data)) = self.queue.pop_front() {
                    conn.release_capacity(id, data.len());
                }
                moved = true;
                continue;
            };
            // A clone of the channel, dropped at the end of the turn.
            let tx = sender.channel_sender().clone();
            match tx.try_reserve() {
                Ok(permit) => {
                    let (item, released, end) = self.take();
                    if let Some(item) = item {
                        permit.send(item);
                    }
                    if let Some(n) = released {
                        conn.release_capacity(id, n);
                    }
                    if end && let Some(sender) = self.sender.take() {
                        sender.finish();
                    }
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    self.room = Some(Box::pin(tx.clone().reserve_owned()));
                }
                Err(mpsc::error::TrySendError::Closed(())) => self.sender = None,
            }
            moved = true;
        }
        moved
    }

    /// Polls for room in the body's channel and moves the next piece when
    /// there is; whether anything changed.
    pub(crate) fn poll_room(
        &mut self,
        conn: &mut Connection,
        id: StreamId,
        cx: &mut Context<'_>,
    ) -> bool {
        let Some(room) = &mut self.room else {
            return false;
        };
        let Poll::Ready(permit) = room.as_mut().poll(cx) else {
            return false;
        };
        self.room = None;
        match permit {
            Ok(permit) => {
                let (item, released, end) = self.take();
                if let Some(item) = item {
                    permit.send(item);
                }
                if let Some(n) = released {
                    conn.release_capacity(id, n);
                }
                if end && let Some(sender) = self.sender.take() {
                    sender.finish();
                }
            }
            Err(_) => self.sender = None,
        }
        true
    }

    /// The next piece as a body item, the data it releases, and whether it
    /// ends the body.
    fn take(&mut self) -> (Option<Item>, Option<usize>, bool) {
        match self.queue.pop_front() {
            Some(Piece::Data(data)) => {
                let n = data.len();
                (Some(Ok(Frame::Data(data))), Some(n), false)
            }
            Some(Piece::End(trailers)) if trailers.is_empty() => (None, None, true),
            Some(Piece::End(trailers)) => (Some(Ok(Frame::Trailers(trailers))), None, true),
            None => (None, None, false),
        }
    }

    /// Polls for the reader dropping the body before its end, when nothing
    /// waits to be delivered; whether it did.
    pub(crate) fn poll_abandoned(&mut self, cx: &mut Context<'_>) -> bool {
        if self.ended || self.room.is_some() || !self.queue.is_empty() {
            self.watch = None;
            return false;
        }
        let Some(sender) = &self.sender else {
            self.watch = None;
            return false;
        };
        let watch = self.watch.get_or_insert_with(|| {
            let tx = sender.channel_sender().clone();
            Box::pin(async move { tx.closed().await })
        });
        if watch.as_mut().poll(cx).is_pending() {
            return false;
        }
        self.watch = None;
        self.sender = None;
        true
    }

    /// Ends the body with `error`, unless it already ended.
    pub(crate) fn fail(&mut self, error: Error) {
        self.queue.clear();
        self.room = None;
        self.watch = None;
        if let Some(sender) = self.sender.take() {
            sender.fail(error);
        }
    }
}

/// What a sent body has in hand for the connection.
enum Held {
    Data(Vec<u8>, usize),
    Trailers(HeaderMap),
    End,
}

/// A body being sent on a stream: its frames come through a channel fed
/// by [`forward`], and move into the connection as flow control allows.
pub(crate) struct Outbox {
    rx: mpsc::Receiver<Item>,
    held: Option<Held>,
    done: bool,
}

/// How far an [`Outbox`] got.
pub(crate) enum Pushed {
    /// Nothing could move.
    Nothing,
    /// Something moved.
    Some,
    /// The body was sent completely.
    Done,
}

impl Outbox {
    /// A body fed through `rx`.
    pub(crate) fn new(rx: mpsc::Receiver<Item>) -> Self {
        Self {
            rx,
            held: None,
            done: false,
        }
    }

    /// Polls for the next frame when none is in hand; whether one came.
    /// An error of the body is returned.
    pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        if self.done || self.held.is_some() {
            return Ok(false);
        }
        let held = match self.rx.poll_recv(cx) {
            Poll::Pending => return Ok(false),
            Poll::Ready(Some(Ok(Frame::Data(data)))) => Held::Data(data, 0),
            Poll::Ready(Some(Ok(Frame::Trailers(trailers)))) => Held::Trailers(trailers),
            Poll::Ready(Some(Err(error))) => return Err(error),
            Poll::Ready(None) => Held::End,
        };
        self.held = Some(held);
        Ok(true)
    }

    /// Whether a frame is in hand, waiting for the connection.
    #[cfg(feature = "priority")]
    pub(crate) fn has_data(&self) -> bool {
        self.held.is_some()
    }

    /// Moves what is in hand into the connection, as flow control and the
    /// output buffer allow.
    pub(crate) fn push(&mut self, conn: &mut Connection, id: StreamId) -> Result<Pushed, Error> {
        if conn.pending_transmit().len() >= WRITE_HIGH_WATER {
            return Ok(Pushed::Nothing);
        }
        let Some(held) = self.held.take() else {
            return Ok(Pushed::Nothing);
        };
        match held {
            Held::Data(data, offset) => {
                let n = conn.send_data(id, &data[offset..], false)?;
                if offset + n < data.len() {
                    self.held = Some(Held::Data(data, offset + n));
                }
                Ok(if n == 0 {
                    Pushed::Nothing
                } else {
                    Pushed::Some
                })
            }
            Held::Trailers(trailers) => {
                conn.send_trailers(id, &trailers)?;
                self.done = true;
                Ok(Pushed::Done)
            }
            Held::End => {
                conn.send_data(id, &[], true)?;
                self.done = true;
                Ok(Pushed::Done)
            }
        }
    }
}

/// The channel of an [`Outbox`].
pub(crate) fn outbox() -> (mpsc::Sender<Item>, Outbox) {
    let (tx, rx) = mpsc::channel(1);
    (tx, Outbox::new(rx))
}

/// Feeds `body` into an outbox's channel until it ends; the channel then
/// closes, which ends the stream. An error of the body is passed on.
pub(crate) async fn forward(mut body: Body, tx: mpsc::Sender<Item>) {
    while let Some(item) = body.frame().await {
        let last = !matches!(item, Ok(Frame::Data(_)));
        if tx.send(item).await.is_err() || last {
            return;
        }
    }
}

/// The error for a stream reset with `code`.
pub(crate) fn reset_error(code: whitetext_h2::frame::ErrorCode) -> Error {
    Error::new(ErrorKind::Http2Stream(code))
}

/// The code to reset a stream with when its outgoing body failed with
/// `error`: `CONNECT_ERROR` when this side aborted a CONNECT-TCP tunnel
/// ([`ErrorKind::TunnelAborted`]), such as after its TCP connection was
/// reset (RFC 9113 §8.5, draft-ietf-httpbis-connect-tcp-18 §3.5), and
/// `default` for any other failure, including a reset with
/// `CONNECT_ERROR` that came from a peer, so that its code does not cross
/// hops.
pub(crate) fn reset_code(
    error: &Error,
    default: whitetext_h2::frame::ErrorCode,
) -> whitetext_h2::frame::ErrorCode {
    use whitetext_h2::frame::ErrorCode;
    match error.kind() {
        #[cfg(feature = "connect-tcp")]
        ErrorKind::TunnelAborted => ErrorCode::CONNECT_ERROR,
        _ => default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_frames_are_queued_as_one_piece() {
        let (sender, _body) = Body::channel_with_length(1, None);
        let mut inbox = Inbox::new(sender);
        for _ in 0..1000 {
            inbox.push(vec![1], false);
        }
        inbox.push(Vec::new(), true);
        assert_eq!(inbox.queue.len(), 2);
        assert!(matches!(&inbox.queue[0], Piece::Data(d) if d.len() == 1000));
    }
}
