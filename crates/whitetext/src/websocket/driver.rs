//! The task that drives one WebSocket connection over its transport.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until};
use whitetext_ws::conn::{Connection, Event, Message, Role};
use whitetext_ws::frame::CloseCode;

use super::{CLOSE_TIMEOUT, Command, Shared};
use crate::body::{Body, BodySender, Frame};
use crate::error::{Error, ErrorKind};

/// How much is read from the transport at once, which bounds the events
/// one read queues.
const READ_BUF: usize = 16 * 1024;
/// How much output may wait to be written before the task stops taking
/// commands.
const MAX_OUTPUT: usize = 64 * 1024;
/// The most put into one piece of an HTTP/2 tunnel's body.
const MAX_CHUNK: usize = 16 * 1024;

/// A transport that a connection can be handed over in.
pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> Io for T {}

/// What carries the frames.
pub(crate) enum Transport {
    /// An HTTP/1.1 connection after its 101 response, and the bytes read
    /// past the response or request.
    Io(Box<dyn Io>, Vec<u8>),
    /// The bodies of an HTTP/2 extended `CONNECT` stream: what arrives and
    /// what goes out.
    Tunnel(Body, BodySender),
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(..) => "Io",
            Self::Tunnel(..) => "Tunnel",
        })
    }
}

enum Reader {
    Io(ReadHalf<Box<dyn Io>>),
    Tunnel(Body),
}

enum Writer {
    Io(WriteHalf<Box<dyn Io>>),
    Tunnel(Option<BodySender>),
}

impl Reader {
    /// Reads into `buf`; `Ok(false)` at the end of the input.
    async fn read(&mut self, buf: &mut Vec<u8>) -> Result<bool, Error> {
        match self {
            Self::Io(io) => {
                buf.resize(READ_BUF, 0);
                let n = io.read(buf).await?;
                buf.truncate(n);
                Ok(n > 0)
            }
            Self::Tunnel(body) => match body.data().await {
                Some(data) => {
                    *buf = data?;
                    Ok(true)
                }
                None => Ok(false),
            },
        }
    }
}

impl Writer {
    /// Writes some of `data`, and how much.
    async fn write(&mut self, data: &[u8]) -> Result<usize, Error> {
        match self {
            Self::Io(io) => match io.write(data).await? {
                0 => Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                n => Ok(n),
            },
            Self::Tunnel(Some(sender)) => {
                // Copies only once there is room, so that a peer that
                // withholds flow control cannot make every wake-up copy
                // the output again.
                let permit = sender
                    .channel_sender()
                    .reserve()
                    .await
                    .map_err(|_| Error::new(ErrorKind::BodyIncomplete))?;
                let n = data.len().min(MAX_CHUNK);
                permit.send(Ok(Frame::Data(data[..n].to_vec())));
                Ok(n)
            }
            Self::Tunnel(None) => Err(ErrorKind::ConnectionClosed.into()),
        }
    }

    async fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::Io(io) => Ok(io.flush().await?),
            Self::Tunnel(_) => Ok(()),
        }
    }

    /// Closes this end's direction: the TCP write side, or the stream's
    /// with `END_STREAM`.
    async fn shutdown(&mut self) {
        match self {
            Self::Io(io) => {
                let _ = io.shutdown().await;
            }
            Self::Tunnel(sender) => {
                if let Some(sender) = sender.take() {
                    sender.finish();
                }
            }
        }
    }
}

struct Driver {
    conn: Connection,
    reader: Reader,
    writer: Writer,
    read_buf: Vec<u8>,
    commands: Option<mpsc::Receiver<Command>>,
    events: mpsc::Sender<Result<Event, Error>>,
    /// An event waiting for room in `events`.
    pending: Option<Result<Event, Error>>,
    /// The error that ends the connection, delivered after the events
    /// before it.
    failure: Option<Error>,
    /// Whether the transport's input ended.
    eof: bool,
    /// Shared with the senders.
    shared: Arc<Shared>,
    /// Ends when every [`Sender`](super::Sender) is gone.
    senders: oneshot::Receiver<()>,
    senders_gone: bool,
    /// Written output that the transport may still hold.
    unflushed: bool,
    /// When a closing connection gives up on the peer.
    deadline: Option<Instant>,
}

enum Woke {
    Written(Result<usize, Error>),
    Flushed(Result<(), Error>),
    SendersGone,
    CloseRequested,
    Read(Result<bool, Error>),
    Room(bool),
    Command(Option<Command>),
    Abandoned,
    Deadline,
}

/// Runs the connection until it closes, then delivers the events left.
pub(crate) async fn run(
    conn: Connection,
    transport: Transport,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Result<Event, Error>>,
    shared: Arc<Shared>,
    senders: oneshot::Receiver<()>,
) {
    let (reader, writer, input) = match transport {
        Transport::Io(io, input) => {
            let (read, write) = tokio::io::split(io);
            (Reader::Io(read), Writer::Io(write), input)
        }
        Transport::Tunnel(rx, tx) => (Reader::Tunnel(rx), Writer::Tunnel(Some(tx)), Vec::new()),
    };
    let mut driver = Driver {
        conn,
        reader,
        writer,
        read_buf: Vec::new(),
        commands: Some(commands),
        events,
        pending: None,
        failure: None,
        eof: false,
        shared,
        senders,
        senders_gone: false,
        unflushed: false,
        deadline: None,
    };
    if !input.is_empty() {
        driver.receive(&input);
    }
    let linger = driver.drive().await;
    driver.shared.closing.store(true, Ordering::Release);
    let Driver {
        conn,
        reader,
        writer,
        events,
        pending,
        failure,
        eof,
        commands,
        ..
    } = driver;
    // Senders waiting for room fail now.
    drop(commands);
    let role = conn.role();
    let clean = conn.is_closed() && failure.is_none();
    let close = async {
        if linger {
            close_transport(reader, writer, role, clean, eof).await;
        }
    };
    tokio::join!(close, drain(conn, events, pending, failure));
}

impl Driver {
    /// Runs the connection until it is done: `true` when the transport
    /// is to be closed gracefully, `false` when it is to be dropped.
    async fn drive(&mut self) -> bool {
        loop {
            self.deliver();
            self.take_close();
            if self.conn.close_sent() || self.failure.is_some() || self.eof {
                self.shared.closing.store(true, Ordering::Release);
                if self.deadline.is_none() {
                    self.deadline = Some(Instant::now() + CLOSE_TIMEOUT);
                }
            }
            let abandoned = self.senders_gone && self.events.is_closed();
            if abandoned && self.deadline.is_none() {
                // Nobody holds the connection: it has this long to send
                // what was queued and close, even if the peer does not
                // read.
                self.deadline = Some(Instant::now() + CLOSE_TIMEOUT);
            }
            if self.commands.is_none()
                && self.events.is_closed()
                && !self.conn.close_sent()
                && self.failure.is_none()
                && !self.eof
            {
                // Nobody holds the connection any more.
                let _ = self.conn.close(Some((CloseCode::NORMAL, "")));
                continue;
            }
            let done = self.conn.is_closed() || self.failure.is_some() || self.eof;
            if done && self.conn.pending_transmit().is_empty() && !self.unflushed {
                return true;
            }
            if self.wait().await.is_err() {
                return false;
            }
        }
    }

    /// Feeds input to the connection.
    fn receive(&mut self, input: &[u8]) {
        if let Err(error) = self.conn.recv(input) {
            self.failure.get_or_insert(error.into());
        }
    }

    /// Hands events to the application while there is room, then the
    /// failure; drops them once it stopped listening.
    fn deliver(&mut self) {
        loop {
            let item = match self.pending.take() {
                Some(item) => item,
                None => match self.conn.poll_event() {
                    Some(event) => Ok(event),
                    None => return,
                },
            };
            match self.events.try_send(item) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                Err(mpsc::error::TrySendError::Full(item)) => {
                    self.pending = Some(item);
                    return;
                }
            }
        }
    }

    /// Waits for the next thing to do and does it; `Err` when the
    /// connection must end at once.
    async fn wait(&mut self) -> Result<(), ()> {
        let reading = !self.eof
            && !self.conn.close_received()
            && self.failure.is_none()
            && self.pending.is_none();
        let has_pending = self.pending.is_some();
        let open = !self.conn.close_sent() && self.failure.is_none() && !self.eof;
        let output = self.conn.pending_transmit();
        let writing = !output.is_empty();
        let taking = self.commands.is_some() && open && output.len() < MAX_OUTPUT;
        let watching = !self.events.is_closed();
        let flushing = self.unflushed && !writing;
        let senders_alive = !self.senders_gone;
        let deadline = self.deadline;
        let woke = {
            let Self {
                reader,
                writer,
                read_buf,
                commands,
                events,
                senders,
                shared,
                ..
            } = self;
            tokio::select! {
                woke = async {
                    if writing {
                        Woke::Written(writer.write(output).await)
                    } else {
                        Woke::Flushed(writer.flush().await)
                    }
                }, if writing || flushing => woke,
                read = reader.read(read_buf), if reading => Woke::Read(read),
                room = events.reserve(), if has_pending => Woke::Room(room.is_ok()),
                command = async {
                    match commands {
                        Some(commands) => commands.recv().await,
                        None => None,
                    }
                }, if taking => Woke::Command(command),
                () = events.closed(), if watching && !has_pending => Woke::Abandoned,
                _ = senders, if senders_alive => Woke::SendersGone,
                () = shared.close_requested.notified(), if open => Woke::CloseRequested,
                () = async {
                    match deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if deadline.is_some() => Woke::Deadline,
                // Unreachable: a connection that cannot read is closing,
                // with a deadline, or waits for the application.
                else => Woke::Deadline,
            }
        };
        match woke {
            Woke::Written(Ok(n)) => {
                self.conn.consume_transmit(n);
                self.unflushed = true;
            }
            Woke::Flushed(Ok(())) => self.unflushed = false,
            Woke::SendersGone => self.senders_gone = true,
            // Taken at the top of the loop.
            Woke::CloseRequested => {}
            Woke::Read(Ok(true)) => {
                let input = std::mem::take(&mut self.read_buf);
                self.receive(&input);
                self.read_buf = input;
            }
            Woke::Read(Ok(false)) => {
                self.eof = true;
                if !self.conn.close_received() {
                    // No closing handshake: status 1006 (§7.1.5).
                    self.failure
                        .get_or_insert(ErrorKind::ConnectionClosed.into());
                }
            }
            Woke::Written(Err(error)) | Woke::Flushed(Err(error)) | Woke::Read(Err(error)) => {
                return self.abort(error);
            }
            Woke::Room(true) => self.deliver(),
            Woke::Room(false) => self.pending = None,
            Woke::Command(Some(command)) => self.command(command),
            Woke::Command(None) => self.commands = None,
            Woke::Abandoned => self.pending = None,
            Woke::Deadline => return self.abort(ErrorKind::Timeout.into()),
        }
        Ok(())
    }

    /// Starts the close the application asked for, after the commands
    /// queued before it, which are taken whatever the output holds.
    fn take_close(&mut self) {
        let close = self
            .shared
            .close
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(status) = close else {
            return;
        };
        // Senders still waiting for room fail rather than queue behind
        // the close; what is queued is still taken.
        if let Some(commands) = &mut self.commands {
            commands.close();
        }
        while let Some(command) = self.commands.as_mut().and_then(|c| c.try_recv().ok()) {
            self.command(command);
        }
        let status = status
            .as_ref()
            .map(|(code, reason)| (*code, reason.as_str()));
        // Fails only once a close frame went out or the connection
        // failed, which ends it anyway.
        let _ = self.conn.close(status);
        self.deadline.get_or_insert(Instant::now() + CLOSE_TIMEOUT);
    }

    fn command(&mut self, command: Command) {
        // Sending fails only once a close frame went out or the
        // connection failed; the senders were told then.
        let _ = match command {
            Command::Message(Message::Text(text)) => self.conn.send_text(&text),
            Command::Message(Message::Binary(data)) => self.conn.send_binary(&data),
            Command::Ping(data) => self.conn.send_ping(&data),
        };
    }

    /// Ends the connection at once with `error`, unless the closing
    /// handshake was complete.
    fn abort(&mut self, error: Error) -> Result<(), ()> {
        if !self.conn.is_closed() {
            self.failure.get_or_insert(error);
        }
        Err(())
    }
}

/// Closes the transport once the output is written: after the closing
/// handshake the server first, and the client once the server did, or
/// after [`CLOSE_TIMEOUT`] (§7.1.1). Otherwise this end closes its
/// direction, and then reads until the peer closes its own or the time
/// is up, so that what the peer still sends does not reset the
/// connection and destroy the close frame in flight.
async fn close_transport(
    mut reader: Reader,
    mut writer: Writer,
    role: Role,
    clean: bool,
    eof: bool,
) {
    let deadline = Instant::now() + CLOSE_TIMEOUT;
    let mut buf = Vec::new();
    let mut eof = eof;
    if clean && role == Role::Client {
        while !eof {
            match tokio::time::timeout_at(deadline, reader.read(&mut buf)).await {
                Ok(Ok(true)) => {}
                _ => eof = true,
            }
        }
    }
    let _ = tokio::time::timeout_at(deadline, writer.shutdown()).await;
    while !eof {
        match tokio::time::timeout_at(deadline, reader.read(&mut buf)).await {
            Ok(Ok(true)) => {}
            _ => eof = true,
        }
    }
}

/// Delivers the events left and the failure, waiting for the
/// application, which can no longer hold up the peer.
async fn drain(
    mut conn: Connection,
    events: mpsc::Sender<Result<Event, Error>>,
    mut pending: Option<Result<Event, Error>>,
    mut failure: Option<Error>,
) {
    loop {
        let item = match pending.take() {
            Some(item) => item,
            None => match conn.poll_event() {
                Some(event) => Ok(event),
                None => match failure.take() {
                    Some(error) => Err(error),
                    None => return,
                },
            },
        };
        if events.send(item).await.is_err() {
            return;
        }
    }
}
