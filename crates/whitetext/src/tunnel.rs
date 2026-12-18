//! The transports of protocols that take over an exchange: a connection
//! after an HTTP/1.1 `Upgrade`, or the bodies of an HTTP/2 extended
//! `CONNECT` stream (RFC 8441). WebSocket connections and Capsule Protocol
//! tunnels run over them.

use std::any::Any;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::oneshot;

use crate::body::{Body, BodySender, Frame};
use crate::error::{Error, ErrorKind};

/// How much is read from the transport at once, which bounds the events
/// one read queues.
const READ_BUF: usize = 16 * 1024;
/// The most put into one piece of an HTTP/2 tunnel's body.
const MAX_CHUNK: usize = 16 * 1024;

/// A transport that a connection can be handed over in.
pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {
    /// The TCP connection the transport is, or the transport when it is
    /// another.
    fn into_tcp(self: Box<Self>) -> Result<TcpStream, Box<dyn Io>>;
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Io for T {
    fn into_tcp(self: Box<Self>) -> Result<TcpStream, Box<dyn Io>> {
        let mut slot = Some(*self);
        let tcp = (&mut slot as &mut dyn Any)
            .downcast_mut::<Option<TcpStream>>()
            .and_then(Option::take);
        match (tcp, slot) {
            (Some(tcp), _) => Ok(tcp),
            (None, Some(io)) => Err(Box::new(io)),
            // Only taking the TCP connection empties the slot.
            (None, None) => Err(Box::new(tokio::io::join(
                tokio::io::empty(),
                tokio::io::sink(),
            ))),
        }
    }
}

/// Takes over a server connection after a 101 response: the transport and
/// the bytes read past the request.
pub(crate) type Claim = oneshot::Sender<(Box<dyn Io>, Vec<u8>)>;

/// What carries the new protocol.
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

impl Transport {
    /// The reading and the writing half, and the input already received.
    pub(crate) fn split(self) -> (Reader, Writer, Vec<u8>) {
        match self {
            // A TCP connection is split so that the writing half can still
            // reach the socket, to reset it when the tunnel is aborted.
            Self::Io(io, input) => match io.into_tcp() {
                Ok(tcp) => {
                    let (read, write) = tcp.into_split();
                    (Reader::Tcp(read), Writer::Tcp(Some(write)), input)
                }
                Err(io) => {
                    let (read, write) = tokio::io::split(io);
                    (Reader::Io(read), Writer::Io(write), input)
                }
            },
            Self::Tunnel(rx, tx) => (Reader::Tunnel(rx), Writer::Tunnel(Some(tx)), Vec::new()),
        }
    }
}

/// The reading half of a [`Transport`].
pub(crate) enum Reader {
    Io(ReadHalf<Box<dyn Io>>),
    Tcp(OwnedReadHalf),
    Tunnel(Body),
}

/// The writing half of a [`Transport`].
pub(crate) enum Writer {
    Io(WriteHalf<Box<dyn Io>>),
    /// `None` once aborted. Dropping it does not shut the TCP write side,
    /// so that dropping a writer alone ends nothing, as with `Io`.
    Tcp(Option<OwnedWriteHalf>),
    Tunnel(Option<BodySender>),
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let Self::Tcp(write) = self
            && let Some(write) = write.take()
        {
            write.forget();
        }
    }
}

impl Reader {
    /// Reads into `buf`; `Ok(false)` at the end of the input.
    pub(crate) async fn read(&mut self, buf: &mut Vec<u8>) -> Result<bool, Error> {
        match self {
            Self::Io(io) => {
                buf.resize(READ_BUF, 0);
                let n = io.read(buf).await?;
                buf.truncate(n);
                Ok(n > 0)
            }
            Self::Tcp(io) => {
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
    pub(crate) async fn write(&mut self, data: &[u8]) -> Result<usize, Error> {
        match self {
            Self::Io(io) => match io.write(data).await? {
                0 => Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                n => Ok(n),
            },
            Self::Tcp(Some(io)) => match io.write(data).await? {
                0 => Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                n => Ok(n),
            },
            Self::Tcp(None) => Err(ErrorKind::ConnectionClosed.into()),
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

    /// Writes all of `data`.
    #[cfg_attr(not(feature = "capsule"), allow(dead_code))]
    pub(crate) async fn write_all(&mut self, mut data: &[u8]) -> Result<(), Error> {
        while !data.is_empty() {
            let n = self.write(data).await?;
            data = &data[n..];
        }
        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::Io(io) => Ok(io.flush().await?),
            Self::Tcp(Some(io)) => Ok(io.flush().await?),
            Self::Tcp(None) | Self::Tunnel(_) => Ok(()),
        }
    }

    /// Closes this end's direction: the TCP write side, or the stream's
    /// with `END_STREAM`.
    pub(crate) async fn shutdown(&mut self) {
        match self {
            Self::Io(io) => {
                let _ = io.shutdown().await;
            }
            Self::Tcp(io) => {
                if let Some(io) = io {
                    let _ = io.shutdown().await;
                }
            }
            Self::Tunnel(sender) => {
                if let Some(sender) = sender.take() {
                    sender.finish();
                }
            }
        }
    }

    /// Ends this end's direction abruptly, without waiting: resets a TCP
    /// connection (once the reading half is dropped too, the socket closes
    /// with a TCP RST), or resets an HTTP/2 stream with `CONNECT_ERROR`
    /// (RFC 9113 §8.5). Another transport is left to close when dropped.
    #[cfg_attr(not(feature = "connect-tcp"), allow(dead_code))]
    pub(crate) fn abort(&mut self) {
        match self {
            Self::Io(_) => {}
            Self::Tcp(io) => {
                if let Some(io) = io.take() {
                    let _ = io.as_ref().set_zero_linger();
                    io.forget();
                }
            }
            Self::Tunnel(sender) => {
                if let Some(sender) = sender.take() {
                    #[cfg(feature = "h2")]
                    sender.fail(crate::http2::reset_error(
                        whitetext_h2::frame::ErrorCode::CONNECT_ERROR,
                    ));
                    #[cfg(not(feature = "h2"))]
                    drop(sender);
                }
            }
        }
    }
}
