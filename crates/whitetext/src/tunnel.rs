//! The transports of protocols that take over an exchange: a connection
//! after an HTTP/1.1 `Upgrade`, or the bodies of an HTTP/2 extended
//! `CONNECT` stream (RFC 8441). WebSocket connections and Capsule Protocol
//! tunnels run over them.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::oneshot;

use crate::body::{Body, BodySender, Frame};
use crate::error::{Error, ErrorKind};

/// How much is read from the transport at once, which bounds the events
/// one read queues.
const READ_BUF: usize = 16 * 1024;
/// The most put into one piece of an HTTP/2 tunnel's body.
const MAX_CHUNK: usize = 16 * 1024;

/// A transport that a connection can be handed over in.
pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> Io for T {}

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
            Self::Io(io, input) => {
                let (read, write) = tokio::io::split(io);
                (Reader::Io(read), Writer::Io(write), input)
            }
            Self::Tunnel(rx, tx) => (Reader::Tunnel(rx), Writer::Tunnel(Some(tx)), Vec::new()),
        }
    }
}

/// The reading half of a [`Transport`].
pub(crate) enum Reader {
    Io(ReadHalf<Box<dyn Io>>),
    Tunnel(Body),
}

/// The writing half of a [`Transport`].
pub(crate) enum Writer {
    Io(WriteHalf<Box<dyn Io>>),
    Tunnel(Option<BodySender>),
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
            Self::Tunnel(_) => Ok(()),
        }
    }

    /// Closes this end's direction: the TCP write side, or the stream's
    /// with `END_STREAM`.
    pub(crate) async fn shutdown(&mut self) {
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
