//! Errors of the high-level API.

use std::fmt;
use std::io;

/// An error of the high-level client or server.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
}

/// What went wrong.
#[derive(Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The transport failed.
    Io(io::Error),
    /// The HTTP/1.1 layer refused the peer's input or the caller's
    /// message.
    #[cfg(feature = "h1")]
    Http1(hypertxt_h1::Error),
    /// The HTTP/2 connection failed: the peer broke the protocol, or ended
    /// the connection with an error.
    #[cfg(feature = "h2")]
    Http2(hypertxt_h2::ConnectionError),
    /// The HTTP/2 stream of the exchange was reset with this error code,
    /// by the peer or because it broke the protocol on the stream. A
    /// request refused with `REFUSED_STREAM` was not processed.
    #[cfg(feature = "h2")]
    Http2Stream(hypertxt_h2::frame::ErrorCode),
    /// The HTTP/2 layer refused to send the caller's message.
    #[cfg(feature = "h2")]
    Http2Send(hypertxt_h2::SendError),
    /// The target URI is invalid or has no authority.
    InvalidUri,
    /// The URI scheme is not supported: only `http` is, until TLS support
    /// arrives.
    UnsupportedScheme,
    /// A configured time limit passed.
    Timeout,
    /// A body ended before it was complete: its sender was dropped without
    /// finishing it, or the connection carrying it failed.
    BodyIncomplete,
    /// A body is larger than the limit given to collect it.
    BodyTooLarge,
    /// The connection closed before the response was received.
    ConnectionClosed,
    /// An interim response could not be sent: its status is not 1xx or is
    /// 100 (Continue) or 101 (Switching Protocols), which the server sends
    /// itself, or the final response was already sent.
    Informational,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// What went wrong.
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// The error, by value.
    pub fn into_kind(self) -> ErrorKind {
        self.kind
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::new(ErrorKind::Io(error))
    }
}

#[cfg(feature = "h1")]
impl From<hypertxt_h1::Error> for Error {
    fn from(error: hypertxt_h1::Error) -> Self {
        Self::new(ErrorKind::Http1(error))
    }
}

#[cfg(feature = "h2")]
impl From<hypertxt_h2::ConnectionError> for Error {
    fn from(error: hypertxt_h2::ConnectionError) -> Self {
        Self::new(ErrorKind::Http2(error))
    }
}

#[cfg(feature = "h2")]
impl From<hypertxt_h2::SendError> for Error {
    fn from(error: hypertxt_h2::SendError) -> Self {
        Self::new(ErrorKind::Http2Send(error))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Io(error) => write!(f, "I/O error: {error}"),
            #[cfg(feature = "h1")]
            ErrorKind::Http1(error) => write!(f, "HTTP/1.1 error: {error}"),
            #[cfg(feature = "h2")]
            ErrorKind::Http2(error) => error.fmt(f),
            #[cfg(feature = "h2")]
            ErrorKind::Http2Stream(code) => write!(f, "HTTP/2 stream reset: {code}"),
            #[cfg(feature = "h2")]
            ErrorKind::Http2Send(error) => error.fmt(f),
            ErrorKind::InvalidUri => f.write_str("invalid target URI"),
            ErrorKind::UnsupportedScheme => f.write_str("unsupported URI scheme"),
            ErrorKind::Timeout => f.write_str("timed out"),
            ErrorKind::BodyIncomplete => f.write_str("body ended before it was complete"),
            ErrorKind::BodyTooLarge => f.write_str("body larger than the limit"),
            ErrorKind::ConnectionClosed => {
                f.write_str("connection closed before the response was received")
            }
            ErrorKind::Informational => f.write_str("interim response not sent"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ErrorKind::Io(error) => Some(error),
            #[cfg(feature = "h1")]
            ErrorKind::Http1(error) => Some(error),
            #[cfg(feature = "h2")]
            ErrorKind::Http2(error) => Some(error),
            #[cfg(feature = "h2")]
            ErrorKind::Http2Send(error) => Some(error),
            _ => None,
        }
    }
}
