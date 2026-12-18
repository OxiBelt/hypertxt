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
    Http1(whitetext_h1::Error),
    /// The HTTP/2 connection failed: the peer broke the protocol, or ended
    /// the connection with an error.
    #[cfg(feature = "h2")]
    Http2(whitetext_h2::ConnectionError),
    /// The HTTP/2 stream of the exchange was reset with this error code,
    /// by the peer or because it broke the protocol on the stream. A
    /// request refused with `REFUSED_STREAM` was not processed.
    #[cfg(feature = "h2")]
    Http2Stream(whitetext_h2::frame::ErrorCode),
    /// The HTTP/2 layer refused to send the caller's message.
    #[cfg(feature = "h2")]
    Http2Send(whitetext_h2::SendError),
    /// The target URI is invalid or has no authority.
    InvalidUri,
    /// The URI scheme is not supported: only `http` (and `ws` for
    /// WebSocket) is, until TLS support arrives.
    UnsupportedScheme,
    /// A configured time limit passed.
    Timeout,
    /// A body ended before it was complete: its sender was dropped without
    /// finishing it, or the connection carrying it failed.
    BodyIncomplete,
    /// A body is larger than the limit given to collect it.
    BodyTooLarge,
    /// The connection closed before the response was received, or a
    /// WebSocket connection closed without the closing handshake (status
    /// 1006, RFC 6455 §7.1.5).
    ConnectionClosed,
    /// An interim response could not be sent: its status is not 1xx or is
    /// 100 (Continue) or 101 (Switching Protocols), which the server sends
    /// itself, or the final response was already sent.
    Informational,
    /// An authenticator's session refused the response to an authenticated
    /// request ([`AuthSession::finish`]): the server's proof in
    /// `Authentication-Info` is wrong or missing, say. The response was
    /// dropped.
    ///
    /// [`AuthSession::finish`]: crate::client::AuthSession::finish
    #[cfg(all(feature = "auth", feature = "h1"))]
    Authentication(crate::client::AuthError),
    /// The WebSocket opening handshake failed: the server refused it (the
    /// status is in [`HandshakeError::Status`]) or broke RFC 6455 §4.1,
    /// or the subprotocols to offer are invalid.
    ///
    /// [`HandshakeError::Status`]: whitetext_ws::handshake::HandshakeError::Status
    #[cfg(feature = "ws")]
    WebSocketHandshake(whitetext_ws::handshake::HandshakeError),
    /// The WebSocket peer broke the protocol, and the connection failed
    /// with this close code (RFC 6455 §7.1.7).
    #[cfg(feature = "ws")]
    WebSocket(whitetext_ws::conn::Error),
    /// A WebSocket message cannot be sent: the connection is closing or
    /// closed, or a control frame is invalid.
    #[cfg(feature = "ws")]
    WebSocketSend(whitetext_ws::conn::SendError),
    /// A Capsule Protocol data stream is malformed (it ended inside a
    /// capsule, RFC 9297 §3.3), a capsule is too large to encode, or the
    /// response that opened a tunnel breaks the protocol (§3.2).
    #[cfg(feature = "capsule")]
    Capsule(whitetext_core::capsule::CapsuleError),
    /// The server did not switch to the protocol of a tunnel: its final
    /// response, without the body. Over HTTP/1.1 a tunnel needs 101
    /// (Switching Protocols), over HTTP/2 a 2xx status.
    #[cfg(feature = "capsule")]
    TunnelRefused(Box<whitetext_core::ResponseHead>),
    /// A UDP payload is longer than 65,527 bytes (RFC 9298 §5): it was not
    /// sent, or it arrived and the tunnel must be aborted.
    #[cfg(feature = "connect-udp")]
    Datagram(whitetext_core::connect_udp::DatagramError),
    /// A CONNECT-TCP data stream ended abruptly or is invalid
    /// (draft-ietf-httpbis-connect-tcp-18 §3.5, §3.5.1): it ended without
    /// `FINAL_DATA` or inside a capsule, or carried TCP payload after
    /// `FINAL_DATA`. The TCP payload may be cut short; an endpoint passes
    /// this on as a TCP RST.
    #[cfg(feature = "connect-tcp")]
    TcpStream(whitetext_core::connect_tcp::StreamError),
    /// This side closed a CONNECT-TCP tunnel abruptly, as a TCP RST does
    /// (draft-ietf-httpbis-connect-tcp-18 §3.5): the HTTP/2 stream that
    /// carried it is reset with `CONNECT_ERROR`, and only for this error.
    #[cfg(feature = "connect-tcp")]
    TunnelAborted,
    /// A binary HTTP message (RFC 9292) cannot be encoded, or cannot be
    /// sent as a request or response.
    #[cfg(feature = "bhttp")]
    BinaryMessage(whitetext_core::bhttp::InvalidMessage),
    /// A body failed the check of its integrity fields (RFC 9530,
    /// draft-ietf-httpbis-unencoded-digest-05): a digest does not match,
    /// or a required field is unusable. The data read so far is not to be
    /// trusted.
    #[cfg(feature = "unencoded-digest")]
    Integrity(crate::integrity::IntegrityError),
    /// A resumable upload (draft-ietf-httpbis-resumable-upload-16) could
    /// not be completed by [`Client::upload`].
    ///
    /// [`Client::upload`]: crate::client::Client::upload
    #[cfg(all(feature = "resumable-upload", feature = "h1"))]
    Upload(crate::client::UploadError),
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
impl From<whitetext_h1::Error> for Error {
    fn from(error: whitetext_h1::Error) -> Self {
        Self::new(ErrorKind::Http1(error))
    }
}

#[cfg(feature = "h2")]
impl From<whitetext_h2::ConnectionError> for Error {
    fn from(error: whitetext_h2::ConnectionError) -> Self {
        Self::new(ErrorKind::Http2(error))
    }
}

#[cfg(feature = "h2")]
impl From<whitetext_h2::SendError> for Error {
    fn from(error: whitetext_h2::SendError) -> Self {
        Self::new(ErrorKind::Http2Send(error))
    }
}

#[cfg(feature = "ws")]
impl From<whitetext_ws::handshake::HandshakeError> for Error {
    fn from(error: whitetext_ws::handshake::HandshakeError) -> Self {
        Self::new(ErrorKind::WebSocketHandshake(error))
    }
}

#[cfg(feature = "ws")]
impl From<whitetext_ws::conn::Error> for Error {
    fn from(error: whitetext_ws::conn::Error) -> Self {
        Self::new(ErrorKind::WebSocket(error))
    }
}

#[cfg(feature = "ws")]
impl From<whitetext_ws::conn::SendError> for Error {
    fn from(error: whitetext_ws::conn::SendError) -> Self {
        Self::new(ErrorKind::WebSocketSend(error))
    }
}

#[cfg(feature = "capsule")]
impl From<whitetext_core::capsule::CapsuleError> for Error {
    fn from(error: whitetext_core::capsule::CapsuleError) -> Self {
        Self::new(ErrorKind::Capsule(error))
    }
}

#[cfg(feature = "connect-udp")]
impl From<whitetext_core::connect_udp::DatagramError> for Error {
    fn from(error: whitetext_core::connect_udp::DatagramError) -> Self {
        Self::new(ErrorKind::Datagram(error))
    }
}

#[cfg(feature = "connect-tcp")]
impl From<whitetext_core::connect_tcp::StreamError> for Error {
    fn from(error: whitetext_core::connect_tcp::StreamError) -> Self {
        Self::new(ErrorKind::TcpStream(error))
    }
}

#[cfg(feature = "bhttp")]
impl From<whitetext_core::bhttp::InvalidMessage> for Error {
    fn from(error: whitetext_core::bhttp::InvalidMessage) -> Self {
        Self::new(ErrorKind::BinaryMessage(error))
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
            ErrorKind::ConnectionClosed => f.write_str("connection closed unexpectedly"),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketHandshake(error) => {
                write!(f, "WebSocket handshake failed: {error}")
            }
            ErrorKind::Informational => f.write_str("interim response not sent"),
            #[cfg(all(feature = "auth", feature = "h1"))]
            ErrorKind::Authentication(error) => write!(f, "authentication failed: {error}"),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocket(error) => error.fmt(f),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketSend(error) => error.fmt(f),
            #[cfg(feature = "capsule")]
            ErrorKind::Capsule(error) => write!(f, "Capsule Protocol error: {error}"),
            #[cfg(feature = "capsule")]
            ErrorKind::TunnelRefused(head) => write!(f, "tunnel refused with {}", head.status),
            #[cfg(feature = "connect-udp")]
            ErrorKind::Datagram(error) => error.fmt(f),
            #[cfg(feature = "connect-tcp")]
            ErrorKind::TcpStream(error) => write!(f, "CONNECT-TCP stream error: {error}"),
            #[cfg(feature = "connect-tcp")]
            ErrorKind::TunnelAborted => f.write_str("tunnel closed abruptly"),
            #[cfg(feature = "bhttp")]
            ErrorKind::BinaryMessage(error) => error.fmt(f),
            #[cfg(feature = "unencoded-digest")]
            ErrorKind::Integrity(error) => write!(f, "integrity check failed: {error}"),
            #[cfg(all(feature = "resumable-upload", feature = "h1"))]
            ErrorKind::Upload(error) => error.fmt(f),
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
            #[cfg(all(feature = "auth", feature = "h1"))]
            ErrorKind::Authentication(error) => Some(&**error),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketHandshake(error) => Some(error),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocket(error) => Some(error),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketSend(error) => Some(error),
            #[cfg(feature = "capsule")]
            ErrorKind::Capsule(error) => Some(error),
            #[cfg(feature = "connect-udp")]
            ErrorKind::Datagram(error) => Some(error),
            #[cfg(feature = "connect-tcp")]
            ErrorKind::TcpStream(error) => Some(error),
            #[cfg(feature = "bhttp")]
            ErrorKind::BinaryMessage(error) => Some(error),
            #[cfg(feature = "unencoded-digest")]
            ErrorKind::Integrity(error) => Some(error),
            #[cfg(all(feature = "resumable-upload", feature = "h1"))]
            ErrorKind::Upload(error) => Some(error),
            _ => None,
        }
    }
}
