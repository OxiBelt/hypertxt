//! Errors of the HTTP/1.1 layer.

use core::fmt;

use whitetext_core::StatusCode;

/// An error of an HTTP/1.1 connection.
///
/// Errors caused by the peer ([`Error::is_peer`]) leave the connection
/// unusable: the caller sends the response that [`Error::status`] suggests,
/// if any and if the connection still can, and closes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A start line (request line or status line) is malformed.
    StartLine,
    /// The method is not a token.
    Method,
    /// The request target is malformed or does not fit the method.
    Target,
    /// The HTTP version is not HTTP/1.x.
    Version,
    /// The status code is not three digits from 100 to 999.
    Status,
    /// A field line is malformed: no colon, whitespace before the colon,
    /// an invalid name or value, or obsolete line folding.
    Field,
    /// A request has no `Host` field, several, or an invalid one.
    Host,
    /// A line does not end with CRLF.
    LineEnding,
    /// The start line and fields are larger than the configured limit.
    HeadTooLarge,
    /// A request line, rather than the empty lines before it, fills the
    /// head size limit without ending (a long request target).
    RequestLineTooLong,
    /// There are more fields than the configured limit.
    TooManyFields,
    /// `Content-Length` is not a valid length or its values disagree.
    ContentLength,
    /// `Transfer-Encoding` is malformed, used with HTTP/1.0, combined
    /// with `Content-Length`, or, in a request, does not end in `chunked`.
    TransferEncoding,
    /// A transfer coding other than `chunked` comes before a final
    /// `chunked`.
    UnsupportedTransferCoding,
    /// A chunk of a chunked body is malformed.
    Chunk,
    /// A chunk extension is larger than the configured limit.
    ChunkExtensionTooLarge,
    /// The peer closed the connection in the middle of a message.
    UnexpectedEof,
    /// The peer sent data where none is allowed, such as a response that
    /// was not requested.
    UnexpectedData,
    /// The caller used the connection in a way its state does not allow,
    /// such as sending a body larger than its `Content-Length`.
    User(UserError),
}

/// A misuse of the connection by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserError {
    /// A message was started while another one was in progress, or before
    /// the message it answers.
    MessageInProgress,
    /// Body data or the end of a message was sent with no message started.
    NoMessage,
    /// More body data was sent than the message's `Content-Length`.
    BodyTooLong,
    /// The message ended before its `Content-Length` was sent.
    BodyTooShort,
    /// Body data was sent for a message that cannot have a body, such as a
    /// response to `HEAD` or a 204 response.
    BodyNotAllowed,
    /// Trailers were sent for a message that does not use the chunked
    /// coding.
    TrailersNotAllowed,
    /// A message's head is invalid for HTTP/1.1, such as a request
    /// without a target, an interim response that is not 1xx, or an
    /// unsupported `Transfer-Encoding`.
    InvalidHead,
    /// The connection is closed, upgraded or failed.
    Closed,
}

impl Error {
    pub(crate) const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    pub(crate) const fn user(error: UserError) -> Self {
        Self::new(ErrorKind::User(error))
    }

    /// What went wrong.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Whether the peer caused the error.
    pub fn is_peer(&self) -> bool {
        !matches!(self.kind, ErrorKind::User(_))
    }

    /// The status of the response that a server sends for this error of a
    /// request, if any (RFC 9112 and RFC 9110 §15).
    pub fn status(&self) -> Option<StatusCode> {
        Some(match self.kind {
            ErrorKind::HeadTooLarge | ErrorKind::TooManyFields => {
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            }
            ErrorKind::RequestLineTooLong => StatusCode::URI_TOO_LONG,
            ErrorKind::Version => StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            ErrorKind::UnsupportedTransferCoding => StatusCode::NOT_IMPLEMENTED,
            ErrorKind::UnexpectedEof | ErrorKind::User(_) => return None,
            _ => StatusCode::BAD_REQUEST,
        })
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self.kind {
            ErrorKind::StartLine => "malformed HTTP/1.1 start line",
            ErrorKind::Method => "invalid HTTP method",
            ErrorKind::Target => "invalid HTTP request target",
            ErrorKind::Version => "unsupported HTTP version",
            ErrorKind::Status => "invalid HTTP status code",
            ErrorKind::Field => "malformed HTTP field line",
            ErrorKind::Host => "missing, repeated or invalid Host field",
            ErrorKind::LineEnding => "HTTP/1.1 line does not end with CRLF",
            ErrorKind::HeadTooLarge => "HTTP message head too large",
            ErrorKind::RequestLineTooLong => "HTTP request line too long",
            ErrorKind::TooManyFields => "too many HTTP fields",
            ErrorKind::ContentLength => "invalid Content-Length",
            ErrorKind::TransferEncoding => "invalid Transfer-Encoding",
            ErrorKind::UnsupportedTransferCoding => "unsupported transfer coding",
            ErrorKind::Chunk => "malformed chunk",
            ErrorKind::ChunkExtensionTooLarge => "chunk extension too large",
            ErrorKind::UnexpectedEof => "connection closed in the middle of a message",
            ErrorKind::UnexpectedData => "unexpected data from the peer",
            ErrorKind::User(error) => return fmt::Display::fmt(&error, f),
        };
        f.write_str(message)
    }
}

impl fmt::Display for UserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MessageInProgress => "another message is in progress",
            Self::NoMessage => "no message is in progress",
            Self::BodyTooLong => "body longer than its Content-Length",
            Self::BodyTooShort => "body shorter than its Content-Length",
            Self::BodyNotAllowed => "the message cannot have a body",
            Self::TrailersNotAllowed => "the message cannot have trailers",
            Self::InvalidHead => "message head invalid for HTTP/1.1",
            Self::Closed => "the connection is closed",
        })
    }
}

impl std::error::Error for Error {}
