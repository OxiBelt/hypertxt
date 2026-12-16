//! The HTTP/1.1 low-level layer of whitetext (RFC 9112).
//!
//! This crate implements the HTTP/1.1 message syntax without doing any
//! I/O: it turns bytes into the message types of `whitetext-core` and back.
//! It is meant to be usable on its own by applications, proxies and test
//! tools that drive the I/O themselves; the high-level API of the
//! `whitetext` crate builds on it.
//!
//! - [`parse`]: request and response heads and trailer sections;
//! - [`write`](mod@write): the same, serialized;
//! - [`framing`]: the body length of a received message, refusing the
//!   ambiguous framings that enable request smuggling;
//! - [`chunked`]: the chunked transfer coding;
//! - [`Limits`]: bounds on what a peer can make the parser buffer;
//! - [`conn`]: the client and server connection state machines built on
//!   the above, which the caller drives with the bytes of any transport.
//!
//! ```
//! use whitetext_h1::conn::{ServerConnection, ServerEvent};
//! use whitetext_h1::{HeaderMap, ResponseHead, StatusCode};
//!
//! let mut conn = ServerConnection::new();
//! // Bytes read from the transport.
//! conn.receive(b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n");
//! while let Some(event) = conn.poll_event()? {
//!     if let ServerEvent::End(_) = event {
//!         conn.send_response(ResponseHead::new(StatusCode::OK))?;
//!         conn.send_data(b"hi")?;
//!         conn.finish(&HeaderMap::new())?;
//!     }
//! }
//! // Bytes to write to the transport.
//! assert_eq!(
//!     conn.take_output(),
//!     b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
//!       2\r\nhi\r\n0\r\n\r\n"
//! );
//! # Ok::<(), whitetext_h1::Error>(())
//! ```
//!
//! Every function that reads peer data returns an [`Error`] for invalid
//! input and never panics on it.

pub mod chunked;
pub mod conn;
mod error;
pub mod framing;
mod limits;
pub mod parse;
pub mod write;

pub use error::{Error, ErrorKind, UserError};
pub use limits::Limits;
/// The shared HTTP types this crate reads and writes.
#[doc(no_inline)]
pub use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Version,
};
