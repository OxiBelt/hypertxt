//! The HTTP/1.1 low-level layer of hypertxt (RFC 9112).
//!
//! This crate implements the HTTP/1.1 message syntax without doing any
//! I/O: it turns bytes into the message types of `hypertxt-core` and back.
//! It is meant to be usable on its own by applications, proxies and test
//! tools that drive the I/O themselves; the high-level API of the
//! `hypertxt` crate builds on it.
//!
//! - [`parse`]: request and response heads and trailer sections;
//! - [`write`](mod@write): the same, serialized;
//! - [`framing`]: the body length of a received message, refusing the
//!   ambiguous framings that enable request smuggling;
//! - [`chunked`]: the chunked transfer coding;
//! - [`Limits`]: bounds on what a peer can make the parser buffer.
//!
//! Every function that reads peer data returns an [`Error`] for invalid
//! input and never panics on it.

pub mod chunked;
mod error;
pub mod framing;
mod limits;
pub mod parse;
pub mod write;

pub use error::{Error, ErrorKind, UserError};
pub use limits::Limits;
