//! The WebSocket Protocol (RFC 6455) of hypertxt, without I/O.
//!
//! The crate turns the opening handshake and the frames of a WebSocket
//! connection into types and back, for clients and servers; the caller
//! moves the bytes, which makes it usable with any transport and runtime.
//! The high-level API of the `hypertxt` crate builds on it.
//!
//! - [`handshake`]: the opening handshake over HTTP/1.1 `Upgrade` (§4) and
//!   over an HTTP/2 extended `CONNECT` (RFC 8441 §5), on the request and
//!   response heads of `hypertxt-core`;
//! - [`frame`]: the base framing protocol (§5.2): frame headers, masking
//!   and close frame payloads.
//!
//! The `wss` scheme needs TLS, which hypertxt does not have yet; nothing
//! here depends on the transport. No extension (§9), such as compression,
//! is negotiated.
//!
//! Every function that reads peer data returns an error for invalid input
//! and never panics on it.
#![no_std]

extern crate alloc;

pub mod frame;
pub mod handshake;
mod sha1;
