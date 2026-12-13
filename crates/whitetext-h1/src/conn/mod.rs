//! HTTP/1.1 connections without I/O (RFC 9112 §9).
//!
//! [`ServerConnection`] and [`ClientConnection`] are state machines: the
//! caller feeds them the bytes read from the transport, takes events out,
//! sends messages in, and writes the bytes they produce. They handle body
//! framing, persistent connections, `Expect: 100-continue` and protocol
//! switches (`Upgrade` and `CONNECT`), and never block or allocate beyond
//! the configured [`Limits`](crate::Limits) on peer input.

mod client;
mod common;
mod server;

pub use client::{ClientConnection, ClientEvent};
pub use server::{ServerConnection, ServerEvent};

/// What remains of a connection that switched protocols: a 101 (Switching
/// Protocols) response or a 2xx response to `CONNECT`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Upgraded {
    /// Bytes still to write to the peer, written before any of the new
    /// protocol.
    pub output: Vec<u8>,
    /// Bytes received from the peer after the HTTP/1.1 exchange: the start
    /// of the new protocol.
    pub input: Vec<u8>,
}
