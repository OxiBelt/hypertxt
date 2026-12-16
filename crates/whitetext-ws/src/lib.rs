//! The WebSocket Protocol (RFC 6455) of whitetext, without I/O.
//!
//! The crate turns the opening handshake and the frames of a WebSocket
//! connection into types and back, for clients and servers; the caller
//! moves the bytes, which makes it usable with any transport and runtime.
//! The high-level API of the `whitetext` crate builds on it.
//!
//! - [`handshake`]: the opening handshake over HTTP/1.1 `Upgrade` (§4) and
//!   over an HTTP/2 extended `CONNECT` (RFC 8441 §5), on the request and
//!   response heads of `whitetext-core`;
//! - [`frame`]: the base framing protocol (§5.2): frame headers, masking
//!   and close frame payloads;
//! - [`conn`]: a connection after the handshake (§5 to §7): messages,
//!   fragments, control frames, UTF-8 checks and the closing handshake,
//!   for clients and servers;
//! - [`uri`]: `ws` and `wss` URIs (§3) and their well-known URIs (RFC
//!   8307).
//!
//! The `wss` scheme needs TLS, which whitetext does not have yet; nothing
//! here depends on the transport.
//!
//! No extension (§9) is negotiated. That includes the compression
//! extension `permessage-deflate` (RFC 7692), which whitetext does not
//! implement yet: a server declines it by answering without
//! `Sec-WebSocket-Extensions` (RFC 7692 §5), a client does not offer it,
//! and the reserved bits of frames stay zero (§5.2). Subprotocols are
//! tokens chosen by the application; their IANA registry (§11.5, with the
//! procedures of RFC 7936) has no bearing on the protocol.
//!
//! Every function that reads peer data returns an error for invalid input
//! and never panics on it.
#![no_std]

extern crate alloc;

pub mod conn;
pub mod frame;
pub mod handshake;
mod sha1;
pub mod uri;
