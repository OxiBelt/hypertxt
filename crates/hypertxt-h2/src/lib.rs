//! The HTTP/2 low-level connection layer of hypertxt (RFC 9113).
//!
//! This crate holds the HTTP/2 protocol without any I/O: the caller moves
//! bytes between the network and these types, which makes the crate usable
//! with any transport and runtime. HTTP/2 is started in two ways:
//!
//! - `h2`: over TLS, selected with ALPN;
//! - `h2c`: over cleartext TCP, with prior knowledge of HTTP/2 support.
//!
//! The layers, from the bottom:
//!
//! - [`frame`]: the framing layer (RFC 9113 §4 and §6): frame headers,
//!   decoding with the checks a frame needs on its own, and encoding.
//! - [`hpack`]: HPACK field compression (RFC 7541): an encoder and a decoder
//!   per direction, with bounded decoding of untrusted field blocks.
//!
//! Streams, flow control and settings follow; see the
//! [roadmap](https://github.com/OxiBelt/hypertxt/blob/main/docs/Roadmap.md).
//! The high-level API of the `hypertxt` crate builds on this crate.

pub mod frame;
pub mod hpack;
