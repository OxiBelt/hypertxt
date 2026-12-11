//! The HTTP/2 low-level connection layer of hypertxt (RFC 9113).
//!
//! This crate will hold the HTTP/2 framing layer, HPACK header compression
//! (RFC 7541), streams, flow control and settings, for both ways HTTP/2 is
//! started:
//!
//! - `h2`: over TLS, selected with ALPN;
//! - `h2c`: over cleartext TCP, with prior knowledge of HTTP/2 support.
//!
//! It is meant to be usable on its own by applications that drive the I/O
//! themselves; the high-level API of the `hypertxt` crate builds on it.
//!
//! The crate is a scaffold: it has no items yet. See the
//! [roadmap](https://github.com/OxiBelt/hypertxt/blob/main/docs/Roadmap.md).
