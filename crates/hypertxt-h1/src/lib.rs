//! The HTTP/1.1 low-level connection layer of hypertxt (RFC 9112).
//!
//! This crate will hold the HTTP/1.1 message syntax and connection
//! management: request and status lines, header fields, message body
//! framing (`Content-Length` and chunked transfer coding), persistent
//! connections and the `Upgrade` mechanism that `h2c` starts from. It is
//! meant to be usable on its own by applications that drive the I/O
//! themselves; the high-level API of the `hypertxt` crate builds on it.
//!
//! The crate is a scaffold: it has no items yet. See the
//! [roadmap](https://github.com/OxiBelt/hypertxt/blob/main/docs/Roadmap.md).
