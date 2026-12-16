//! The HTTP/2 low-level connection layer of whitetext (RFC 9113).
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
//! - [`conn`]: the connection state machine (RFC 9113 §3 to §8): the
//!   preface, settings, streams, flow control, field validation and the
//!   mapping of messages onto `whitetext-core` heads, for clients and
//!   servers.
//!
//! Extensions of HTTP/2 are cargo features, off by default:
//!
//! | Feature | RFC | Adds |
//! |---|---|---|
//! | `extended-connect` | RFC 8441 | `Config::enable_connect_protocol`, `:protocol` in requests |
//! | `priority` | RFC 9218 | `PRIORITY_UPDATE`, stream priorities, the `priority` scheduler |
//! | `alt-svc` | RFC 7838 | The `ALTSVC` frame: `Event::AltSvc`, `Connection::send_altsvc` |
//! | `origin-frame` | RFC 8336 | The `ORIGIN` frame and `origin::OriginSet`, for `h2` connections only |
//!
//! See the
//! [roadmap](https://github.com/OxiBelt/whitetext/blob/main/docs/Roadmap.md).
//! The high-level API of the `whitetext` crate builds on this crate.

pub mod conn;
pub mod frame;
pub mod hpack;
#[cfg(any(feature = "alt-svc", feature = "origin-frame"))]
pub mod origin;
#[cfg(feature = "priority")]
pub mod priority;

pub use conn::{Config, Connection, ConnectionError, Event, Role, SendError, UpgradeError};
