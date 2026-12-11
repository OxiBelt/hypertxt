//! hypertxt: an HTTP library with high-level and low-level APIs for
//! HTTP/1.1 and HTTP/2 (`h2` over TLS and `h2c` over cleartext TCP).
//! HTTP/3 will follow once the QUIC library it builds on exists.
//!
//! This is the crate an application depends on. Its root holds the
//! protocol-independent types of `hypertxt-core` ([`Method`],
//! [`StatusCode`], [`HeaderMap`], [`Request`], [`Response`] and the
//! others) and the high-level API on Tokio:
//!
//! - [`client::Client`]: sends requests, with a pool of persistent
//!   connections;
//! - [`server::Server`]: answers requests with a [`server::Service`];
//! - [`Body`]: request and response bodies, in memory or streamed.
//!
//! The high-level API speaks HTTP/1.1 over TCP, and HTTP/2 over cleartext
//! (`h2c`) with the `h2` feature: the server with prior knowledge or after
//! `Upgrade`, the client with prior knowledge. HTTPS waits for the TLS
//! integration. Each protocol is also a feature that adds its
//! low-level crate as a module, for applications that drive the I/O
//! themselves:
//!
//! | Feature | Module | Crate | Protocol |
//! |---|---|---|---|
//! | `h1` (default) | `hypertxt::h1` | `hypertxt-h1` | HTTP/1.1 |
//! | `h2` (default) | `hypertxt::h2` | `hypertxt-h2` | HTTP/2 (`h2`, `h2c`) |
//!
//! Extensions are features as well: `webdav` adds `hypertxt::webdav`,
//! WebDAV (RFC 4918, RFC 5842), with a client on `client::Client` and a
//! file system server; `patch` adds `hypertxt::patch` (RFC 5789);
//! `early-data` adds `hypertxt::early_data` (RFC 8470) and a server
//! wrapper that answers 425 (Too Early); `delta` adds `hypertxt::delta`,
//! the negotiation of delta encoding (RFC 3229); `tcn` adds
//! `hypertxt::tcn`, transparent content negotiation (RFC 2295).
//!
//! ```no_run
//! # #[cfg(feature = "h1")]
//! # async fn run() -> Result<(), hypertxt::Error> {
//! let client = hypertxt::client::Client::new();
//! let response = client.get("http://example.com/").await?;
//! println!("{}", response.status());
//! let body = response.body.collect().await?;
//! # Ok(())
//! # }
//! ```
//!
//! See the
//! [architecture](https://github.com/OxiBelt/hypertxt/blob/main/docs/Architecture.md)
//! and the
//! [roadmap](https://github.com/OxiBelt/hypertxt/blob/main/docs/Roadmap.md).

mod body;
#[cfg(feature = "h1")]
pub mod client;
#[cfg(feature = "h1")]
mod date;
mod error;
#[cfg(all(feature = "h1", feature = "h2"))]
mod http2;
#[cfg(feature = "h1")]
pub mod server;
#[cfg(feature = "webdav")]
pub mod webdav;

pub use body::{Body, BodySender, Frame};
pub use error::{Error, ErrorKind};
#[doc(inline)]
pub use hypertxt_core::*;

#[cfg(feature = "h1")]
#[doc(inline)]
pub use hypertxt_h1 as h1;

#[cfg(feature = "h2")]
#[doc(inline)]
pub use hypertxt_h2 as h2;
