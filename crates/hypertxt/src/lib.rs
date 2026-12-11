//! hypertxt: an HTTP library with high-level and low-level APIs for
//! HTTP/1.1 and HTTP/2 (`h2` over TLS and `h2c` over cleartext TCP).
//! HTTP/3 will follow once the QUIC library it builds on exists.
//!
//! This is the crate an application depends on. Each protocol is a feature
//! that adds its low-level crate as a module:
//!
//! | Feature | Module | Crate | Protocol |
//! |---|---|---|---|
//! | `h1` (default) | `hypertxt::h1` | `hypertxt-h1` | HTTP/1.1 |
//! | `h2` (default) | `hypertxt::h2` | `hypertxt-h2` | HTTP/2 (`h2`, `h2c`) |
//!
//! The crate root re-exports the protocol-independent types of
//! `hypertxt-core` ([`Method`], [`StatusCode`], [`HeaderMap`],
//! [`RequestHead`] and the others), and will hold the high-level client and
//! server API, which negotiates the protocol version and drives the
//! low-level layers.
//!
//! No protocol is implemented yet. See the
//! [architecture](https://github.com/OxiBelt/hypertxt/blob/main/docs/Architecture.md)
//! and the
//! [roadmap](https://github.com/OxiBelt/hypertxt/blob/main/docs/Roadmap.md).

#[doc(inline)]
pub use hypertxt_core::*;

#[cfg(feature = "h1")]
#[doc(inline)]
pub use hypertxt_h1 as h1;

#[cfg(feature = "h2")]
#[doc(inline)]
pub use hypertxt_h2 as h2;
