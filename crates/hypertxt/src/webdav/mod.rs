//! WebDAV (RFC 4918) and its binding extensions (RFC 5842).
//!
//! This module holds everything of `hypertxt_core::webdav`, the protocol
//! elements without I/O, and adds the Tokio side: with the `h1` feature,
//! `DavClient`, the WebDAV methods on `client::Client`.

#[cfg(feature = "h1")]
mod client;

#[cfg(feature = "h1")]
pub use client::{DavClient, DavError, Granted, Transfer};
#[doc(inline)]
pub use hypertxt_core::webdav::*;
