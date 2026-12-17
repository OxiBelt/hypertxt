//! WebDAV (RFC 4918) and its binding extensions (RFC 5842).
//!
//! This module holds everything of `whitetext_core::webdav`, the protocol
//! elements without I/O, and adds the Tokio side: with the `h1` feature,
//! `DavClient`, the WebDAV methods on `client::Client`, and
//! `FileSystem`, a server of a directory tree.

#[cfg(feature = "h1")]
mod client;
#[cfg(feature = "h1")]
mod server;

#[cfg(all(feature = "h1", feature = "webdav-redirectref"))]
pub use client::RedirectTarget;
#[cfg(feature = "h1")]
pub use client::{DavClient, DavError, Granted, Transfer};
#[cfg(feature = "h1")]
pub use server::FileSystem;
#[doc(inline)]
pub use whitetext_core::webdav::*;
