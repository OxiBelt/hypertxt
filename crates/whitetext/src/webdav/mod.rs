//! WebDAV (RFC 4918) and its binding extensions (RFC 5842).
//!
//! This module holds everything of `whitetext_core::webdav`, the protocol
//! elements without I/O, and adds the Tokio side: with the `h1` feature,
//! `DavClient`, the WebDAV methods on `client::Client`, and
//! `FileSystem`, a server of a directory tree.
//!
//! `DavClient` also finds the principal of the user it sends requests as
//! (`DAV:current-user-principal`, RFC 5397) and, with the features of the
//! extensions, sends their requests: the `DAV:sync-collection` report of
//! `webdav-sync` (RFC 6578), the methods and reports of `caldav` (RFC
//! 4791) and `carddav` (RFC 6352), and the busy time requests of
//! `caldav-scheduling` (RFC 6638). `FileSystem` serves the same
//! extensions when its builder methods turn them on: collection
//! synchronization, calendar and address book collections with their
//! reports, a principal with its homes, and the scheduling of
//! `caldav-scheduling` between its calendar users.

#[cfg(all(feature = "h1", feature = "caldav"))]
pub(crate) mod caldav;
#[cfg(all(feature = "h1", feature = "carddav"))]
mod carddav;
#[cfg(feature = "h1")]
mod client;
#[cfg(feature = "h1")]
mod discovery;
#[cfg(all(feature = "h1", feature = "caldav-scheduling"))]
mod schedule;
#[cfg(feature = "h1")]
mod server;
#[cfg(all(feature = "h1", feature = "webdav-sync"))]
mod sync;

#[cfg(all(feature = "h1", feature = "webdav-redirectref"))]
pub use client::RedirectTarget;
#[cfg(feature = "h1")]
pub use client::{DavClient, DavError, Granted, Transfer};
#[cfg(feature = "h1")]
pub use server::FileSystem;
#[doc(inline)]
pub use whitetext_core::webdav::*;
