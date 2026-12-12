//! WebDAV (RFC 4918) and its binding extensions (RFC 5842), without I/O.
//!
//! This module (feature `webdav`) holds the protocol elements that a
//! WebDAV client or server shares: the XML of request and response bodies
//! ([`xml`]). The methods ([`Method::PROPFIND`](crate::Method::PROPFIND)
//! and the others), status codes and field names are in the crate root,
//! since they are registered for HTTP as a whole. The `hypertxt` crate
//! builds its WebDAV client and server on this module.
//!
//! RFC 2518, the first WebDAV specification, is obsoleted by RFC 4918 and
//! not implemented separately.

pub mod xml;
