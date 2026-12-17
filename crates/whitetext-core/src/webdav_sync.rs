//! Collection synchronization for WebDAV (RFC 6578), without I/O.
//!
//! This module (feature `webdav-sync`, which enables `webdav`) holds the
//! `DAV:sync-collection` report: the request body ([`SyncCollection`],
//! with its [`SyncLevel`] and limit), the response ([`SyncResponse`], a
//! `DAV:multistatus` with a `DAV:sync-token`), the
//! [`SYNC_TOKEN`] property and the conditions a server reports. A server
//! keeps a [`SyncLog`] of the members it changes, which turns a client's
//! token into the [`Changes`] since then.
//!
//! The report is sent with the `REPORT` method (RFC 3253 §3.6) and
//! `Depth: 0`; other depths are refused with 400 (Bad Request) (RFC 6578
//! §3.2), except that a request without `DAV:sync-level` may carry its
//! level in `Depth`, as drafts of RFC 6578 had it (Appendix A).
//!
//! A sync token is also a state token for the `If` field (§5): a request
//! that names a collection's current token in a `Resource_Tag` list only
//! proceeds if nothing below the collection changed.

mod log;
mod report;

use crate::webdav::xml::Name;

pub use log::{Change, Changes, InvalidToken, Member, SyncLog};
pub use report::{SyncCollection, SyncLevel, SyncResponse};

/// The `DAV:sync-collection` report, the root element of its request
/// body (RFC 6578 §6.1), as listed in `DAV:supported-report-set`.
pub const SYNC_COLLECTION: Name = Name::dav("sync-collection");

/// The `DAV:sync-token` property of a collection that supports the
/// report: its current token (RFC 6578 §4). Protected, and not returned
/// for `DAV:allprop`.
pub const SYNC_TOKEN: Name = Name::dav("sync-token");

/// The `DAV:valid-sync-token` precondition: the request's token is not
/// one the server can answer from (RFC 6578 §3.2). Reported with 403
/// (Forbidden) in a `DAV:error` body.
pub const VALID_SYNC_TOKEN: Name = Name::dav("valid-sync-token");

/// The `DAV:number-of-matches-within-limits` condition (RFC 3744 §9.2,
/// RFC 6578 §3.6, §3.7): in the 507 response for the request URI of a
/// truncated result, or, with 507 (Insufficient Storage) for the whole
/// request, when the server cannot keep within the client's limit.
pub const NUMBER_OF_MATCHES_WITHIN_LIMITS: Name = Name::dav("number-of-matches-within-limits");

/// The `DAV:sync-traversal-supported` condition: the server does not
/// report a child collection's members in a level infinite report on its
/// parent (RFC 6578 §3.3). In the child's 403 response.
pub const SYNC_TRAVERSAL_SUPPORTED: Name = Name::dav("sync-traversal-supported");

/// The `DAV:supported-report` condition of RFC 3253 §3.6: in a child
/// collection's 403 response of a level infinite report when the child
/// does not support the report at all (RFC 6578 §3.3), and with 403 for
/// the whole request when the request URI does not.
pub const SUPPORTED_REPORT: Name = Name::dav("supported-report");

#[cfg(test)]
mod tests;
