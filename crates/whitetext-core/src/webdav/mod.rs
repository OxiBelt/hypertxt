//! WebDAV (RFC 4918) and its binding extensions (RFC 5842), without I/O.
//!
//! This module (feature `webdav`) holds the protocol elements that a
//! WebDAV client or server shares: the XML of request and response bodies
//! ([`xml`]), the bodies themselves ([`PropFind`], [`PropPatch`],
//! [`MultiStatus`], [`LockInfo`], [`LockDiscovery`], [`Condition`],
//! [`Bind`]), the values that also appear in header fields ([`Depth`],
//! [`Timeout`], `Overwrite`) and the header fields of WebDAV
//! ([`IfHeader`], `DAV`, `Destination`, `Lock-Token`), and a server's
//! write locks ([`LockTable`]). The `REPORT` method of the extensions
//! (RFC 3253 §3.6) and its `DAV:expand-property` report are in
//! [`report`], since access control, CalDAV, CardDAV and collection
//! synchronization use them without versioning. Body parsers
//! ignore the elements WebDAV does not define (RFC 4918 §17), refuse
//! repetitions of the elements it defines once, and read values such as
//! `DAV:href` without the whitespace around them.
//!
//! The methods (such as [`Method::PROPFIND`](crate::Method::PROPFIND)),
//! status codes and field names are in the crate root, since they are
//! registered for HTTP as a whole. The `whitetext` crate builds its WebDAV
//! client and server on this module.
//!
//! RFC 2518, the first WebDAV specification, is obsoleted by RFC 4918 and
//! not implemented separately.

mod bind;
pub(crate) mod body;
pub mod condition;
mod header;
mod if_header;
mod lock;
mod lock_table;
mod multistatus;
mod propfind;
pub mod report;
mod resource;
mod value;
pub mod xml;

pub use bind::{
    Bind, Parent, is_segment, parent_set, parent_set_element, parse_unbind, resource_id,
    resource_id_element, unbind_element,
};
pub use body::BodyError;
pub use condition::Condition;
pub use header::{
    ComplianceClass, SimpleRef, dav_value, lock_token_value, parse_dav, parse_destination,
    parse_lock_token,
};
pub use if_header::{IfCondition, IfGroup, IfHeader, IfResolver, IfState};
pub use lock::{ActiveLock, LockDiscovery, LockInfo, LockScope, SupportedLock};
pub use lock_table::{Lock, LockError, LockTable, NewLock, Write, urn_uuid};
pub use multistatus::{MultiStatus, Outcome, PropStat, Response};
#[cfg_attr(not(feature = "webdav-search"), allow(unused_imports))]
pub(crate) use multistatus::{parse_status, status_element};
pub use propfind::{PropFind, PropPatch, property};
pub use resource::Resource;
pub use value::{Depth, InvalidValue, Timeout, overwrite_value, parse_overwrite};
