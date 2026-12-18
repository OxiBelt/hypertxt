//! Calendaring extensions to WebDAV, CalDAV (RFC 4791).
//!
//! This module holds everything of `whitetext_core::caldav`, the protocol
//! elements without I/O, and, with the `h1` feature, the types of the
//! CalDAV methods of `webdav::DavClient`: the `CalendarObject` that
//! `get_calendar_object` reads, the `ObjectCondition` of a write and what
//! `put_calendar_object` reports (`Stored`).

#[cfg(feature = "h1")]
pub use crate::webdav::caldav::{CalendarObject, ObjectCondition, Stored};
#[doc(inline)]
pub use whitetext_core::caldav::*;
