//! Calendaring extensions to WebDAV, CalDAV (RFC 4791), without I/O.
//!
//! This module (feature `caldav`, which enables `webdav` and `icalendar`)
//! holds the protocol elements that a CalDAV client and server share:
//!
//! - the names of the `CALDAV:` namespace ([`CALDAV_NAMESPACE`],
//!   [`name`]): the [`CALENDAR`] resource type, the reports
//!   ([`CALENDAR_QUERY`], [`CALENDAR_MULTIGET`], [`FREE_BUSY_QUERY`]) and
//!   the [`READ_FREE_BUSY`] privilege;
//! - the properties of calendar collections and principals
//!   ([`property`]), with typed values where they are structured
//!   ([`SupportedCalendarComponentSet`], [`SupportedCalendarData`],
//!   [`SupportedCollationSet`], the home set, the date-time and numeric
//!   limits);
//! - the preconditions and postconditions ([`condition`]), with
//!   [`SupportedFilter`] for the filters a server does not support;
//! - the request bodies: [`MkCalendar`] (with [`MkCalendarResponse`]),
//!   [`CalendarQuery`], [`CalendarMultiget`] and [`FreeBusyQuery`], and
//!   the partial retrieval that a request asks for in
//!   `CALDAV:calendar-data` ([`CalendarDataRequest`]);
//! - the query [`Filter`]s with their [`TimeRange`]s, [`TextMatch`]es and
//!   [`Collation`]s;
//! - the calendar data of a response ([`CalendarData`]);
//! - the checks of a calendar object resource that a server stores
//!   ([`validate_object`], RFC 4791 §4.1 and §5.3.2.1).
//!
//! Body parsers ignore the elements that CalDAV and WebDAV do not define
//! (RFC 4918 §17) and refuse malformed bodies with
//! [`BodyError`](crate::webdav::BodyError), which a server answers with 400
//! (Bad Request). A filter that is well-formed XML but not a valid filter
//! is a separate error, [`InvalidFilter`], which a server reports as the
//! [`VALID_FILTER`](condition::VALID_FILTER) precondition with 403
//! (Forbidden); [`CalendarQuery::parse`] tells the two apart
//! ([`QueryError`]).
//!
//! On calendar data, parsed into
//! [`icalendar::Component`](crate::icalendar::Component)s:
//!
//! - [`Filter::matches`] evaluates a filter against a calendar object
//!   (§9.7, with the time ranges of §9.9 tested on every recurrence
//!   instance), after [`Filter::unsupported_collation`] has checked its
//!   collations (the [`SUPPORTED_COLLATION`](condition::SUPPORTED_COLLATION)
//!   precondition);
//! - [`CalendarDataRequest::shape`] returns the parts of a calendar object
//!   that a `CALDAV:calendar-data` request asks for (§9.6), with
//!   `CALDAV:expand`, `CALDAV:limit-recurrence-set` and
//!   `CALDAV:limit-freebusy-set`;
//! - [`FreeBusy`] computes the `VFREEBUSY` of a `CALDAV:free-busy-query`
//!   report (§7.10).
//!
//! They read floating times and dates in the zone that the caller gives
//! (the `CALDAV:timezone` of the request or the `CALDAV:calendar-timezone`
//! of the collection) and share an [`EvalBudget`] that bounds their work
//! and output whatever the data: one for a whole report
//! ([`EvalBudget::for_report`]), of which each calendar object takes a
//! share capped at [`EvalBudget::DEFAULT`]; past it they fail with
//! [`EvalError::Exhausted`].
//!
//! The `MKCALENDAR` method is
//! [`Method::MKCALENDAR`](crate::Method::MKCALENDAR) in the crate root.
//! The reports are sent with the `REPORT` method (RFC 3253 §3.6).

pub mod condition;
mod data;
mod evaluate;
mod filter;
mod freebusy;
mod matching;
mod object;
pub mod property;
mod request;
mod shape;
mod window;
mod work;
pub(crate) mod xml;
mod zones;

use alloc::borrow::Cow;

use crate::webdav::xml::{Name, Namespace};

pub use condition::SupportedFilter;
pub use data::{CalendarDataRequest, CompRequest, Interval, PropRequest, Recurrence, Selection};
pub use filter::{
    CompCondition, CompFilter, Filter, InvalidFilter, ParamCondition, ParamFilter, PropCondition,
    PropFilter, PropTest,
};
pub use freebusy::{BusyPeriod, BusyType, FreeBusy};
pub use matching::{Collation, TextMatch, TimeRange};
pub use object::{ObjectInfo, validate_object};
pub use property::{
    CalendarData, CalendarDataType, SupportedCalendarComponentSet, SupportedCalendarData,
    SupportedCollationSet,
};
pub use request::{
    CalendarMultiget, CalendarQuery, FreeBusyQuery, InvalidTimezone, MkCalendar,
    MkCalendarResponse, QueryError, parse_timezone,
};
pub use work::{EvalBudget, EvalError};

/// The namespace of the CalDAV elements (RFC 4791 §1.2, §12.1).
pub const CALDAV_NAMESPACE: &str = "urn:ietf:params:xml:ns:caldav";

/// The name `local` in the [`CALDAV_NAMESPACE`], for constants.
pub const fn name(local: &'static str) -> Name {
    Name {
        namespace: Some(Namespace::from_static(CALDAV_NAMESPACE)),
        local: Cow::Borrowed(local),
    }
}

/// Whether `name` is `local` in the [`CALDAV_NAMESPACE`].
pub fn is_caldav(name: &Name, local: &str) -> bool {
    name.namespace.as_deref() == Some(CALDAV_NAMESPACE) && name.local == local
}

/// `CALDAV:calendar`, the element that the `DAV:resourcetype` of a
/// calendar collection holds besides `DAV:collection` (RFC 4791 §4.2,
/// §9.1).
pub const CALENDAR: Name = name("calendar");

/// The `CALDAV:calendar-query` report, the root element of its request
/// body (RFC 4791 §7.8, §9.5), as listed in `DAV:supported-report-set`.
pub const CALENDAR_QUERY: Name = name("calendar-query");

/// The `CALDAV:calendar-multiget` report, the root element of its
/// request body (RFC 4791 §7.9, §9.10).
pub const CALENDAR_MULTIGET: Name = name("calendar-multiget");

/// The `CALDAV:free-busy-query` report, the root element of its request
/// body (RFC 4791 §7.10, §9.11).
pub const FREE_BUSY_QUERY: Name = name("free-busy-query");

/// The `CALDAV:read-free-busy` privilege (RFC 4791 §6.1.1): the right to
/// run a `CALDAV:free-busy-query` report, aggregated in `DAV:read`.
pub const READ_FREE_BUSY: Name = name("read-free-busy");

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;
