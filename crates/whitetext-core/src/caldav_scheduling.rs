//! Scheduling extensions to CalDAV (RFC 6638), without I/O.
//!
//! This module (feature `caldav-scheduling`, which enables `caldav`)
//! holds what a CalDAV server needs for implicit scheduling, and what
//! its clients read:
//!
//! - the names of RFC 6638: the [`SCHEDULE_INBOX`] and
//!   [`SCHEDULE_OUTBOX`] resource types, the [privileges](#privileges),
//!   the `calendar-auto-schedule` compliance class
//!   ([`DAV_COMPLIANCE_CLASS`]);
//! - the properties of principals and collections ([`property`]), with
//!   typed values ([`CalendarUserType`], [`ScheduleCalendarTransp`],
//!   [`ScheduleTag`]), and the preconditions ([`condition`]);
//! - the header fields `Schedule-Reply`, `Schedule-Tag` and
//!   `If-Schedule-Tag-Match` (§8), with [`check_if_schedule_tag_match`]
//!   and [`merge_attendee_changes`] for §3.2.10;
//! - the iCalendar parameters `SCHEDULE-AGENT`, `SCHEDULE-FORCE-SEND` and
//!   `SCHEDULE-STATUS` (§7: [`ScheduleAgent`], [`ScheduleForceSend`],
//!   [`ItipStatus`]) and the iTIP methods ([`ItipMethod`]);
//! - the scheduling object resources (§3.1, [`classify`]) and implicit
//!   scheduling ([`Scheduler`]): the iTIP messages (RFC 5546) that a
//!   change of one sends, and the processing of those that reach an
//!   Inbox;
//! - busy time requests to an Outbox (§5, [`FreeBusyRequest`]) and the
//!   `CALDAV:schedule-response` body ([`ScheduleResponse`]).
//!
//! The server delivers only to calendar users on the same server: there
//! is no iMIP (RFC 6047). Its [`Resolver`] tells which addresses are
//! its users and whether their Inbox accepts a message; others get the
//! `SCHEDULE-STATUS` 3.7 ([`Delivery::Unknown`]), as in Appendix B.1.
//!
//! # Organizer changes
//!
//! When the owner of a calendar is the organizer of a scheduling object
//! resource it stores, changes or removes ([`Scheduler::put`],
//! [`Scheduler::delete`]), each attendee whose `SCHEDULE-AGENT` is
//! `SERVER` (or absent) gets, per the tables of §3.2.1:
//!
//! - a `REQUEST` when invited (or set back to `SERVER`), when a
//!   component they see changed, or when the organizer's client asks
//!   with `SCHEDULE-FORCE-SEND=REQUEST`. It holds the components that
//!   list them (§3.2.6): a master that lists them excludes, with
//!   `EXDATE`, the overrides that do not. Components compare without
//!   `DTSTAMP`, `LAST-MODIFIED`, `CREATED`, `SEQUENCE`, `VALARM`s, the
//!   scheduling parameters and the order of properties and parameters;
//! - a `CANCEL` of instances, with their `RECURRENCE-ID`s, when the only
//!   change they see is instances taken away (an `EXDATE` added, or an
//!   override that no longer lists them), at most
//!   [`Limits::max_instances_per_change`] of them (a `REQUEST` past it);
//! - a `CANCEL` of what they saw when no longer invited (or set to
//!   `CLIENT` or `NONE`), and with `STATUS:CANCELLED` when the object is
//!   removed.
//!
//! The organizer, and the owner's other addresses, get nothing (§3.2.1).
//! Attendees with the same view get one message. The stored object
//! changes as the server must make it:
//!
//! - a change of `DTSTART`, `DTEND`, `DURATION`, `DUE` or `RRULE`, an
//!   `RDATE` added or an `EXDATE` taken away reschedules a component
//!   (§3.2.8): the `PARTSTAT` of its `SERVER` attendees other than the
//!   organizer goes back to `NEEDS-ACTION`. A new override reschedules
//!   when its `DTSTART` is not its `RECURRENCE-ID`. Rules are compared as
//!   written, not expanded, so a rule changed only to drop instances
//!   counts as a reschedule;
//! - the `SEQUENCE` of a component goes up, if the client did not raise
//!   it, when it is rescheduled, when its `RDATE`, `EXDATE` or `STATUS`
//!   changes (RFC 5546 §2.1.4), or when it carries a `CANCEL` (§2.1.4:
//!   "MUST be incremented each time the Organizer uses ... CANCEL"); it
//!   never goes below the stored one, which a stale client copy would
//!   bring back and attendees would then ignore (§2.1.5);
//! - the attendees sent a message get the `SCHEDULE-STATUS` of their
//!   [`Delivery`], those with an unknown `SCHEDULE-FORCE-SEND` 2.3; the
//!   others keep the server's value, or none, not the client's (§7.3);
//! - `SCHEDULE-FORCE-SEND` is removed (§7.2).
//!
//! A `PARTSTAT` other than `NEEDS-ACTION` that the organizer gives a
//! `SERVER` attendee, and that the server does not already hold for
//! them, is refused with `CALDAV:allowed-organizer-scheduling-object-change`
//! (§3.2.1).
//!
//! # Attendee changes
//!
//! When the owner is an attendee and the `ORGANIZER`'s `SCHEDULE-AGENT`
//! is `SERVER`, the organizer gets a `REPLY` (§3.2.2) with a component
//! for each component whose owner's `PARTSTAT` changed (a new override
//! compares with the master; a new object with `NEEDS-ACTION`), each
//! `EXDATE` value added (`DECLINED`, as in Appendix B.8), every component
//! for `SCHEDULE-FORCE-SEND=REPLY`, and, on removal, unless
//! `Schedule-Reply: F`, each component not already declined
//! (`DECLINED`). An `EXDATE` value added declines an override that the
//! change removes, or an instance of the stored master; another (one
//! that names no instance) declines nothing. The `ORGANIZER`s of the
//! stored object get the `SCHEDULE-STATUS` of the delivery.
//!
//! Refused with `CALDAV:allowed-attendee-scheduling-object-change` are a
//! change of `ORGANIZER` (to the owner too), a new override whose
//! `RECURRENCE-ID` is not an instance of the stored master (§3.2.2.1
//! item 11 allows overrides of instances, not new instances), and more
//! than [`Limits::max_instances_per_change`] `EXDATE` values added;
//! [`attendee_change_allowed`] checks the rest of §3.2.2.1 for a server
//! that restricts attendees.
//!
//! # Processing incoming messages
//!
//! [`Scheduler::deliver`] processes a message in the owner's Inbox
//! (§4) into their copy of the object with its `UID`, which the caller
//! finds (in the default calendar for a new one, §4.3):
//!
//! - a `REQUEST` replaces the attendee's copy, which keeps its
//!   `VALARM`s, `TRANSP` and, when not rescheduled, the owner's
//!   `PARTSTAT`; the schedule tag changes unless only `PARTSTAT`s did;
//! - a `CANCEL` deletes the copy, or the cancelled instances (override
//!   removed, `EXDATE` added);
//! - a `REPLY` sets the replying attendee's `PARTSTAT` and
//!   `SCHEDULE-STATUS` in the organizer's copy (making an override for
//!   an instance of the master without one; a `RECURRENCE-ID` that names
//!   no instance is ignored) and forwards the change to the other
//!   attendees (§4.2), without changing the schedule tag. An attendee
//!   whose `SCHEDULE-AGENT` in the copy is not `SERVER` is left to the
//!   organizer's client (§7.1).
//!
//! A message whose `ORGANIZER` or `UID` differs from the copy's is
//! refused (§11.2 item 5), and so is a `REQUEST` or `CANCEL` from the
//! owner as organizer. Messages are ordered as RFC 5546 §2.1.5 has it: a
//! `REQUEST` or `CANCEL` with a lower `SEQUENCE` than the copy's
//! component, or the same and an earlier `DTSTAMP`, is ignored, and so
//! is the component of a `REPLY` with a lower `SEQUENCE` (the copy keeps
//! no `DTSTAMP` of replies: those of one `SEQUENCE` apply in the order
//! delivered). Messages are not checked against their originator: the
//! caller delivers only those that its [`Scheduler`] made.
//!
//! # Limits
//!
//! Nothing recurses on the data. Instances are the components of an
//! object and the values of `EXDATE`, matched by their `RECURRENCE-ID` as
//! written (zone and value, without conversion), and
//! `RANGE=THISANDFUTURE` is not followed. Recurrences are expanded only
//! to check that the `RECURRENCE-ID` of a new override or of a `REPLY`,
//! or an `EXDATE` value that an attendee adds, names an instance of the
//! master (once per change or message, over the span of the values), and
//! for busy time.
//!
//! Objects are bounded by [`Limits`] (1000 attendees per component, 1000
//! components and 100 instances cancelled or declined per change by
//! default), and the work by an [`EvalBudget`](crate::caldav::EvalBudget),
//! which busy time requests use as [`FreeBusy`](crate::caldav::FreeBusy)
//! does: the comparisons, the `EXDATE` values read (once for all
//! attendees), the expansions, and the bytes of each component of a
//! message, and of each override and copy made, before it is made. Time
//! and memory follow the budget: past it, [`SchedulingError::Exhausted`].
//!
//! # Privileges
//!
//! The privileges of §6 are names here ([`SCHEDULE_DELIVER`],
//! [`SCHEDULE_SEND`] and their parts); the caller checks them, and
//! answers its [`Resolver`] with [`Delivery::NoPrivilege`] for an Inbox
//! that refuses a message (§11.2). `CALDAV:schedule-deliver` aggregates
//! `schedule-deliver-invite`, `schedule-deliver-reply` and
//! `schedule-query-freebusy`; `CALDAV:schedule-send` aggregates
//! `schedule-send-invite`, `schedule-send-reply` and
//! `schedule-send-freebusy`; `DAV:all` aggregates both (§6.3).

mod attendee;
pub mod condition;
mod header;
mod inbox;
mod instance;
mod itip;
mod object;
mod organizer;
mod outbox;
mod param;
pub mod property;
mod response;
mod scheduler;

pub use attendee::{attendee_change_allowed, merge_attendee_changes};
pub use header::{
    ScheduleTag, TagMatch, check_if_schedule_tag_match, if_schedule_tag_match_value,
    parse_if_schedule_tag_match, parse_schedule_reply, schedule_reply_value,
};
pub use object::{Addresses, Role, SchedulingObject, address_key, classify, same_address};
pub use outbox::FreeBusyRequest;
pub use param::{
    ItipMethod, ItipStatus, SCHEDULE_AGENT, SCHEDULE_FORCE_SEND, SCHEDULE_STATUS, ScheduleAgent,
    ScheduleForceSend, partstat, remove_parameter, set_parameter, set_schedule_status,
    strip_schedule_parameters,
};
pub use property::{CalendarUserType, ScheduleCalendarTransp};
pub use response::{RecipientResponse, SCHEDULE_RESPONSE, ScheduleResponse};
pub use scheduler::{
    Delivery, Limits, Outcome, Resolver, Scheduler, SchedulingError, SchedulingMessage, Store,
};

use crate::caldav::name;
use crate::webdav::xml::Name;

/// The compliance class of the `DAV` field of a server that schedules
/// (RFC 6638 §2).
pub const DAV_COMPLIANCE_CLASS: &str = "calendar-auto-schedule";

/// `CALDAV:schedule-inbox`, in the `DAV:resourcetype` of a scheduling
/// Inbox collection with `DAV:collection` (RFC 6638 §2.2).
pub const SCHEDULE_INBOX: Name = name("schedule-inbox");
/// `CALDAV:schedule-outbox`, in the `DAV:resourcetype` of a scheduling
/// Outbox collection with `DAV:collection` (RFC 6638 §2.1).
pub const SCHEDULE_OUTBOX: Name = name("schedule-outbox");

/// `CALDAV:schedule-deliver` (§6.1.1), aggregate, on an Inbox.
pub const SCHEDULE_DELIVER: Name = name("schedule-deliver");
/// `CALDAV:schedule-deliver-invite` (§6.1.2): messages from organizers.
pub const SCHEDULE_DELIVER_INVITE: Name = name("schedule-deliver-invite");
/// `CALDAV:schedule-deliver-reply` (§6.1.3): messages from attendees.
pub const SCHEDULE_DELIVER_REPLY: Name = name("schedule-deliver-reply");
/// `CALDAV:schedule-query-freebusy` (§6.1.4): busy time requests.
pub const SCHEDULE_QUERY_FREEBUSY: Name = name("schedule-query-freebusy");
/// `CALDAV:schedule-send` (§6.2.1), aggregate, on an Outbox.
pub const SCHEDULE_SEND: Name = name("schedule-send");
/// `CALDAV:schedule-send-invite` (§6.2.2): sending as organizer.
pub const SCHEDULE_SEND_INVITE: Name = name("schedule-send-invite");
/// `CALDAV:schedule-send-reply` (§6.2.3): sending as attendee.
pub const SCHEDULE_SEND_REPLY: Name = name("schedule-send-reply");
/// `CALDAV:schedule-send-freebusy` (§6.2.4): busy time requests.
pub const SCHEDULE_SEND_FREEBUSY: Name = name("schedule-send-freebusy");

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;
