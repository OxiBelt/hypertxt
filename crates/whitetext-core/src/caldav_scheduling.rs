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
//!   [`Limits::max_instances_per_change`] of them (a `REQUEST` past it,
//!   when the server's `SCHEDULE-STATUS` says that their last message
//!   was not delivered, as their copy may lack revisions that the
//!   `CANCEL` would raise its master past, and while an override has
//!   `RANGE=THISANDFUTURE`, whose moves of the instances after it a
//!   `CANCEL` neither carries nor takes back);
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
//!   organizer goes back to `NEEDS-ACTION`. Times compare by the instant
//!   (or day) they name, as [instances match](#limits), so a `DTSTART`
//!   written in UTC rather than with its `TZID` at the same instant does
//!   not reschedule, but for that of a rule, whose instances follow its
//!   zone's clock; `DURATION`s compare by value. A new override
//!   reschedules when its `DTSTART` names another instant than its
//!   `RECURRENCE-ID`. Rules are compared as written, not expanded, so a
//!   rule changed only to drop instances counts as a reschedule;
//! - the `SEQUENCE` of a component goes up, if the client did not raise
//!   it, when it is rescheduled, when its `RDATE`, `EXDATE` or `STATUS`
//!   changes (RFC 5546 §2.1.4), or when it carries a `CANCEL` (§2.1.4:
//!   "MUST be incremented each time the Organizer uses ... CANCEL"); it
//!   never goes below the stored one, which a stale client copy would
//!   bring back and attendees would then ignore (§2.1.5). A master that
//!   cancels overrides goes at least to their `SEQUENCE`, which the
//!   `CANCEL` carries and attendees' copies take. A new override
//!   starts from the old master's (above it when it moves its instance
//!   or changes its `STATUS`): an attendee may hold an override of that
//!   instance of their own, at the master's `SEQUENCE`;
//! - the attendees sent a message get the `SCHEDULE-STATUS` of their
//!   [`Delivery`], those with an unknown `SCHEDULE-FORCE-SEND` 2.3; the
//!   others keep the server's value, or none, not the client's (§7.3);
//! - an attendee not sent a `REQUEST` while the `SEQUENCE` of a component
//!   of theirs goes up (as when the master cancels an instance for
//!   another attendee, or for them: a `CANCEL` of instances leaves the
//!   others as they were) gets [`SENT_SEQUENCE`], the revision they
//!   hold, against which their replies are ordered; a `REQUEST` takes it
//!   away, even one not delivered (their replies to the revision they
//!   hold then answer times that the organizer's copy no longer has, and
//!   are ignored as older, RFC 5546 §2.1.5), and the client's value is
//!   not kept;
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
//! override whose `PARTSTAT` is not the master's when that changed (the
//! organizer's copy may give the instance the master's), each
//! `EXDATE` value added (`DECLINED`, as in Appendix B.8), each override
//! that the change removes (with the master's `PARTSTAT`, when that
//! differs from the override's: the attendee takes back its status for
//! the instance; `DECLINED` when no master lists them), every component
//! for `SCHEDULE-FORCE-SEND=REPLY`, and, on removal, unless
//! `Schedule-Reply: F`, each component not already declined
//! (`DECLINED`). An `EXDATE` value added declines an override that the
//! change removes, or an instance of the stored master; another (one
//! that names no instance) declines nothing. The `ORGANIZER`s of the
//! stored object get the `SCHEDULE-STATUS` of the delivery.
//!
//! The stored object keeps the `SEQUENCE` and `DTSTAMP` of the stored
//! copy's components (the master's for a new override), not the
//! client's: they are the organizer's (RFC 5546 §2.1.4), and incoming
//! messages are ordered against them, so a client's raised `SEQUENCE` or
//! a clock ahead would have the organizer's updates ignored. It keeps
//! the `RANGE` of an override's `RECURRENCE-ID`, which a client may
//! leave out, and the overrides that the client removes while the
//! master lists the owner, with the master's `PARTSTAT`: they hold the
//! organizer's times and revision of the instance, which the replies
//! for the master then answer. The `VTIMEZONE`s that they name and that
//! the client dropped (as one that writes its copy in UTC) are copied
//! from the stored copy. A change whose components and the overrides
//! stored back are more than [`Limits::max_components`] is refused
//! (`CALDAV:max-instances`), so that the stored object stays within the
//! limits that its next change, delivery and removal index it with.
//!
//! Refused with `CALDAV:allowed-attendee-scheduling-object-change` are a
//! change of `ORGANIZER` (to the owner too, and whatever its
//! `SCHEDULE-AGENT`), a new override whose `RECURRENCE-ID` is not an
//! instance of the stored master (§3.2.2.1 item 11 allows overrides of
//! instances, not new instances), an override given a `RANGE` (it
//! would move the instances after it in the attendee's copy alone), an
//! `EXDATE` value added over an override with one, and more than
//! [`Limits::max_instances_per_change`] distinct `EXDATE` values added
//! (counted as they are read), overrides replied for a changed master or
//! overrides removed that reply (whose `PARTSTAT` is not the master's;
//! one only stored back is not counted);
//! [`attendee_change_allowed`] checks the
//! rest of §3.2.2.1 for a server that restricts attendees. An override
//! that the client writes again with its `RECURRENCE-ID` in another form
//! is the same override (it keeps the stored `SEQUENCE`), not a new one.
//!
//! The object stored may thus differ from the body of the `PUT` (the
//! stamps and `RANGE` above, the overrides stored back with their
//! zones, the `SCHEDULE-STATUS` and `SCHEDULE-FORCE-SEND` parameters,
//! and for an organizer `PARTSTAT` and `SEQUENCE`): the server must not
//! answer that `PUT` with a strong `ETag`, which would tell the client
//! that its body is what is stored (RFC 4791 §5.3.4), but with a weak
//! one or none; it returns the new `Schedule-Tag` (§3.2.10), and the
//! client fetches the object again.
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
//!   removed, whatever the form of its `RECURRENCE-ID`, `EXDATE` added
//!   unless one names the instance already, and the master's `SEQUENCE`
//!   raised to the `CANCEL`'s, so that a `REQUEST` sent before it and
//!   delivered after it is ignored rather than bring the instance back);
//! - a `REPLY` sets the replying attendee's `PARTSTAT` and
//!   `SCHEDULE-STATUS` in the organizer's copy (making an override, with
//!   the `RECURRENCE-ID` as the master generates it, for an instance of
//!   the master without one; a `RECURRENCE-ID` that names no instance is
//!   ignored, and so is a component whose `DTSTART` or `DTEND` names
//!   other times than the copy's instance: it answers times that the
//!   organizer's copy no longer has; the reply's `RECURRENCE-ID`,
//!   `DTSTART` and `DTEND` are read in the copy's zones where they
//!   define the `TZID`, as an attendee's client may write the
//!   organizer's `VTIMEZONE` back in a form that cannot be read, and a
//!   time that neither resolves is not compared) and forwards the change
//!   to the other attendees (§4.2), without changing the schedule tag.
//!   An attendee whose `SCHEDULE-AGENT` in the copy is not `SERVER` is
//!   left to the organizer's client (§7.1).
//!
//! A message whose `ORGANIZER` or `UID` differs from the copy's is
//! refused (§11.2 item 5), and so is a `REQUEST` or `CANCEL` from the
//! owner as organizer. Messages are ordered as RFC 5546 §2.1.5 has it: a
//! `REQUEST` or `CANCEL` with a lower `SEQUENCE` than the copy's
//! component, or the same and an earlier `DTSTAMP`, is ignored, and so
//! is the component of a `REPLY` with a lower `SEQUENCE` than the
//! revision that the attendee holds (the component's, or its
//! [`SENT_SEQUENCE`] for them; the copy keeps no `DTSTAMP` of replies:
//! those of one `SEQUENCE` apply in the order delivered). Messages are
//! not checked against their originator: the caller delivers only those
//! that its [`Scheduler`] made.
//!
//! # Limits
//!
//! Nothing recurses on the data, and `RANGE=THISANDFUTURE` is not
//! followed: an attendee's view of §3.2.6 excludes an override that does
//! not list them, not the instances after it, and a `REPLY` for an
//! instance after such an override, at the times that the override
//! moved it to (as a client that follows the `RANGE` writes it), names
//! other times than the organizer's copy holds for that instance (the
//! master's) and is ignored. An override removed by
//! the organizer gives its instance the master's times and `PARTSTAT`
//! again, which an attendee that the `REQUEST` did not reach does not
//! see. Within an object, and between the copies of one, instances
//! are the components and the values of `EXDATE` and `RDATE`, keyed by
//! what names them (RFC 5545 §3.8.4.4), read once in the zones of the
//! object's `VTIMEZONE`s: a `DATE` by its day, a floating `DATE-TIME` by
//! its reading, and one in UTC or with a `TZID` by its instant, in either
//! form (`RECURRENCE-ID:20090602T190000Z` names the instance
//! `RECURRENCE-ID;TZID=America/Montreal:20090602T150000`). The key is a
//! number, not the value as written: it holds no copy of a `TZID`. A
//! value whose `TZID` the object's zones do not hold is keyed by its
//! reading, apart, and names no instance of a master. A date-time
//! `RECURRENCE-ID` of a master that starts on a date (as some clients
//! write it) names the instance of its day as written, as an expansion
//! matches it. A `RECURRENCE-ID` that cannot be read is refused
//! (`CALDAV:valid-calendar-data`), and two components that name one
//! instance, in whatever forms, are refused
//! (`CALDAV:valid-calendar-object-resource`); and so is, in a new
//! scheduling object or a message, a `RECURRENCE-ID` not of the master's
//! form: a floating time for a floating `DTSTART`, UTC or a `TZID` for
//! one in UTC or with a `TZID` (RFC 5545 §3.8.4.4); without a master,
//! all of one form. A stored object, which was accepted, is not refused
//! for its forms (its change, its removal), nor an object that is not a
//! scheduling object resource. Within a form, the keys
//! of two values agree with an expansion (which takes a floating time
//! and one in UTC at the same reading for one instance), so the objects
//! accepted, and those that a reply changes, can be expanded. Each
//! `VTIMEZONE` is read on its own: one that cannot be read leaves its
//! `TZID` unresolved, not the others; each is charged the memory that
//! its zone holds (a bound before it is read) and the steps that its
//! `RRULE`s with `COUNT` take to expand, up to
//! [`TimeZone::BUILD_STEPS`](crate::icalendar::TimeZone::BUILD_STEPS),
//! within the steps left. So an override, a reply,
//! a decline, a `CANCEL` or the stamps of an attendee's change reach the
//! component of the instance whatever form each copy writes it in, and
//! the override that the server makes takes the master's form.
//!
//! Recurrences are expanded only to check that a value names an instance
//! of the master (a new override, a `REPLY`, an `EXDATE` value that an
//! attendee adds), and for busy time: the master's `DTSTART` and `RRULE`s
//! alone, over a window around each value (values within a day of each
//! other share one), so that values years apart on a frequent rule cost
//! two small expansions, and its `RDATE` values read once for all the
//! windows. An expansion that the budget cuts short is
//! [`SchedulingError::Exhausted`] (507); a master that cannot be
//! expanded (an invalid value, an unknown `TZID`) names no instance, so
//! the change is refused (403) or the reply ignored.
//!
//! Objects are bounded by [`Limits`] (1000 attendees per component, 1000
//! components and 100 instances cancelled or declined per change by
//! default). A removal ([`Scheduler::delete`]) is never refused for a
//! precondition: a stored object that they refuse (as after they were
//! lowered) is removed without messages. The work is bounded by an
//! [`EvalBudget`](crate::caldav::EvalBudget), which busy time requests
//! use as [`FreeBusy`](crate::caldav::FreeBusy) does: the index of each
//! object, the comparisons, the `EXDATE` and `RDATE` values read (once
//! for all attendees), the expansions, each walk of a component's
//! properties, and each component of a message, and each override and
//! copy made, before it is made. What is made is
//! charged as the memory it takes, not the bytes of its text, and so
//! are the keys and texts held to compare (given back to the output
//! budget once compared, so that it bounds what is held at once): about
//! 136 bytes for each property, 112 for each parameter, 56 for each parameter
//! value and 168 for each component besides their text (on 64-bit
//! targets), a step for each 32 bytes, from the output bytes. A
//! property `X-A:1` is charged about 143 bytes. Time and memory follow
//! the budget: past it, [`SchedulingError::Exhausted`].
//!
//! [`EvalBudget::DEFAULT`](crate::caldav::EvalBudget::DEFAULT) (1 000 000
//! steps, 16 MiB) is enough for usual objects, not for those near the
//! limits: a change of an object with 1000 attendees and 10 000 `EXDATE`
//! values takes about 2 000 000 steps, and one that cancels 100
//! instances for them about 2 900 000 steps and 20 MB (each component of
//! the `CANCEL` holds the 1000 `ATTENDEE`s). A server that
//! accepts such objects gives each scheduling operation more, such as
//! 10 000 000 steps and 128 MiB:
//!
//! ```
//! use whitetext_core::caldav::EvalBudget;
//! use whitetext_core::icalendar::Budget;
//!
//! let large = EvalBudget::new(Budget {
//!     max_steps: 10_000_000,
//!     ..Budget::DEFAULT
//! })
//! .with_output(128 << 20);
//! # let _ = large;
//! ```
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
mod key;
mod message;
mod object;
mod organizer;
mod outbox;
mod param;
pub mod property;
mod response;
mod retract;
mod scheduler;

pub use attendee::{attendee_change_allowed, merge_attendee_changes};
pub use header::{
    ScheduleTag, TagMatch, check_if_schedule_tag_match, if_schedule_tag_match_value,
    parse_if_schedule_tag_match, parse_schedule_reply, schedule_reply_value,
};
pub use object::{Addresses, Role, SchedulingObject, address_key, classify, same_address};
pub use outbox::FreeBusyRequest;
pub use param::{
    ItipMethod, ItipStatus, SCHEDULE_AGENT, SCHEDULE_FORCE_SEND, SCHEDULE_STATUS, SENT_SEQUENCE,
    ScheduleAgent, ScheduleForceSend, partstat, remove_parameter, set_parameter,
    set_schedule_status, strip_schedule_parameters,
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
