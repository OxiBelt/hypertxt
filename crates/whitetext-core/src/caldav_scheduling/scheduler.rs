//! The entry points of implicit scheduling ([`Scheduler`]) and the types
//! they share.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::itip::{charge_bytes, size};
use super::object::{Addresses, Object, Role};
use super::param::{ItipMethod, ItipStatus};
use super::{attendee, inbox, organizer};
use crate::StatusCode;
use crate::caldav::{EvalBudget, EvalError};
use crate::icalendar::{Component, LocalDateTime};
use crate::webdav::xml::Name;

/// Bounds on the scheduling object resources and messages that a
/// [`Scheduler`] processes, besides the [`EvalBudget`] that bounds its
/// work and the messages it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The most `ATTENDEE`s of one component; past it, the object is
    /// refused with `CALDAV:max-attendees-per-instance`.
    pub max_attendees: usize,
    /// The most components other than `VTIMEZONE` (a master and its
    /// overridden instances); past it, the object is refused with
    /// `CALDAV:max-instances`, and so is an attendee's change whose
    /// components and the overrides that it stores back
    /// ([attendee changes](super#attendee-changes)) are more. A removal
    /// is not refused: an object past it is removed without messages
    /// ([`Scheduler::delete`]).
    pub max_components: usize,
    /// The most instances that one change cancels or declines one by one,
    /// by `RECURRENCE-ID`: past it, an organizer's change sends the
    /// attendees a `REQUEST` of what they see rather than a `CANCEL` of
    /// the instances, and an attendee's change is refused with
    /// `CALDAV:allowed-attendee-scheduling-object-change`, as is one that
    /// changes the master's `PARTSTAT` with more overrides that keep
    /// another (each replied, as their status is not the master's). It
    /// bounds the components of those messages, which repeat the
    /// recipients.
    pub max_instances_per_change: usize,
}

impl Limits {
    /// 1000 attendees per component, 1000 components, 100 instances per
    /// change.
    pub const DEFAULT: Self = Self {
        max_attendees: 1000,
        max_components: 1000,
        max_instances_per_change: 100,
    };

    /// The default limits with at most `max` attendees per component.
    pub const fn with_max_attendees(mut self, max: usize) -> Self {
        self.max_attendees = max;
        self
    }

    /// The default limits with at most `max` components.
    pub const fn with_max_components(mut self, max: usize) -> Self {
        self.max_components = max;
        self
    }

    /// The default limits with at most `max` instances per change.
    pub const fn with_max_instances_per_change(mut self, max: usize) -> Self {
        self.max_instances_per_change = max;
        self
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a scheduling operation was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchedulingError {
    /// A precondition failed: one of [`condition`](super::condition) or
    /// of [`crate::caldav::condition`], reported in a `DAV:error` body
    /// with [`status`](Self::status).
    Precondition(Name),
    /// The [`EvalBudget`] ran out; the server answers 507 (Insufficient
    /// Storage) or another 5xx status.
    Exhausted,
}

impl SchedulingError {
    /// The status to answer: 400 (Bad Request) for
    /// `CALDAV:valid-scheduling-message` (RFC 6638 §5.2.1), 403
    /// (Forbidden) for the other preconditions, 507 for an exhausted
    /// budget.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Precondition(name) if *name == super::condition::VALID_SCHEDULING_MESSAGE => {
                StatusCode::BAD_REQUEST
            }
            Self::Precondition(_) => StatusCode::FORBIDDEN,
            Self::Exhausted => StatusCode::INSUFFICIENT_STORAGE,
        }
    }

    /// The precondition, if any.
    pub fn condition(&self) -> Option<&Name> {
        match self {
            Self::Precondition(name) => Some(name),
            Self::Exhausted => None,
        }
    }
}

impl From<EvalError> for SchedulingError {
    fn from(_: EvalError) -> Self {
        Self::Exhausted
    }
}

impl fmt::Display for SchedulingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Precondition(name) => write!(f, "scheduling precondition {name} failed"),
            Self::Exhausted => f.write_str("scheduling past its budget"),
        }
    }
}

impl core::error::Error for SchedulingError {}

/// What becomes of a scheduling message for one recipient, as the
/// [`Resolver`] of the server says.
///
/// Implicit scheduling delivers only to calendar users of the same
/// server (RFC 6638 §11.4); there is no iMIP. A recipient that is not
/// one of them is [`Unknown`](Self::Unknown) and gets the
/// `SCHEDULE-STATUS` 3.7, as `mailto:mike@example.org` in RFC 6638
/// Appendix B.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Delivery {
    /// The server delivers the message to the recipient's Inbox now:
    /// 1.2.
    Delivered,
    /// The server delivers it later, such as from a queue: 1.0.
    Pending,
    /// Not a calendar user of the server: 3.7, not delivered.
    Unknown,
    /// The originator lacks the `CALDAV:schedule-deliver` privilege, or
    /// the sub-privilege for the method, on the recipient's Inbox (RFC
    /// 6638 §6.1): 3.8, not delivered.
    NoPrivilege,
    /// The recipient's server refuses scheduling with the recipient: 5.3,
    /// not delivered.
    Refused,
    /// Delivery failed for a while: 5.1, not delivered.
    Unavailable,
}

impl Delivery {
    /// The `SCHEDULE-STATUS` code (RFC 6638 §3.2.9).
    pub fn status(self) -> ItipStatus {
        match self {
            Self::Delivered => ItipStatus::DELIVERED,
            Self::Pending => ItipStatus::PENDING,
            Self::Unknown => ItipStatus::INVALID_USER,
            Self::NoPrivilege => ItipStatus::NO_AUTHORITY,
            Self::Refused => ItipStatus::NO_SCHEDULING,
            Self::Unavailable => ItipStatus::UNAVAILABLE,
        }
    }

    /// Whether the message goes to the recipient: delivered or pending.
    pub fn is_sent(self) -> bool {
        matches!(self, Self::Delivered | Self::Pending)
    }
}

/// How a server delivers to a calendar user: whether the address is one
/// of its users, whose Inbox accepts messages of the method from the
/// originator (RFC 6638 §6.1, §11.2 item 3). It is asked once for each
/// recipient of each message.
pub trait Resolver {
    /// The delivery of a message of `method` to `recipient`, an address
    /// as the calendar data writes it.
    fn delivery(&mut self, recipient: &str, method: ItipMethod) -> Delivery;
}

impl<F: FnMut(&str, ItipMethod) -> Delivery> Resolver for F {
    fn delivery(&mut self, recipient: &str, method: ItipMethod) -> Delivery {
        self(recipient, method)
    }
}

/// A scheduling message to deliver (RFC 6638 §3.2, RFC 5546): the server
/// puts `calendar` into the scheduling Inbox of each recipient and
/// processes it there ([`Scheduler::deliver`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulingMessage {
    /// The method, as in the `METHOD` of `calendar`.
    pub method: ItipMethod,
    /// The address of the originator: the organizer, or the attendee who
    /// replies.
    pub originator: String,
    /// The addresses of the recipients, as the calendar data writes them;
    /// only those whose [`Delivery`] is sent.
    pub recipients: Vec<String>,
    /// The iTIP message: a `VCALENDAR` with `METHOD`.
    pub calendar: Component,
}

/// What the server does with the resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Store {
    /// Nothing: the resource stays as it is (or absent).
    Keep,
    /// Store this calendar object, which may differ from the one of the
    /// request (`SCHEDULE-STATUS`, `PARTSTAT`, `SEQUENCE`, `DTSTAMP`, the
    /// stored `RANGE` of an override's `RECURRENCE-ID`, the overrides
    /// that an attendee's client removed stored back with the
    /// `VTIMEZONE`s they name), so that the response to the request
    /// carries no strong `ETag` ([`Scheduler::put`]); clients fetch it
    /// again.
    Write(Component),
    /// Delete the resource.
    Delete,
}

/// The result of a scheduling operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// What to store.
    pub store: Store,
    /// Whether the `CALDAV:schedule-tag` of the resource changes (RFC 6638
    /// §3.2.10): always for a change through HTTP; for a delivery, only a
    /// consequential one.
    pub schedule_tag_changes: bool,
    /// The messages to deliver.
    pub messages: Vec<SchedulingMessage>,
}

/// Implicit scheduling (RFC 6638 §3, §4), without I/O, for the calendar
/// collections of one calendar user, the owner, whose
/// `CALDAV:calendar-user-address-set` is [`owner`](Self::owner).
///
/// A server calls [`put`](Self::put) and [`delete`](Self::delete) when a
/// request changes a calendar object resource of the owner (`PUT`,
/// `DELETE`, the destination of `COPY` and `MOVE` and the source of a
/// `MOVE`, §3.2.3), and [`deliver`](Self::deliver) for each message that
/// reaches the owner's Inbox. Each returns what to store and the
/// messages to deliver, with the recipients that the server's
/// [`Resolver`] accepts. The caller does the rest: privileges (§6,
/// §11.2), the other preconditions, storage, the Inbox copies of the
/// messages, the schedule tags, and the choice of the calendar that
/// receives a new attendee copy (§4.3).
///
/// The work is bounded: objects within [`Limits`], and the comparisons,
/// the expansions and the messages written charged to an [`EvalBudget`]
/// (steps for the properties compared and the values read, output bytes
/// for the memory of the messages and copies, each charged before it is
/// made), past which they fail with [`SchedulingError::Exhausted`].
/// Objects near the limits need more than [`EvalBudget::DEFAULT`]
/// ([Limits](super#limits)). Nothing recurses on the data: instances
/// are the components of an object and the values of `EXDATE` and
/// `RDATE`, keyed by what names them, whatever the form they are written
/// in (a date, a floating reading or an instant, RFC 5545 §3.8.4.4); a
/// master is expanded only to check that a value names one of its
/// instances.
#[derive(Clone, Debug)]
pub struct Scheduler<'a> {
    /// The calendar user addresses of the owner.
    pub owner: &'a Addresses,
    /// The time, in UTC, that the messages carry in `DTSTAMP` (§3.2.5).
    pub now: LocalDateTime,
    /// The `PRODID` of the messages.
    pub prodid: &'a str,
    /// The bounds on the objects.
    pub limits: Limits,
}

impl<'a> Scheduler<'a> {
    /// A scheduler for the owner with `owner`'s addresses, at `now`, with
    /// the default [`Limits`].
    pub fn new(owner: &'a Addresses, now: LocalDateTime, prodid: &'a str) -> Self {
        Self {
            owner,
            now,
            prodid,
            limits: Limits::DEFAULT,
        }
    }

    /// The scheduler with `limits`.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Processes the store of `new` where `old` was (none for a new
    /// resource), as RFC 6638 §3.2.3.1 has it: an organizer's create,
    /// change or removal of a scheduling object resource
    /// ([§3.2.1](super#organizer-changes)), or an attendee's
    /// ([§3.2.2](super#attendee-changes)); nothing for calendar object
    /// resources that are not scheduling object resources.
    ///
    /// The [`Outcome`] stores the object with the server's changes and
    /// changes the schedule tag. `new` should have passed
    /// [`validate_object`](crate::caldav::validate_object); a PUT with a
    /// matching `If-Schedule-Tag-Match` passes `new` through
    /// [`merge_attendee_changes`](super::merge_attendee_changes) first.
    ///
    /// What is stored may differ from `new`, for an organizer
    /// (`PARTSTAT`, `SEQUENCE`, `SCHEDULE-STATUS`) as for an attendee
    /// (the stored `SEQUENCE`, `DTSTAMP` and `RANGE` of an override's
    /// `RECURRENCE-ID` kept over the client's, the overrides that the
    /// client removed stored back with the `VTIMEZONE`s they name,
    /// `SCHEDULE-STATUS`): the caller must not answer the `PUT` with a
    /// strong `ETag` (RFC 4791 §5.3.4 forbids one when what is stored is
    /// not the body), but with the new `Schedule-Tag` (RFC 6638
    /// §3.2.10), and without an `ETag` or with a weak one only; the
    /// client fetches the object again.
    pub fn put(
        &self,
        old: Option<&Component>,
        new: &Component,
        resolver: &mut dyn Resolver,
        budget: &mut EvalBudget,
    ) -> Result<Outcome, SchedulingError> {
        let old_object = old
            .map(|o| Object::index(o, &self.limits, budget))
            .transpose()?;
        let new_object = Object::index(new, &self.limits, budget)?;
        let old_role = old_object.as_ref().and_then(|o| o.classify(self.owner));
        let new_role = new_object.classify(self.owner);
        // Only a scheduling object that the change brings is refused for
        // the forms of its RECURRENCE-IDs: the stored one stays as it
        // was accepted, and others are no matter of scheduling.
        if new_role.is_some() {
            new_object.check_forms(budget)?;
        }
        let new_index = Some(&new_object);
        let mut messages = Vec::new();
        let stored = match (&old_role, &new_role) {
            (Some(o), Some(n)) if o.role == Role::Organizer && n.role == Role::Organizer => {
                organizer::change(self, old_object.as_ref(), new_index, resolver, budget)?
            }
            (Some(o), Some(n))
                if matches!(o.role, Role::Attendee(_)) && matches!(n.role, Role::Attendee(_)) =>
            {
                attendee::change(self, old_object.as_ref(), new_index, true, resolver, budget)?
            }
            // An attendee does not make themselves the organizer (§3.2.2.1).
            (Some(o), Some(n))
                if matches!(o.role, Role::Attendee(_)) && n.role == Role::Organizer =>
            {
                return Err(SchedulingError::Precondition(
                    super::condition::ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE,
                ));
            }
            _ => {
                // Remove the old scheduling object resource, if it was
                // one, then create the new one, if it is one.
                if let (Some(role), Some(old)) = (&old_role, &old_object) {
                    let (_, removal) = match role.role {
                        Role::Organizer => {
                            organizer::change(self, Some(old), None, resolver, budget)?
                        }
                        Role::Attendee(_) => {
                            attendee::change(self, Some(old), None, true, resolver, budget)?
                        }
                    };
                    messages.extend(removal);
                }
                match new_role.map(|r| r.role) {
                    Some(Role::Organizer) => {
                        organizer::change(self, None, new_index, resolver, budget)?
                    }
                    Some(Role::Attendee(_)) => {
                        attendee::change(self, None, new_index, true, resolver, budget)?
                    }
                    None => {
                        charge_bytes(budget, size(new))?;
                        (Some(new.clone()), Vec::new())
                    }
                }
            }
        };
        messages.extend(stored.1);
        Ok(Outcome {
            store: stored.0.map_or(Store::Delete, Store::Write),
            schedule_tag_changes: true,
            messages,
        })
    }

    /// Processes the removal of `old` (RFC 6638 §3.2.1.3, §3.2.2.4): a
    /// `CANCEL` to the attendees of an organizer's object; for an
    /// attendee's, a `REPLY` that declines to the organizer, unless
    /// `schedule_reply` is false (`Schedule-Reply: F`, §8.1).
    ///
    /// A removal is never refused for a precondition: a stored object
    /// that the scheduler refuses (past [`Limits`] lowered since it was
    /// stored, or data that it no longer accepts) is removed without
    /// messages, its attendees or organizer not told. Only
    /// [`SchedulingError::Exhausted`] fails.
    pub fn delete(
        &self,
        old: &Component,
        schedule_reply: bool,
        resolver: &mut dyn Resolver,
        budget: &mut EvalBudget,
    ) -> Result<Outcome, SchedulingError> {
        let messages = match self.removal(old, schedule_reply, resolver, budget) {
            Ok(messages) => messages,
            Err(SchedulingError::Precondition(_)) => Vec::new(),
            Err(SchedulingError::Exhausted) => return Err(SchedulingError::Exhausted),
        };
        Ok(Outcome {
            store: Store::Delete,
            schedule_tag_changes: true,
            messages,
        })
    }

    /// The messages of the removal of `old` ([`delete`](Self::delete)).
    fn removal(
        &self,
        old: &Component,
        schedule_reply: bool,
        resolver: &mut dyn Resolver,
        budget: &mut EvalBudget,
    ) -> Result<Vec<SchedulingMessage>, SchedulingError> {
        let object = Object::index(old, &self.limits, budget)?;
        let (_, messages) = match object.classify(self.owner).map(|o| o.role) {
            Some(Role::Organizer) => {
                organizer::change(self, Some(&object), None, resolver, budget)?
            }
            Some(Role::Attendee(_)) => {
                attendee::change(self, Some(&object), None, schedule_reply, resolver, budget)?
            }
            None => (None, Vec::new()),
        };
        Ok(messages)
    }

    /// Processes `message`, an iTIP message delivered to the owner's
    /// Inbox, into `copy`, the owner's scheduling object resource with the
    /// same `UID`, if any (RFC 6638 §4); see
    /// [Processing incoming messages](super#processing-incoming-messages).
    ///
    /// The message is trusted: it is not checked against its originator
    /// (that a `REQUEST` or `CANCEL` comes from the `ORGANIZER`, a `REPLY`
    /// from its `ATTENDEE`). Callers deliver only the messages that a
    /// [`Scheduler`] of the server made ([`Outcome::messages`]), never
    /// one that a client posts or that comes from elsewhere.
    pub fn deliver(
        &self,
        copy: Option<&Component>,
        message: &Component,
        resolver: &mut dyn Resolver,
        budget: &mut EvalBudget,
    ) -> Result<Outcome, SchedulingError> {
        inbox::deliver(self, copy, message, resolver, budget)
    }
}
