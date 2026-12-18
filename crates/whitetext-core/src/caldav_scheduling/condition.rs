//! The preconditions of CalDAV scheduling (RFC 6638 §3.2.4, §4.3.1,
//! §5.2), which a server reports in a `DAV:error` body with
//! [`Condition`].
//!
//! Scheduling also reuses those of CalDAV
//! ([`crate::caldav::condition`]): `CALDAV:valid-calendar-data`,
//! `CALDAV:valid-calendar-object-resource`,
//! `CALDAV:supported-calendar-component`,
//! `CALDAV:supported-calendar-data`, `CALDAV:max-resource-size` and
//! `CALDAV:max-attendees-per-instance`, and `DAV:need-privileges` of
//! RFC 3744 for the [privileges](super#privileges).

use alloc::string::String;

use crate::caldav::name;
use crate::webdav::Condition;
use crate::webdav::xml::Name;

/// `CALDAV:unique-scheduling-object-resource` (§3.2.4.1, 403): another
/// scheduling object resource of the same calendar user, in another
/// calendar collection, has the `UID`; see
/// [`unique_scheduling_object_resource`].
pub const UNIQUE_SCHEDULING_OBJECT_RESOURCE: Name = name("unique-scheduling-object-resource");
/// `CALDAV:same-organizer-in-all-components` (§3.2.4.2, 403): the
/// components of a scheduling object resource do not have the same
/// `ORGANIZER` (with the same `SCHEDULE-AGENT`, §7.1).
pub const SAME_ORGANIZER_IN_ALL_COMPONENTS: Name = name("same-organizer-in-all-components");
/// `CALDAV:allowed-organizer-scheduling-object-change` (§3.2.4.3, 403):
/// an organizer changed the object in a way the server forbids, such as
/// setting the `PARTSTAT` of an attendee (§3.2.1).
pub const ALLOWED_ORGANIZER_SCHEDULING_OBJECT_CHANGE: Name =
    name("allowed-organizer-scheduling-object-change");
/// `CALDAV:allowed-attendee-scheduling-object-change` (§3.2.4.4, 403): an
/// attendee changed the object beyond what §3.2.2.1 allows, or changed
/// its organizer.
pub const ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE: Name =
    name("allowed-attendee-scheduling-object-change");
/// `CALDAV:default-calendar-needed` (§4.3.1.1, 403): a `DELETE` of the
/// default calendar, or a removal of
/// `CALDAV:schedule-default-calendar-URL` that the server refuses.
pub const DEFAULT_CALENDAR_NEEDED: Name = name("default-calendar-needed");
/// `CALDAV:valid-schedule-default-calendar-URL` (§4.3.1.2, 403): a
/// `PROPPATCH` sets `CALDAV:schedule-default-calendar-URL` to something
/// other than a calendar collection of the owner.
pub const VALID_SCHEDULE_DEFAULT_CALENDAR_URL: Name = name("valid-schedule-default-calendar-URL");
/// `CALDAV:valid-scheduling-message` (§5.2.1, 400): the body of a `POST`
/// to an Outbox breaks the rules of RFC 5546 §3.3.2.
pub const VALID_SCHEDULING_MESSAGE: Name = name("valid-scheduling-message");
/// `CALDAV:valid-organizer` (§5.2.2, 403): the `ORGANIZER` of a `POST` to
/// an Outbox is not an address of the Outbox's owner.
pub const VALID_ORGANIZER: Name = name("valid-organizer");

/// The `CALDAV:unique-scheduling-object-resource` condition with the URL
/// of the resource that already uses the `UID`, as §3.2.4.1 recommends.
pub fn unique_scheduling_object_resource(href: impl Into<String>) -> Condition {
    Condition::with_hrefs(UNIQUE_SCHEDULING_OBJECT_RESOURCE, alloc::vec![href.into()])
}
