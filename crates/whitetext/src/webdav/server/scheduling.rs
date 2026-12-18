//! CalDAV scheduling (RFC 6638): the calendar users of the server, their
//! scheduling Inbox and Outbox, the properties of scheduling, and the
//! schedule tags of scheduling object resources.
//!
//! A calendar user is a set of calendar user addresses and a calendar
//! home; its calendars are the calendar collections that are members of
//! the home, its Inbox and Outbox the members `inbox` and `outbox` of
//! the home. The schedule tag of a scheduling object resource is kept in
//! the object itself, as the `VCALENDAR` property [`TAG_PROPERTY`].

use std::collections::HashMap;
use std::fs::Metadata;
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::caldav::EvalBudget;
use whitetext_core::caldav::condition::MAX_RESOURCE_SIZE;
use whitetext_core::caldav_scheduling::property::{
    CALENDAR_USER_ADDRESS_SET, SCHEDULE_DEFAULT_CALENDAR_URL, SCHEDULE_INBOX_URL,
    SCHEDULE_OUTBOX_URL, SCHEDULE_TAG, calendar_user_address_set_element, href_property_element,
    schedule_default_calendar_url_element, schedule_tag_element,
};
use whitetext_core::caldav_scheduling::{
    Addresses, Limits, SCHEDULE_INBOX, SCHEDULE_OUTBOX, ScheduleTag, address_key, classify,
};
use whitetext_core::icalendar::{self, Component, LocalDateTime, Property};
use whitetext_core::webdav::xml::Name;
use whitetext_core::webdav::{Condition, PropFind};

use super::collection::{Collection, Kind};
use super::config::configured;
use super::live::{Facts, Live, Parents, wants};
use super::path::DavPath;
use super::{FileSystem, Inner, error, status};
use crate::{Body, Response, StatusCode};

/// The `VCALENDAR` property that holds the schedule tag of a scheduling
/// object resource (RFC 6638 §3.2.10), set by the server on each write.
pub(super) const TAG_PROPERTY: &str = "X-WHITETEXT-SCHEDULE-TAG";

/// The `PRODID` of the messages and busy time the server makes.
pub(super) const PRODID: &str = "-//whitetext//CalDAV server//EN";

/// The member of a calendar home that is its user's Inbox.
const INBOX: &str = "inbox";
/// The member of a calendar home that is its user's Outbox.
const OUTBOX: &str = "outbox";

/// A calendar user of the server.
#[derive(Debug)]
pub(super) struct CalendarUser {
    pub(super) addresses: Addresses,
    pub(super) home: DavPath,
    pub(super) inbox: DavPath,
    pub(super) outbox: DavPath,
}

impl CalendarUser {
    fn new(home: DavPath, addresses: &[String]) -> Self {
        Self {
            addresses: Addresses::new(addresses.iter().cloned()),
            inbox: home.join(INBOX),
            outbox: home.join(OUTBOX),
            home,
        }
    }
}

/// The calendar users of a server and the limits of scheduling.
#[derive(Debug)]
pub(super) struct Scheduling {
    /// The addresses of the principal, from `with_scheduling`.
    principal: Option<Vec<String>>,
    /// The calendar home of the principal.
    principal_home: Option<DavPath>,
    /// The other calendar users, from `with_calendar_user`.
    others: Vec<(DavPath, Vec<String>)>,
    /// The users: the principal's first, when it has a home.
    users: Vec<CalendarUser>,
    /// Whether the first user is the principal's.
    has_principal: bool,
    /// The user of each address, by [`address_key`]: the first that
    /// has it.
    by_address: HashMap<String, usize>,
    pub(super) limits: Limits,
    pub(super) max_inbox: usize,
}

impl Scheduling {
    pub(super) fn new() -> Self {
        Self {
            principal: None,
            principal_home: None,
            others: Vec::new(),
            users: Vec::new(),
            has_principal: false,
            by_address: HashMap::new(),
            limits: Limits::DEFAULT,
            max_inbox: 1000,
        }
    }

    /// Whether any calendar user is configured.
    pub(super) fn any(&self) -> bool {
        !self.users.is_empty()
    }

    pub(super) fn set_principal_home(&mut self, home: Option<&DavPath>) {
        self.principal_home = home.cloned();
        self.rebuild();
    }

    fn rebuild(&mut self) {
        self.users.clear();
        self.by_address.clear();
        self.has_principal = false;
        if let (Some(addresses), Some(home)) = (&self.principal, &self.principal_home) {
            self.users.push(CalendarUser::new(home.clone(), addresses));
            self.has_principal = true;
        }
        for (home, addresses) in &self.others {
            self.users.push(CalendarUser::new(home.clone(), addresses));
        }
        for (i, user) in self.users.iter().enumerate() {
            for address in user.addresses.as_slice() {
                self.by_address.entry(address_key(address)).or_insert(i);
            }
        }
    }

    /// The user `i`.
    pub(super) fn user(&self, i: usize) -> Option<&CalendarUser> {
        self.users.get(i)
    }

    /// The user with the calendar user address `address`.
    pub(super) fn user_of(&self, address: &str) -> Option<usize> {
        self.by_address.get(&address_key(address)).copied()
    }

    /// The user whose calendar `collection` may be: one whose home holds
    /// it as a member.
    pub(super) fn owner_of(&self, collection: &DavPath) -> Option<usize> {
        let home = collection.parent()?;
        self.users.iter().position(|user| user.home == home)
    }

    /// The user whose Inbox (`true`) or Outbox (`false`) is `path`.
    pub(super) fn mailbox(&self, path: &DavPath) -> Option<(usize, bool)> {
        self.users.iter().enumerate().find_map(|(i, user)| {
            if user.inbox == *path {
                Some((i, true))
            } else if user.outbox == *path {
                Some((i, false))
            } else {
                None
            }
        })
    }

    /// Whether `path` is an Inbox or Outbox or below one.
    pub(super) fn in_mailbox(&self, path: &DavPath) -> bool {
        self.users
            .iter()
            .any(|user| path.starts_with(&user.inbox) || path.starts_with(&user.outbox))
    }

    /// Whether `path` is in a calendar home or holds one.
    pub(super) fn near_home(&self, path: &DavPath) -> bool {
        self.users
            .iter()
            .any(|user| path.starts_with(&user.home) || user.home.starts_with(path))
    }

    /// The users whose calendar home is `path` or below it.
    pub(super) fn homes_below(&self, path: &DavPath) -> Vec<usize> {
        let users = self.users.iter().enumerate();
        users
            .filter(|(_, user)| user.home.starts_with(path))
            .map(|(i, _)| i)
            .collect()
    }

    /// The principal's user, if scheduling is on for it.
    fn principal_user(&self) -> Option<&CalendarUser> {
        self.users.first().filter(|_| self.has_principal)
    }
}

impl FileSystem {
    /// Turns on CalDAV scheduling (RFC 6638, feature
    /// `caldav-scheduling`) for the principal of
    /// [`with_principal`](Self::with_principal), whose calendar user
    /// addresses are `addresses` (such as `mailto:cyrus@example.com`),
    /// with its calendar home of
    /// [`with_calendar_home`](Self::with_calendar_home); with
    /// [`with_caldav`](Self::with_caldav). See
    /// [Scheduling](Self#scheduling).
    ///
    /// The principal gets the `CALDAV:calendar-user-address-set`,
    /// `CALDAV:schedule-inbox-URL` and `CALDAV:schedule-outbox-URL`
    /// properties; its Inbox and Outbox are the members `inbox/` and
    /// `outbox/` of the calendar home, which the application makes as
    /// plain collections, as it makes the home.
    #[cfg(feature = "caldav-scheduling")]
    pub fn with_scheduling(mut self, addresses: &[&str]) -> Self {
        let scheduling = &mut self.inner_mut().ext.scheduling;
        scheduling.principal = Some(addresses.iter().map(|a| (*a).to_owned()).collect());
        scheduling.rebuild();
        self
    }

    /// Adds another calendar user of the server, with the calendar
    /// `home` (such as `/calendars/bernard/`) and the calendar user
    /// `addresses`, to which implicit scheduling delivers and whose busy
    /// time an Outbox `POST` reports; its calendars, Inbox and Outbox are
    /// found as those of the principal
    /// ([`with_scheduling`](Self::with_scheduling)). It has no principal
    /// resource. An address of two users is the first one's; a `home`
    /// with names the server refuses adds nothing.
    #[cfg(feature = "caldav-scheduling")]
    pub fn with_calendar_user(mut self, home: &str, addresses: &[&str]) -> Self {
        if let Some(home) = configured(home) {
            let scheduling = &mut self.inner_mut().ext.scheduling;
            let addresses = addresses.iter().map(|a| (*a).to_owned()).collect();
            scheduling.others.push((home, addresses));
            scheduling.rebuild();
        }
        self
    }

    /// Sets how many `ATTENDEE`s a component of a scheduling object
    /// resource, and how many recipients a busy time request, may have,
    /// 1000 by default; past it, the write or the request is refused
    /// with `CALDAV:max-attendees-per-instance` (403).
    #[cfg(feature = "caldav-scheduling")]
    pub fn with_max_attendees(mut self, max: usize) -> Self {
        let scheduling = &mut self.inner_mut().ext.scheduling;
        scheduling.limits = scheduling.limits.with_max_attendees(max.max(1));
        self
    }

    /// Sets how many messages a scheduling Inbox holds, 1000 by default:
    /// a message to a calendar user whose Inbox is full is not
    /// delivered, and the `SCHEDULE-STATUS` of the recipient is 5.3
    /// (RFC 6638 §3.2.9).
    #[cfg(feature = "caldav-scheduling")]
    pub fn with_max_inbox_messages(mut self, max: usize) -> Self {
        self.inner_mut().ext.scheduling.max_inbox = max;
        self
    }
}

/// A new schedule tag, unique in this process and unlikely to repeat one
/// of an earlier run.
pub(super) fn fresh_tag() -> ScheduleTag {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let text = format!("{nanos:x}-{:x}", super::unique());
    ScheduleTag::new(&text).unwrap_or_else(|_| unreachable!("hexadecimal digits"))
}

/// A new name for a resource the server makes: an Inbox message or a
/// copy of a recipient.
pub(super) fn fresh_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{nanos:x}-{:x}.ics", super::unique())
}

/// The schedule tag that `calendar` holds, if any.
pub(super) fn stored_tag(calendar: &Component) -> Option<ScheduleTag> {
    ScheduleTag::new(calendar.property(TAG_PROPERTY)?.value.trim()).ok()
}

/// Sets the schedule tag of `calendar` to `tag`.
pub(super) fn set_tag(calendar: &mut Component, tag: &ScheduleTag) {
    calendar.properties.retain(|p| p.name != TAG_PROPERTY);
    let at = calendar
        .properties
        .iter()
        .position(|p| p.name == "PRODID")
        .map_or(calendar.properties.len(), |i| i + 1);
    let property = Property::new(TAG_PROPERTY, tag.as_str());
    calendar.properties.insert(at, property);
}

/// The time now, in UTC.
pub(super) fn utc_now() -> Result<LocalDateTime, Response<Body>> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    LocalDateTime::from_seconds(seconds).ok_or_else(|| status(StatusCode::INTERNAL_SERVER_ERROR))
}

/// A scheduling object resource read from its file.
pub(super) struct ScheduledObject {
    pub(super) data: Vec<u8>,
    pub(super) metadata: Metadata,
    pub(super) tag: ScheduleTag,
}

impl Inner {
    /// The scheduling configuration.
    pub(super) fn scheduling(&self) -> &Scheduling {
        &self.ext.scheduling
    }

    /// The user that owns the calendar collection `collection`, if it is
    /// one of a user's calendars and scheduling is on.
    pub(super) fn calendar_owner(&self, collection: &DavPath, kind: Kind) -> Option<usize> {
        if !self.schedules() || kind != Kind::Calendar {
            return None;
        }
        self.scheduling().owner_of(collection)
    }

    /// Refuses with 403 (Forbidden) a write at `path` within an Inbox or
    /// Outbox, which hold only what the server delivers; `itself`
    /// allows the write of the Inbox or Outbox itself (a plain `MKCOL`).
    pub(super) fn check_mailbox_write(
        &self,
        path: &DavPath,
        itself: bool,
    ) -> Result<(), Response<Body>> {
        if !self.schedules() || !self.scheduling().in_mailbox(path) {
            return Ok(());
        }
        if itself && self.scheduling().mailbox(path).is_some() {
            return Ok(());
        }
        Err(status(StatusCode::FORBIDDEN))
    }

    /// The calendars of the user `user`: the calendar collections that
    /// are members of its home, by name. None without a home.
    pub(super) async fn user_calendars(
        &self,
        user: usize,
    ) -> Result<Vec<(DavPath, Collection)>, Response<Body>> {
        let Some(home) = self.scheduling().user(user).map(|u| u.home.clone()) else {
            return Ok(Vec::new());
        };
        if !matches!(self.find(&home).await?, super::Found::Collection(_)) {
            return Ok(Vec::new());
        }
        let mut calendars = Vec::new();
        for member in self.members(&home, true).await?.members {
            if !member.metadata.is_dir() {
                continue;
            }
            let path = home.join(&member.name);
            if let Some(collection) = self.collection(&path).await?
                && collection.kind == Kind::Calendar
            {
                calendars.push((path, collection));
            }
        }
        Ok(calendars)
    }

    /// Reads `path`, an object of a calendar of a user, and returns it if
    /// it is a scheduling object resource of the user, with its tag.
    pub(super) async fn scheduling_object(
        &self,
        path: &DavPath,
    ) -> Result<Option<ScheduledObject>, Response<Body>> {
        let Some(owner) = self.object_owner(path).await? else {
            return Ok(None);
        };
        let Some(object) = self.read_object(path).await? else {
            return Ok(None);
        };
        let Some(calendar) = self.scheduling_calendar(owner, &object.data) else {
            return Ok(None);
        };
        let tag = stored_tag(&calendar).unwrap_or_else(|| etag_tag(&object.metadata));
        Ok(Some(ScheduledObject {
            data: object.data,
            metadata: object.metadata,
            tag,
        }))
    }

    /// The user that owns the calendar holding the object `path`.
    pub(super) async fn object_owner(
        &self,
        path: &DavPath,
    ) -> Result<Option<usize>, Response<Body>> {
        if !self.schedules() {
            return Ok(None);
        }
        let Some(dir) = path.parent() else {
            return Ok(None);
        };
        if self.scheduling().owner_of(&dir).is_none() {
            return Ok(None);
        }
        Ok(match self.collection(&dir).await? {
            Some(collection) => self.calendar_owner(&dir, collection.kind),
            None => None,
        })
    }

    /// `data` parsed, if it is a scheduling object resource of `owner`.
    pub(super) fn scheduling_calendar(&self, owner: usize, data: &[u8]) -> Option<Component> {
        let calendar = Component::parse(data, &icalendar::Limits::DEFAULT).ok()?;
        self.is_scheduling(owner, &calendar).then_some(calendar)
    }

    /// Whether `calendar` is a scheduling object resource of `owner`.
    pub(super) fn is_scheduling(&self, owner: usize, calendar: &Component) -> bool {
        let Some(user) = self.scheduling().user(owner) else {
            return false;
        };
        let mut budget = EvalBudget::DEFAULT;
        let limits = &self.scheduling().limits;
        matches!(
            classify(calendar, &user.addresses, limits, &mut budget),
            Ok(Some(_))
        )
    }

    /// Adds to `facts` what the scheduling properties of `path` need.
    pub(super) async fn scheduling_facts(
        &self,
        path: &DavPath,
        collection: bool,
        request: &PropFind,
        facts: &mut Facts,
        parents: &mut Parents,
    ) -> Result<(), Response<Body>> {
        if !self.schedules() || matches!(request, PropFind::PropName) {
            return Ok(());
        }
        if !collection && wants(request, &SCHEDULE_TAG) && self.object_owner(path).await?.is_some()
        {
            // The objects read count as those of a report.
            let size = tokio::fs::symlink_metadata(path.file(&self.root))
                .await
                .map_or(0, |m| m.len());
            parents.read = parents.read.saturating_add(size);
            if parents.read > self.ext.max_report_input {
                return Err(status(StatusCode::INSUFFICIENT_STORAGE));
            }
            facts.schedule_tag = self.scheduling_object(path).await?.map(|o| o.tag);
        }
        if collection
            && wants(request, &SCHEDULE_DEFAULT_CALENDAR_URL)
            && let Some((_, true)) = self.scheduling().mailbox(path)
        {
            facts.default_calendar = true;
        }
        Ok(())
    }

    /// Adds the scheduling properties of `path` to `live`, and the types
    /// of an Inbox or Outbox to `types`.
    pub(super) fn scheduling_properties(
        &self,
        path: &DavPath,
        facts: &Facts,
        live: &mut Live,
        types: &mut Vec<Name>,
    ) {
        if !self.schedules() {
            return;
        }
        let scheduling = self.scheduling();
        if let (Some(user), Some(principal)) = (scheduling.principal_user(), &self.ext.principal)
            && principal == path
        {
            live.named
                .push(calendar_user_address_set_element(user.addresses.as_slice()));
            live.named.push(href_property_element(
                SCHEDULE_INBOX_URL,
                &user.inbox.href(true),
            ));
            live.named.push(href_property_element(
                SCHEDULE_OUTBOX_URL,
                &user.outbox.href(true),
            ));
        }
        match scheduling.mailbox(path) {
            Some((_, true)) => {
                types.push(SCHEDULE_INBOX);
                // No default calendar (RFC 6638 §9.2): the server
                // chooses where new copies go, and no calendar is kept
                // from removal (§4.3).
                if facts.default_calendar {
                    live.named.push(schedule_default_calendar_url_element(None));
                }
            }
            Some((_, false)) => types.push(SCHEDULE_OUTBOX),
            None => {}
        }
        if let Some(tag) = &facts.schedule_tag {
            live.named.push(schedule_tag_element(tag));
        }
    }

    /// Whether `name` is a protected property of scheduling.
    pub(super) fn scheduling_protects(&self, name: &Name) -> bool {
        self.schedules()
            && [
                CALENDAR_USER_ADDRESS_SET,
                SCHEDULE_INBOX_URL,
                SCHEDULE_OUTBOX_URL,
                SCHEDULE_DEFAULT_CALENDAR_URL,
                SCHEDULE_TAG,
            ]
            .contains(name)
    }
}

/// The schedule tag of an object stored without one: from its entity
/// tag, which changes with each write.
fn etag_tag(metadata: &Metadata) -> ScheduleTag {
    let etag = super::etag(metadata);
    ScheduleTag::parse(etag.as_bytes()).unwrap_or_else(|_| fresh_tag())
}

/// 403 (Forbidden) with the precondition `name`.
pub(super) fn forbidden(name: Name) -> Response<Body> {
    error(StatusCode::FORBIDDEN, &[Condition::new(name)])
}

/// 403 (Forbidden) with `CALDAV:max-resource-size`.
pub(super) fn too_large() -> Response<Body> {
    forbidden(MAX_RESOURCE_SIZE)
}
