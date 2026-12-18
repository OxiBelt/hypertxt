//! The plan of a scheduling write (RFC 6638 §3.2, §4): what implicit
//! scheduling stores, delivers to the Inboxes of the recipients and
//! changes in their copies, computed in memory under the hold on the
//! writes before anything is written, then applied.
//!
//! The recipients are the calendar users of the server; each message
//! goes to the Inbox of each, which keeps it, and is processed there
//! into the recipient's copy of the object with its `UID` (a new one in
//! the first of their calendars by name that holds its components). The
//! messages that processing makes (a `REPLY` forwarded to the other
//! attendees, §4.2) are delivered in turn, within [`MAX_DELIVERIES`] in
//! all. Where each recipient's copies are is read once per request, from
//! the `UID` indexes of its calendars, for the `UID`s that the request
//! may look up only ([`Planner::expect`]): those of the objects that it
//! stores or removes, which its messages and the replies they forward
//! carry.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use whitetext_core::caldav::EvalBudget;
use whitetext_core::caldav_scheduling::{
    Delivery, ItipMethod, Outcome, Resolver, Scheduler, SchedulingError, SchedulingMessage, Store,
};
use whitetext_core::icalendar::{self, Budget, Component, LocalDateTime};
use whitetext_core::webdav::Condition;

use super::collection::Collection;
use super::files::{Temporary, temporary_name};
use super::path::DavPath;
use super::scheduling::{PRODID, Scheduling, fresh_tag, set_tag, stored_tag, utc_now};
use super::{Found, Inner, error, status};
use crate::{Body, Response, StatusCode};

/// The overhead of an entry of [`Planner::stored`] besides its texts.
const ENTRY_SIZE: usize = 64;

/// The most deliveries (a message to one recipient) of one request.
pub(super) const MAX_DELIVERIES: usize = 10_000;

/// The budget of the work of one scheduling request: 4 000 000 steps
/// and 32 MiB of output (see `whitetext_core::caldav_scheduling`).
pub(super) const BUDGET: EvalBudget = EvalBudget::new(Budget {
    max_steps: 4_000_000,
    ..Budget::DEFAULT
})
.with_output(32 << 20);

/// The new content of a resource.
#[derive(Clone, Debug)]
enum Content {
    /// Calendar data the server made.
    Calendar(Component),
    /// The body of the request, as sent.
    Raw(Vec<u8>),
    /// None: the resource is removed.
    Removed,
}

/// What a calendar user's Inbox takes.
#[derive(Clone, Copy, Debug)]
struct State {
    delivery: Delivery,
    /// How many more messages it holds.
    room: usize,
}

/// The [`Resolver`] of a plan: the calendar users of the server, whose
/// state was looked up before ([`Planner::prepare`]).
///
/// The addresses of one user that one operation reaches take one place
/// in its Inbox: a message to several of them is written there once
/// ([`Planner::deliver_all`]). An operation that sends one user
/// different messages, at different addresses, may so pass the limit
/// by fewer messages than the user has addresses.
struct Recipients<'p> {
    scheduling: &'p Scheduling,
    states: &'p mut HashMap<usize, State>,
    /// The users that took a place in their Inbox.
    charged: HashSet<usize>,
}

impl<'p> Recipients<'p> {
    fn new(scheduling: &'p Scheduling, states: &'p mut HashMap<usize, State>) -> Self {
        Self {
            scheduling,
            states,
            charged: HashSet::new(),
        }
    }
}

impl Resolver for Recipients<'_> {
    fn delivery(&mut self, recipient: &str, _: ItipMethod) -> Delivery {
        let Some(user) = self.scheduling.user_of(recipient) else {
            return Delivery::Unknown;
        };
        match self.states.get_mut(&user) {
            Some(state) if state.delivery == Delivery::Delivered => {
                if self.charged.contains(&user) {
                    return Delivery::Delivered;
                }
                if state.room == 0 {
                    return Delivery::Refused;
                }
                state.room -= 1;
                self.charged.insert(user);
                Delivery::Delivered
            }
            Some(state) => state.delivery,
            None => Delivery::Unavailable,
        }
    }
}

/// A plan being made.
pub(super) struct Planner<'a> {
    inner: &'a Inner,
    now: LocalDateTime,
    pub(super) budget: EvalBudget,
    states: HashMap<usize, State>,
    calendars: HashMap<usize, Vec<(DavPath, Collection)>>,
    /// The resources changed, in order.
    changes: Vec<(DavPath, Content)>,
    /// Where each resource of `changes` is in it.
    changed: HashMap<DavPath, usize>,
    /// Where each user's copy of each `UID` is, as planned (what
    /// changed since `stored` was read) or as looked up alone.
    copies: HashMap<(usize, String), Option<DavPath>>,
    /// The `UID`s that the request may look up copies of, each with
    /// the order in which it was expected.
    wanted: HashMap<String, usize>,
    /// Where each user's copy of each `UID` of `wanted` is, as stored:
    /// the first object that has it in the calendars of the user, by
    /// name, read from the `UID` indexes once a message reaches the
    /// user. With it, how many `UID`s were expected then, which it
    /// answers for.
    stored: HashMap<usize, (usize, HashMap<String, DavPath>)>,
    /// The bytes that `stored` takes, within the size of the `UID`
    /// index.
    stored_size: usize,
    /// The messages delivered, to write into Inboxes.
    inbox: Vec<(DavPath, String)>,
    deliveries: usize,
}

/// A plan made: what to write and remove.
#[derive(Debug)]
pub(super) struct Plan {
    changes: Vec<(DavPath, Option<Vec<u8>>)>,
    inbox: Vec<(DavPath, String)>,
}

impl Plan {
    /// Takes the change of `path` out of the plan, if it has one: the
    /// content to write, or `None` to remove it.
    pub(super) fn take(&mut self, path: &DavPath) -> Option<Option<Vec<u8>>> {
        let at = self.changes.iter().position(|(p, _)| p == path)?;
        Some(self.changes.remove(at).1)
    }
}

/// The answer to a refused scheduling operation.
pub(super) fn refusal(failure: SchedulingError) -> Response<Body> {
    match failure.condition() {
        Some(name) => error(failure.status(), &[Condition::new(name.clone())]),
        None => status(failure.status()),
    }
}

/// 507 (Insufficient Storage): the work or what it makes is past a limit.
fn exhausted() -> Response<Body> {
    status(StatusCode::INSUFFICIENT_STORAGE)
}

/// The `UID` and component name of the first component of `calendar`
/// other than a `VTIMEZONE`.
pub(super) fn first_component(calendar: &Component) -> Option<(String, String)> {
    let component = calendar.components.iter().find(|c| c.name != "VTIMEZONE")?;
    let uid = component.property("UID")?.value.clone();
    Some((uid, component.name.clone()))
}

impl<'a> Planner<'a> {
    pub(super) fn new(inner: &'a Inner) -> Result<Self, Response<Body>> {
        Ok(Self {
            inner,
            now: utc_now()?,
            budget: BUDGET,
            states: HashMap::new(),
            calendars: HashMap::new(),
            changes: Vec::new(),
            changed: HashMap::new(),
            copies: HashMap::new(),
            wanted: HashMap::new(),
            stored: HashMap::new(),
            stored_size: 0,
            inbox: Vec::new(),
            deliveries: 0,
        })
    }

    /// The scheduler of the user `user`.
    fn scheduler(&self, user: usize) -> Option<Scheduler<'a>> {
        let scheduling = self.inner.scheduling();
        let addresses = &scheduling.user(user)?.addresses;
        Some(Scheduler::new(addresses, self.now, PRODID).with_limits(scheduling.limits))
    }

    /// [`Scheduler::put`] for `owner`.
    pub(super) async fn put(
        &mut self,
        owner: usize,
        old: Option<&Component>,
        new: &Component,
    ) -> Result<Outcome, Response<Body>> {
        self.expect(old.into_iter().chain([new]));
        self.prepare(&[old, Some(new)]).await?;
        let scheduler = self.scheduler(owner).ok_or_else(exhausted)?;
        let mut resolver = Recipients::new(self.inner.scheduling(), &mut self.states);
        scheduler
            .put(old, new, &mut resolver, &mut self.budget)
            .map_err(refusal)
    }

    /// [`Scheduler::delete`] for `owner`.
    pub(super) async fn delete(
        &mut self,
        owner: usize,
        old: &Component,
        reply: bool,
    ) -> Result<Outcome, Response<Body>> {
        self.expect([old]);
        self.prepare(&[Some(old)]).await?;
        let scheduler = self.scheduler(owner).ok_or_else(exhausted)?;
        let mut resolver = Recipients::new(self.inner.scheduling(), &mut self.states);
        scheduler
            .delete(old, reply, &mut resolver, &mut self.budget)
            .map_err(refusal)
    }

    /// Looks up the state of the users that `components` name as
    /// organizer or attendee, which the scheduler may ask about.
    async fn prepare(&mut self, components: &[Option<&Component>]) -> Result<(), Response<Body>> {
        let scheduling = self.inner.scheduling();
        let mut named = Vec::new();
        for calendar in components.iter().flatten() {
            for component in &calendar.components {
                let addresses = component
                    .properties
                    .iter()
                    .filter(|p| p.name == "ATTENDEE" || p.name == "ORGANIZER");
                for property in addresses {
                    if let Some(user) = scheduling.user_of(&property.value)
                        && !self.states.contains_key(&user)
                        && !named.contains(&user)
                    {
                        named.push(user);
                    }
                }
            }
        }
        for user in named {
            let state = self.state(user).await?;
            self.states.insert(user, state);
        }
        Ok(())
    }

    /// Whether the Inbox of `user` takes messages, and how many more:
    /// it must exist, with room, and the user must have a calendar.
    async fn state(&mut self, user: usize) -> Result<State, Response<Body>> {
        let refused = State {
            delivery: Delivery::Refused,
            room: 0,
        };
        let scheduling = self.inner.scheduling();
        let Some(inbox) = scheduling.user(user).map(|u| u.inbox.clone()) else {
            return Ok(refused);
        };
        if !matches!(self.inner.find(&inbox).await, Ok(Found::Collection(_)))
            || self.calendars(user).await?.is_empty()
        {
            return Ok(refused);
        }
        let held = match self.inner.members(&inbox, false).await {
            Ok(members) => members.members.len(),
            Err(_) => return Ok(refused),
        };
        let room = scheduling.max_inbox.saturating_sub(held);
        if room == 0 {
            return Ok(refused);
        }
        Ok(State {
            delivery: Delivery::Delivered,
            room,
        })
    }

    /// The calendars of `user`, read once.
    async fn calendars(&mut self, user: usize) -> Result<&[(DavPath, Collection)], Response<Body>> {
        if !self.calendars.contains_key(&user) {
            let calendars = self.inner.user_calendars(user).await?;
            self.calendars.insert(user, calendars);
        }
        Ok(self.calendars.get(&user).map_or(&[], Vec::as_slice))
    }

    /// The content of `path` as planned, or as stored: `None` when it
    /// is or will be absent, or cannot be read as calendar data.
    pub(super) async fn current(
        &mut self,
        path: &DavPath,
    ) -> Result<Option<Component>, Response<Body>> {
        let planned = self.changed.get(path).and_then(|&i| self.changes.get(i));
        let data = match planned {
            Some((_, Content::Calendar(calendar))) => return Ok(Some(calendar.clone())),
            Some((_, Content::Removed)) => return Ok(None),
            Some((_, Content::Raw(data))) => data.clone(),
            None => match self.inner.read_object(path).await? {
                Some(object) => object.data,
                None => return Ok(None),
            },
        };
        Ok(Component::parse(&data, &icalendar::Limits::DEFAULT).ok())
    }

    /// Plans `content` for `path`.
    fn set(&mut self, path: DavPath, content: Content) {
        let planned = self.changed.get(&path).copied();
        match planned.and_then(|i| self.changes.get_mut(i)) {
            Some((_, old)) => *old = content,
            None => {
                self.changed.insert(path.clone(), self.changes.len());
                self.changes.push((path, content));
            }
        }
    }

    /// Plans the calendar data `calendar` for `path`.
    pub(super) fn write(&mut self, path: DavPath, calendar: Component) {
        self.set(path, Content::Calendar(calendar));
    }

    /// Plans the body `data`, as sent, for `path`.
    pub(super) fn write_raw(&mut self, path: DavPath, data: Vec<u8>) {
        self.set(path, Content::Raw(data));
    }

    /// Plans the removal of `path`.
    pub(super) fn remove(&mut self, path: DavPath) {
        self.set(path, Content::Removed);
    }

    /// The object of a calendar of `user` other than `skip` (a calendar)
    /// and `except` (an object) that has `uid`, if any: as planned, or
    /// in the `UID` indexes.
    pub(super) async fn uid_elsewhere(
        &mut self,
        user: usize,
        uid: &str,
        skip: Option<&DavPath>,
        except: Option<&DavPath>,
    ) -> Result<Option<DavPath>, Response<Body>> {
        let calendars: Vec<(DavPath, Collection)> = self.calendars(user).await?.to_vec();
        for (dir, collection) in calendars {
            if Some(&dir) == skip {
                continue;
            }
            let mut names = Vec::new();
            if let Some(except) = except
                && except.parent().as_ref() == Some(&dir)
                && let Some(name) = except.segments().last()
            {
                names.push(name.as_str());
            }
            let holder = self
                .inner
                .uid_holder(&dir, collection.kind, uid, &names)
                .await?;
            if let Some(name) = holder {
                return Ok(Some(dir.join(&name)));
            }
        }
        Ok(None)
    }

    /// Adds the `UID`s of the components of `calendars` to those whose
    /// copies the request may look up. Expected before the first
    /// delivery, they are read with the users' other copies, once per
    /// user; another is looked up alone, in each calendar of the user.
    pub(super) fn expect<'c>(&mut self, calendars: impl IntoIterator<Item = &'c Component>) {
        for calendar in calendars {
            for component in &calendar.components {
                if let Some(uid) = component.property("UID")
                    && !self.wanted.contains_key(&uid.value)
                {
                    let order = self.wanted.len();
                    self.wanted.insert(uid.value.clone(), order);
                }
            }
        }
    }

    /// Where the copy of `uid` of `user` is, if it has one: as planned,
    /// or as stored.
    async fn find_copy(
        &mut self,
        user: usize,
        uid: &str,
    ) -> Result<Option<DavPath>, Response<Body>> {
        if let Some(found) = self.copies.get(&(user, uid.to_owned())) {
            return Ok(found.clone());
        }
        if !self.stored.contains_key(&user) {
            let stored = self.read_stored(user).await?;
            self.stored.insert(user, (self.wanted.len(), stored));
        }
        let order = self.wanted.get(uid).copied();
        match (order, self.stored.get(&user)) {
            (Some(order), Some((covered, stored))) if order < *covered => {
                Ok(stored.get(uid).cloned())
            }
            _ => {
                // Not read with the others: looked up alone, once.
                let found = self.uid_elsewhere(user, uid, None, None).await?;
                self.known_copy(user, uid, found.clone());
                Ok(found)
            }
        }
    }

    /// Where each copy of `user` of a `UID` that the request expects is:
    /// the first object that has it in the calendars of the user, by
    /// name. Read once for each user that a message reaches, so that a
    /// request that delivers many does not read the calendars again for
    /// each. 507 (Insufficient Storage) past the size of the `UID` index
    /// in all, over the users: the copies of the request's own objects
    /// that they hold, which a calendar removal that many of them attend
    /// may make many.
    async fn read_stored(
        &mut self,
        user: usize,
    ) -> Result<HashMap<String, DavPath>, Response<Body>> {
        let max = self.inner.uids().max_size();
        let mut stored = HashMap::new();
        let calendars: Vec<(DavPath, Collection)> = self.calendars(user).await?.to_vec();
        for (dir, collection) in calendars {
            let named = self
                .inner
                .named_uids(&dir, collection.kind, &self.wanted)
                .await?;
            for (uid, name) in named {
                if stored.contains_key(&uid) {
                    continue;
                }
                let size = ENTRY_SIZE + uid.len() + name.len();
                self.stored_size = self.stored_size.saturating_add(size);
                if self.stored_size > max {
                    return Err(exhausted());
                }
                stored.insert(uid, dir.join(&name));
            }
        }
        Ok(stored)
    }

    /// Records that the copy of `uid` of `user` is at `path`.
    pub(super) fn known_copy(&mut self, user: usize, uid: &str, path: Option<DavPath>) {
        self.copies.insert((user, uid.to_owned()), path);
    }

    /// The calendar of `user` where a new copy of a `component` goes.
    async fn default_calendar(
        &mut self,
        user: usize,
        component: &str,
    ) -> Result<Option<DavPath>, Response<Body>> {
        let calendars = self.calendars(user).await?;
        Ok(calendars.iter().find_map(|(path, collection)| {
            let supports = collection
                .components()
                .is_none_or(|set| set.supports(component));
            supports.then(|| path.clone())
        }))
    }

    /// Delivers `messages` and those that their processing makes.
    pub(super) async fn deliver_all(
        &mut self,
        messages: Vec<SchedulingMessage>,
    ) -> Result<(), Response<Body>> {
        let max = self.inner.ext.max_object_size;
        let mut queue: VecDeque<SchedulingMessage> = messages.into();
        while let Some(message) = queue.pop_front() {
            self.deliveries += 1;
            if self.deliveries > MAX_DELIVERIES {
                return Err(exhausted());
            }
            let text = message
                .calendar
                .to_text()
                .map_err(|_| status(StatusCode::INTERNAL_SERVER_ERROR))?;
            if text.len() as u64 > max {
                return Err(exhausted());
            }
            let Some((uid, component)) = first_component(&message.calendar) else {
                continue;
            };
            let mut reached = HashSet::new();
            for recipient in &message.recipients {
                let scheduling = self.inner.scheduling();
                let Some(user) = scheduling.user_of(recipient) else {
                    continue;
                };
                if !reached.insert(user) {
                    continue;
                }
                self.deliveries += 1;
                if self.deliveries > MAX_DELIVERIES {
                    return Err(exhausted());
                }
                let Some(inbox) = scheduling.user(user).map(|u| u.inbox.clone()) else {
                    continue;
                };
                self.inbox
                    .push((inbox.join(&super::scheduling::fresh_name()), text.clone()));
                let forwarded = self
                    .process(user, &uid, &component, &message.calendar)
                    .await?;
                queue.extend(forwarded);
            }
        }
        Ok(())
    }

    /// Processes `message` into the copy of `uid` of `user` (RFC 6638
    /// §4): a message that the copy refuses is left in the Inbox only.
    async fn process(
        &mut self,
        user: usize,
        uid: &str,
        component: &str,
        message: &Component,
    ) -> Result<Vec<SchedulingMessage>, Response<Body>> {
        let path = self.find_copy(user, uid).await?;
        let copy = match &path {
            Some(path) => self.current(path).await?,
            None => None,
        };
        self.prepare(&[copy.as_ref(), Some(message)]).await?;
        let Some(scheduler) = self.scheduler(user) else {
            return Ok(Vec::new());
        };
        let mut resolver = Recipients::new(self.inner.scheduling(), &mut self.states);
        let outcome =
            match scheduler.deliver(copy.as_ref(), message, &mut resolver, &mut self.budget) {
                Ok(outcome) => outcome,
                Err(SchedulingError::Exhausted) => return Err(exhausted()),
                Err(SchedulingError::Precondition(_)) => return Ok(Vec::new()),
            };
        match outcome.store {
            Store::Write(mut calendar) => {
                let kept = copy.as_ref().and_then(stored_tag);
                let tag = match kept {
                    Some(tag) if !outcome.schedule_tag_changes => tag,
                    _ => fresh_tag(),
                };
                set_tag(&mut calendar, &tag);
                let target = match path {
                    Some(path) => Some(path),
                    None => self
                        .default_calendar(user, component)
                        .await?
                        .map(|dir| dir.join(&super::scheduling::fresh_name())),
                };
                if let Some(target) = target {
                    self.known_copy(user, uid, Some(target.clone()));
                    self.write(target, calendar);
                }
            }
            Store::Delete => {
                if let Some(path) = path {
                    self.known_copy(user, uid, None);
                    self.remove(path);
                }
            }
            Store::Keep => {}
        }
        Ok(outcome.messages)
    }

    /// The plan, once every content is written as text within the
    /// object size limit (else 507, Insufficient Storage).
    pub(super) fn finish(self) -> Result<Plan, Response<Body>> {
        let max = self.inner.ext.max_object_size;
        let mut changes = Vec::with_capacity(self.changes.len());
        for (path, content) in self.changes {
            let data = match content {
                Content::Calendar(calendar) => Some(
                    calendar
                        .to_text()
                        .map_err(|_| status(StatusCode::INTERNAL_SERVER_ERROR))?
                        .into_bytes(),
                ),
                Content::Raw(data) => Some(data),
                Content::Removed => None,
            };
            if data.as_ref().is_some_and(|d| d.len() as u64 > max) {
                return Err(exhausted());
            }
            changes.push((path, data));
        }
        Ok(Plan {
            changes,
            inbox: self.inbox,
        })
    }
}

impl Inner {
    /// Applies `plan`: the changes, then the messages into the Inboxes.
    /// The server writes them whatever the locks on them; a failure to
    /// write one leaves the others.
    pub(super) async fn apply(&self, plan: Plan) {
        for (path, change) in plan.changes {
            match change {
                Some(data) => {
                    let _ = self.write_whole(&path, &data).await;
                }
                None => {
                    if tokio::fs::remove_file(path.file(&self.root)).await.is_ok() {
                        self.record_removed(&path, false);
                        self.dead().remove_tree(&path);
                        self.drop_locks(&path);
                    }
                }
            }
        }
        for (path, text) in plan.inbox {
            let _ = self.write_whole(&path, text.as_bytes()).await;
        }
    }

    /// Writes `data` as the whole content of the file `path`, through a
    /// temporary file renamed over it, and records the change.
    pub(super) async fn write_whole(
        &self,
        path: &DavPath,
        data: &[u8],
    ) -> Result<(), Response<Body>> {
        let created = !matches!(self.find(path).await, Ok(Found::File(_)));
        write_atomic(&path.file(&self.root), data)
            .await
            .map_err(super::io_error)?;
        if created {
            self.dead().remove_tree(path);
        }
        self.record_changed(path);
        Ok(())
    }
}

/// Writes `data` to a new temporary file next to `target`, syncs it and
/// renames it over `target`.
async fn write_atomic(target: &Path, data: &[u8]) -> std::io::Result<()> {
    let temporary = temporary_name(target);
    // Removed if the request is dropped before the rename.
    let mut guard = Temporary(Some(temporary.clone()));
    let written = async {
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .await?;
        tokio::io::AsyncWriteExt::write_all(&mut out, data).await?;
        out.sync_all().await?;
        tokio::fs::rename(&temporary, target).await
    }
    .await;
    guard.0 = None;
    if written.is_err() {
        let _ = tokio::fs::remove_file(&temporary).await;
    }
    written
}
