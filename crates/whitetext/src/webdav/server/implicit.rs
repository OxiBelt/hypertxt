//! Implicit scheduling (RFC 6638 §3.2) on the methods that change
//! calendar object resources: `PUT`, `DELETE`, `COPY` and `MOVE` of the
//! objects of the calendars of a calendar user, with the schedule tags
//! and `If-Schedule-Tag-Match` (§3.2.10, §8.3) and `Schedule-Reply`
//! (§8.1). The caller holds the writes.

use whitetext_core::caldav::condition::VALID_CALENDAR_DATA;
use whitetext_core::caldav_scheduling::Store as Outcome;
use whitetext_core::caldav_scheduling::condition::unique_scheduling_object_resource;
use whitetext_core::caldav_scheduling::{
    ScheduleTag, TagMatch, check_if_schedule_tag_match, classify, merge_attendee_changes,
    parse_schedule_reply,
};
use whitetext_core::icalendar::{self, Component};
use whitetext_core::webdav::{IfHeader, Write};

use super::collection::Kind;
use super::files::Member;
use super::path::DavPath;
use super::plan::{Plan, Planner, first_component, refusal};
use super::scheduling::{ScheduledObject, forbidden, fresh_tag, set_tag};
use super::{ETAG_FIELD, Exchange, Found, Inner, error, etag, status};
use crate::{Body, HeaderMap, HeaderName, HeaderValue, Response, StatusCode};

/// What a scheduling write stores and delivers, and the schedule tag of
/// the resource it leaves, for the `Schedule-Tag` field.
#[derive(Debug)]
pub(super) struct Scheduled {
    pub(super) plan: Plan,
    pub(super) tag: Option<ScheduleTag>,
}

/// The `If-Schedule-Tag-Match` field of a request, its lines joined.
fn tag_field(headers: &HeaderMap) -> Option<Vec<u8>> {
    let mut values = headers
        .get_all(HeaderName::IF_SCHEDULE_TAG_MATCH)
        .peekable();
    values.peek()?;
    let mut joined = Vec::new();
    for (i, value) in values.enumerate() {
        if i > 0 {
            joined.extend_from_slice(b", ");
        }
        joined.extend_from_slice(value.as_bytes());
    }
    Some(joined)
}

/// Evaluates `If-Schedule-Tag-Match` against `current`, the scheduling
/// object resource of the request URI: whether it matched, or the
/// status to answer (400, 412).
fn check_tag(
    field: Option<&[u8]>,
    current: Option<&ScheduledObject>,
) -> Result<bool, Response<Body>> {
    match check_if_schedule_tag_match(field, current.map(|c| &c.tag)) {
        Ok(TagMatch::Matched) => Ok(true),
        Ok(TagMatch::Absent) => Ok(false),
        Err(code) => Err(status(code)),
    }
}

/// The `Schedule-Reply` field (§8.1): true without one.
fn schedule_reply(exchange: &Exchange) -> Result<bool, Response<Body>> {
    match exchange.single(HeaderName::SCHEDULE_REPLY)? {
        Some(value) => {
            parse_schedule_reply(value.as_bytes()).map_err(|_| status(StatusCode::BAD_REQUEST))
        }
        None => Ok(true),
    }
}

fn parse(data: &[u8]) -> Option<Component> {
    Component::parse(data, &icalendar::Limits::DEFAULT).ok()
}

/// Inserts `Schedule-Tag: tag` into `response`.
pub(super) fn insert_tag(response: &mut Response<Body>, tag: &ScheduleTag) {
    if let Ok(value) = HeaderValue::from_vec(tag.to_string().into_bytes()) {
        response
            .headers_mut()
            .insert(HeaderName::SCHEDULE_TAG, value);
    }
}

impl Inner {
    /// The scheduling of a `PUT` of `data` at `path`, an object of a
    /// collection of `kind`, once its checks passed: `None` when it is
    /// not a scheduling object resource of a calendar user, before or
    /// after, and the object is stored as sent.
    pub(super) async fn schedule_put(
        &self,
        path: &DavPath,
        kind: Kind,
        data: &[u8],
        headers: &HeaderMap,
    ) -> Result<Option<Scheduled>, Response<Body>> {
        if !self.schedules() {
            return Ok(None);
        }
        let field = tag_field(headers);
        let owner = path
            .parent()
            .and_then(|dir| self.calendar_owner(&dir, kind));
        let Some(owner) = owner else {
            return match field {
                Some(_) => Err(status(StatusCode::PRECONDITION_FAILED)),
                None => Ok(None),
            };
        };
        let current = self.scheduling_object(path).await?;
        let matched = check_tag(field.as_deref(), current.as_ref())?;
        let mut planner = Planner::new(self)?;
        let old = match &current {
            Some(object) => parse(&object.data),
            None => planner.current(path).await?,
        };
        let new = parse(data).ok_or_else(|| forbidden(VALID_CALENDAR_DATA))?;
        let store = Store {
            owner,
            path,
            old,
            old_scheduling: current.is_some(),
            raw: data,
            merge: matched,
            except: None,
        };
        self.plan_store(planner, store, new).await
    }

    /// Plans the store of `new` (PUT rules, §3.2.3.1).
    async fn plan_store(
        &self,
        mut planner: Planner<'_>,
        store: Store<'_>,
        new: Component,
    ) -> Result<Option<Scheduled>, Response<Body>> {
        let scheduling = self.scheduling();
        let Some(user) = scheduling.user(store.owner) else {
            return Ok(None);
        };
        let addresses = &user.addresses;
        let object =
            classify(&new, addresses, &scheduling.limits, &mut planner.budget).map_err(refusal)?;
        if object.is_none() && !store.old_scheduling {
            return Ok(None);
        }
        if let Some(object) = &object {
            let dir = store.path.parent();
            let other = planner
                .uid_elsewhere(store.owner, &object.uid, dir.as_ref(), store.except)
                .await?;
            if let Some(other) = other {
                let condition = unique_scheduling_object_resource(other.href(false));
                return Err(error(StatusCode::FORBIDDEN, &[condition]));
            }
        }
        let new = match (&store.old, store.merge) {
            (Some(old), true) => merge_attendee_changes(old, &new, addresses, &mut planner.budget)
                .map_err(refusal)?,
            _ => new,
        };
        let outcome = planner.put(store.owner, store.old.as_ref(), &new).await?;
        let path = store.path.clone();
        let mut tag = None;
        match outcome.store {
            Outcome::Write(mut calendar) => match &object {
                Some(object) => {
                    let fresh = fresh_tag();
                    set_tag(&mut calendar, &fresh);
                    planner.known_copy(store.owner, &object.uid, Some(path.clone()));
                    planner.write(path, calendar);
                    tag = Some(fresh);
                }
                None => planner.write_raw(path, store.raw.to_vec()),
            },
            Outcome::Delete => planner.remove(path),
            Outcome::Keep => {}
        }
        planner.deliver_all(outcome.messages).await?;
        Ok(Some(Scheduled {
            plan: planner.finish()?,
            tag,
        }))
    }

    /// Stores what [`schedule_put`](Self::schedule_put) planned for the
    /// `PUT` of `path`, if the locks still let it, then delivers.
    pub(super) async fn commit_scheduled(
        &self,
        path: &DavPath,
        uid: Option<String>,
        created: bool,
        conditions: Option<&IfHeader>,
        scheduled: Scheduled,
    ) -> Result<Response<Body>, Response<Body>> {
        let Scheduled { mut plan, tag } = scheduled;
        let write = if created {
            Write::Create
        } else {
            Write::Content
        };
        self.check_locks(conditions, &[(path, write)])?;
        match plan.take(path) {
            Some(Some(data)) => self.write_whole(path, &data).await?,
            Some(None) if tokio::fs::remove_file(path.file(&self.root)).await.is_ok() => {
                self.record_removed(path, false);
            }
            Some(None) | None => {}
        }
        let mut response = status(if created {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        });
        if let (Ok(metadata), Some(dir), Some(name)) = (
            tokio::fs::metadata(path.file(&self.root)).await,
            path.parent(),
            path.segments().last(),
        ) {
            // What is stored differs from the body (RFC 4791 §5.3.4):
            // no entity tag but for an object stored as sent.
            if tag.is_none()
                && let Ok(value) = HeaderValue::from_vec(etag(&metadata).into_bytes())
            {
                response.headers_mut().insert(ETAG_FIELD, value);
            }
            let member = Member {
                name: name.clone(),
                metadata,
            };
            self.uids().written(&dir, name, uid, &member);
        }
        self.apply(plan).await;
        if let Some(tag) = &tag {
            insert_tag(&mut response, tag);
        }
        Ok(response)
    }

    /// The scheduling of a `DELETE` of `found` (§3.2.3.2): the removal
    /// of a scheduling object resource, or of each of a calendar; `None`
    /// when there is nothing to schedule. Applied once it is removed.
    pub(super) async fn schedule_delete(
        &self,
        exchange: &Exchange,
        found: &Found,
    ) -> Result<Option<Plan>, Response<Body>> {
        if !self.schedules() {
            return Ok(None);
        }
        let field = tag_field(&exchange.head.headers);
        let reply = schedule_reply(exchange)?;
        let path = &exchange.path;
        match found {
            Found::File(_) => {
                let current = self.scheduling_object(path).await?;
                check_tag(field.as_deref(), current.as_ref())?;
                let (Some(current), Some(owner)) = (current, self.object_owner(path).await?) else {
                    return Ok(None);
                };
                let Some(old) = parse(&current.data) else {
                    return Ok(None);
                };
                let mut planner = Planner::new(self)?;
                plan_removal(&mut planner, owner, &old, reply).await?;
                Ok(Some(planner.finish()?))
            }
            Found::Collection(_) => {
                if field.is_some() {
                    return Err(status(StatusCode::PRECONDITION_FAILED));
                }
                let owner = match self.collection(path).await? {
                    Some(collection) => self.calendar_owner(path, collection.kind),
                    None => None,
                };
                let Some(owner) = owner else {
                    return Ok(None);
                };
                let mut planner = Planner::new(self)?;
                let mut input = 0u64;
                for member in self.members(path, true).await?.members {
                    if !member.metadata.is_file() {
                        continue;
                    }
                    let Some(object) = self.read_object(&path.join(&member.name)).await? else {
                        continue;
                    };
                    input = input.saturating_add(object.data.len() as u64);
                    if input > self.ext.max_report_input {
                        return Err(status(StatusCode::INSUFFICIENT_STORAGE));
                    }
                    if let Some(old) = self.scheduling_calendar(owner, &object.data) {
                        plan_removal(&mut planner, owner, &old, reply).await?;
                    }
                }
                Ok(Some(planner.finish()?))
            }
            _ => Ok(None),
        }
    }

    /// The scheduling of a `COPY` or `MOVE` of `from` to `to` (§3.2.3.3,
    /// §3.2.3.4): PUT rules for an object that goes into a calendar of a
    /// calendar user from elsewhere, DELETE rules for one that a `MOVE`
    /// takes out of one, and between calendars a new schedule tag, or a
    /// refusal with `CALDAV:unique-scheduling-object-resource` when the
    /// user would have two. Applied once the transfer is done.
    pub(super) async fn schedule_transfer(
        &self,
        exchange: &Exchange,
        (from, to): (&DavPath, &DavPath),
        source: &Found,
        target: &Found,
        moving: bool,
    ) -> Result<Option<Scheduled>, Response<Body>> {
        if !self.schedules() {
            return Ok(None);
        }
        let field = tag_field(&exchange.head.headers);
        let file = matches!(source, Found::File(_));
        let current = match file {
            true => self.scheduling_object(from).await?,
            false => None,
        };
        check_tag(field.as_deref(), current.as_ref())?;
        let (true, Some(from_dir), Some(to_dir)) = (file, from.parent(), to.parent()) else {
            return Ok(None);
        };
        let from_kind = self.collection(&from_dir).await?.map(|c| c.kind);
        let to_kind = self.collection(&to_dir).await?.map(|c| c.kind);
        let to_owner = to_kind.and_then(|kind| self.calendar_owner(&to_dir, kind));
        let into = to_kind == Some(Kind::Calendar);
        let out_of = from_kind == Some(Kind::Calendar);
        let mut planner = Planner::new(self)?;
        match (out_of, into) {
            (false, true) => {
                let Some(owner) = to_owner else {
                    return Ok(None);
                };
                let Some(object) = self.read_object(from).await? else {
                    return Ok(None);
                };
                let new = parse(&object.data).ok_or_else(|| forbidden(VALID_CALENDAR_DATA))?;
                let replaced = match target {
                    Found::File(_) => self.scheduling_object(to).await?,
                    _ => None,
                };
                let old = match (&replaced, target) {
                    (Some(replaced), _) => parse(&replaced.data),
                    (None, Found::File(_)) => planner.current(to).await?,
                    _ => None,
                };
                let store = Store {
                    owner,
                    path: to,
                    old,
                    old_scheduling: replaced.is_some(),
                    raw: &object.data,
                    merge: false,
                    except: None,
                };
                self.plan_store(planner, store, new).await
            }
            (true, false) if moving => {
                let from_owner = from_kind.and_then(|kind| self.calendar_owner(&from_dir, kind));
                let (Some(owner), Some(current)) = (from_owner, current) else {
                    return Ok(None);
                };
                let Some(old) = parse(&current.data) else {
                    return Ok(None);
                };
                plan_removal(&mut planner, owner, &old, true).await?;
                Ok(Some(Scheduled {
                    plan: planner.finish()?,
                    tag: None,
                }))
            }
            (true, true) => {
                let Some(owner) = to_owner else {
                    return Ok(None);
                };
                let Some(object) = self.read_object(from).await? else {
                    return Ok(None);
                };
                let Some(mut calendar) = self.scheduling_calendar(owner, &object.data) else {
                    return Ok(None);
                };
                if let Some((uid, _)) = first_component(&calendar) {
                    let except = moving.then_some(from);
                    let other = planner
                        .uid_elsewhere(owner, &uid, Some(&to_dir), except)
                        .await?;
                    if let Some(other) = other {
                        let condition = unique_scheduling_object_resource(other.href(false));
                        return Err(error(StatusCode::FORBIDDEN, &[condition]));
                    }
                }
                let tag = fresh_tag();
                set_tag(&mut calendar, &tag);
                planner.write(to.clone(), calendar);
                Ok(Some(Scheduled {
                    plan: planner.finish()?,
                    tag: Some(tag),
                }))
            }
            _ => Ok(None),
        }
    }

    /// Applies what [`schedule_transfer`](Self::schedule_transfer)
    /// planned, if the transfer succeeded wholly, and adds the
    /// `Schedule-Tag` of the destination to its answer.
    pub(super) async fn finish_transfer(
        &self,
        result: Result<Response<Body>, Response<Body>>,
        scheduled: Option<Scheduled>,
    ) -> Result<Response<Body>, Response<Body>> {
        let (mut response, scheduled) = match (result, scheduled) {
            (Ok(response), Some(scheduled)) => (response, scheduled),
            (result, _) => return result,
        };
        if response.status() == StatusCode::MULTI_STATUS {
            return Ok(response);
        }
        self.apply(scheduled.plan).await;
        if let Some(tag) = &scheduled.tag {
            insert_tag(&mut response, tag);
        }
        Ok(response)
    }
}

/// What [`Inner::plan_store`] stores.
struct Store<'p> {
    /// The calendar user that owns the calendar.
    owner: usize,
    /// The object.
    path: &'p DavPath,
    /// The object there now, if any.
    old: Option<Component>,
    /// Whether it is a scheduling object resource of the owner.
    old_scheduling: bool,
    /// The body, stored as sent when it is no scheduling object.
    raw: &'p [u8],
    /// Whether the attendee changes of the server are merged in
    /// (`If-Schedule-Tag-Match` matched).
    merge: bool,
    /// An object not counted against the uniqueness of the `UID`.
    except: Option<&'p DavPath>,
}

/// Plans the removal of `old`, a scheduling object resource of `owner`
/// (§3.2.3.2), and delivers its messages.
async fn plan_removal(
    planner: &mut Planner<'_>,
    owner: usize,
    old: &Component,
    reply: bool,
) -> Result<(), Response<Body>> {
    let outcome = planner.delete(owner, old, reply).await?;
    if let Some((uid, _)) = first_component(old) {
        planner.known_copy(owner, &uid, None);
    }
    planner.deliver_all(outcome.messages).await
}
