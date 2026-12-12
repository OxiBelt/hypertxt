//! Extensible priorities (RFC 9218) on a connection: the
//! `SETTINGS_NO_RFC7540_PRIORITIES` setting, `PRIORITY_UPDATE` frames and
//! the priority of each stream a server answers.

use std::collections::BTreeMap;

use hypertxt_core::priority::{Priority, PriorityParams};

use super::stream::Half;
use super::{Connection, ConnectionError, Event, Role, SendError};
use crate::frame::{self, ErrorCode, FrameError, PriorityUpdate, StreamId, Unknown};

/// The most priorities kept from `PRIORITY_UPDATE` frames for streams not
/// open yet: a local bound below `max_concurrent_streams`, which may be
/// large (RFC 9218 §7 leaves it to implementations). Beyond it, only the
/// stream identifier is kept, so that the §7.1 limit still counts it.
const MAX_IDLE_UPDATES: usize = 128;

/// What a connection keeps for priorities.
#[derive(Debug, Default)]
pub(super) struct Priorities {
    /// The latest `PRIORITY_UPDATE` for each stream the client has not
    /// opened yet (§7), which the server applies once it opens.
    /// `None` for streams beyond `MAX_IDLE_UPDATES`.
    idle: BTreeMap<StreamId, Option<Priority>>,
    /// How many entries of `idle` hold a priority.
    kept: usize,
    /// The peer's `SETTINGS_NO_RFC7540_PRIORITIES`, once its first
    /// `SETTINGS` arrived.
    peer_no_rfc7540: Option<bool>,
}

impl Connection {
    /// Handles an extension frame: `PRIORITY_UPDATE` (RFC 9218 §7.1).
    /// Other unknown frames are ignored (RFC 9113 §4.1).
    pub(super) fn on_extension_frame(&mut self, u: Unknown<'_>) -> Result<(), ConnectionError> {
        let Some(update) = PriorityUpdate::decode(&u) else {
            return Ok(());
        };
        let update = match update {
            Ok(update) => update,
            Err(FrameError::Connection { code, reason }) => return Err(self.fail(code, reason)),
            Err(FrameError::Stream { code, reason, .. }) => return Err(self.fail(code, reason)),
        };
        if self.role == Role::Client {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "server sent PRIORITY_UPDATE"));
        }
        let id = update.prioritized_stream_id;
        if id.is_server_initiated() {
            // Push streams are never promised here, so the stream is an
            // idle push stream (§7.1).
            return Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "PRIORITY_UPDATE for an idle push stream",
            ));
        }
        // A value that is not a Dictionary may be a connection error
        // (§7); the frame is ignored instead.
        let Ok(params) = PriorityParams::parse(update.field_value) else {
            return Ok(());
        };
        // The frame carries every parameter: missing ones are defaults.
        let priority = params.or_default();
        if let Some(s) = self.streams.get_mut(&id) {
            // Streams whose response is sent can be ignored (§7.1).
            if !s.reset && s.send != Half::Closed {
                self.update_priority(id, priority);
            }
            return Ok(());
        }
        if id <= self.last_peer_id {
            // Closed.
            return Ok(());
        }
        let known = self.priorities.idle.contains_key(&id);
        let idle = self.priorities.idle.len() + usize::from(!known);
        let active = self.open_streams(Role::Client) as usize;
        if idle + active > self.config.max_concurrent_streams as usize {
            return Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "PRIORITY_UPDATE for more streams than the concurrency limit",
            ));
        }
        let slot = self.priorities.idle.entry(id).or_default();
        if slot.is_some() {
            *slot = Some(priority);
        } else if self.priorities.kept < MAX_IDLE_UPDATES {
            *slot = Some(priority);
            self.priorities.kept += 1;
        }
        Ok(())
    }

    /// Forgets the updates of streams up to `id`, which opens now or was
    /// skipped, and returns the one for `id`.
    pub(super) fn take_idle_priority(&mut self, id: StreamId) -> Option<Priority> {
        let found = self.priorities.idle.remove(&id);
        let rest = self.priorities.idle.split_off(&id);
        // What is left below `id` goes, at a cost of one step per entry.
        let gone = core::mem::replace(&mut self.priorities.idle, rest);
        let removed = gone.values().flatten().count() + usize::from(found.flatten().is_some());
        self.priorities.kept -= removed;
        found.flatten()
    }

    /// Sets the priority of a stream that a request opened: `field`, the
    /// request's `Priority` field, unless a `PRIORITY_UPDATE` came first
    /// (§7), which is then reported after the request.
    pub(super) fn init_priority(
        &mut self,
        id: StreamId,
        field: Priority,
        update: Option<Priority>,
    ) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.priority = field;
        }
        if let Some(priority) = update {
            self.update_priority(id, priority);
        }
    }

    /// Sets the priority of an open stream and reports it. A stream has at
    /// most one `Event::PriorityUpdate` queued, which reports its latest
    /// priority when polled, so a flood of updates costs no memory.
    fn update_priority(&mut self, id: StreamId, priority: Priority) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.priority = priority;
        if !s.priority_queued {
            s.priority_queued = true;
            self.push_event(Event::PriorityUpdate {
                stream_id: id,
                priority,
            });
        }
    }

    /// Completes a polled `Event::PriorityUpdate` with the stream's latest
    /// priority; false when the stream is gone, which makes it moot.
    pub(super) fn polled_priority(&mut self, id: StreamId, priority: &mut Priority) -> bool {
        let Some(s) = self.streams.get_mut(&id) else {
            return false;
        };
        s.priority_queued = false;
        *priority = s.priority;
        true
    }

    /// Records the peer's `SETTINGS_NO_RFC7540_PRIORITIES`, which must keep
    /// the value of the peer's first `SETTINGS` (RFC 9218 §2.1).
    pub(super) fn on_no_rfc7540_priorities(&mut self, value: u32) -> Result<(), ConnectionError> {
        let value = value == 1;
        match self.priorities.peer_no_rfc7540 {
            Some(old) if old != value && self.peer_settings_seen => Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "SETTINGS_NO_RFC7540_PRIORITIES changed",
            )),
            _ => {
                self.priorities.peer_no_rfc7540 = Some(value);
                Ok(())
            }
        }
    }

    /// After the peer's first `SETTINGS`, an absent
    /// `SETTINGS_NO_RFC7540_PRIORITIES` counts as 0.
    pub(super) fn settle_no_rfc7540_priorities(&mut self) {
        self.priorities.peer_no_rfc7540.get_or_insert(false);
    }

    /// Whether the peer sent `SETTINGS_NO_RFC7540_PRIORITIES` 1 (RFC 9218
    /// §2.1): it ignores the priority signals of RFC 7540. A client that
    /// learns that a server did not (false once
    /// [`peer_settings_received`](Self::peer_settings_received)) should
    /// stop sending `PRIORITY_UPDATE` and keep to the `Priority` field
    /// (§2.1.1).
    pub fn peer_ignores_rfc7540_priorities(&self) -> bool {
        self.priorities.peer_no_rfc7540 == Some(true)
    }

    /// The priority of a stream a request opened (server only): the
    /// request's `Priority` field, replaced by each `PRIORITY_UPDATE` of
    /// the client (RFC 9218 §5, §7). `None` for streams that are not open.
    /// [`Scheduler`](crate::priority::Scheduler) orders responses by it.
    pub fn stream_priority(&self, stream_id: StreamId) -> Option<Priority> {
        if self.role != Role::Server {
            return None;
        }
        self.streams
            .get(&stream_id)
            .filter(|s| !s.reset)
            .map(|s| s.priority)
    }

    /// Asks the server for `priority` for the response on `stream_id`
    /// (client only) with a `PRIORITY_UPDATE` frame (RFC 9218 §7.1), as
    /// the request's `Priority` field does when the request is sent.
    /// `stream_id` is a stream this client opened and still receives on.
    pub fn send_priority_update(
        &mut self,
        stream_id: StreamId,
        priority: Priority,
    ) -> Result<(), SendError> {
        if self.role != Role::Client {
            return Err(SendError::WrongRole);
        }
        if self.error.is_some() || self.state == super::State::Closed {
            return Err(SendError::Closed);
        }
        let open = self
            .streams
            .get(&stream_id)
            .is_some_and(|s| !s.reset && s.recv != Half::Closed);
        if !open {
            return Err(SendError::InvalidStream);
        }
        let value = priority.serialize();
        // The stream is not 0 and the value is a few octets.
        let _ = frame::encode_priority_update(&mut self.send_buf, stream_id, value.as_bytes());
        Ok(())
    }
}
