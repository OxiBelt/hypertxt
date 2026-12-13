//! Extensible priorities (RFC 9218) in HTTP/2: the priority types of
//! `whitetext-core` and a [`Scheduler`] that orders responses by them.
//!
//! The connection layer tracks the priority of each request a server
//! receives, which
//! [`Connection::stream_priority`](crate::Connection::stream_priority)
//! returns: the request's `Priority` field, replaced by the client's
//! `PRIORITY_UPDATE` frames. Which response sends next is the caller's
//! choice, since the caller moves the data; the scheduler gives a simple
//! order that follows the recommendations of RFC 9218 §10.

use crate::frame::StreamId;
pub use whitetext_core::priority::{Priority, PriorityParams};

/// Orders the responses that have data to send (RFC 9218 §10):
///
/// - more urgent first (lower urgency values);
/// - at the same urgency, non-incremental responses one after the other,
///   in the order of their stream identifiers, which is the order the
///   client sent the requests;
/// - then the incremental ones, sharing the bandwidth: their order turns
///   by one at each call, so each leads in turn.
///
/// At one urgency, incremental responses wait for the non-incremental
/// ones, which §10 notes can delay a client that could use them early;
/// callers that know better can reorder.
#[derive(Clone, Debug, Default)]
pub struct Scheduler {
    round: usize,
}

impl Scheduler {
    /// A scheduler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sorts `ready` into the order in which to send: the first entry
    /// should send first.
    pub fn order(&mut self, ready: &mut [(StreamId, Priority)]) {
        ready.sort_unstable_by_key(|(id, p)| (p.urgency(), p.incremental, *id));
        let mut start = 0;
        while start < ready.len() {
            let (_, p) = ready[start];
            let end = start
                + ready[start..]
                    .iter()
                    .take_while(|(_, q)| {
                        q.urgency() == p.urgency() && q.incremental == p.incremental
                    })
                    .count();
            if p.incremental {
                let len = end - start;
                ready[start..end].rotate_left(self.round % len);
            }
            start = end;
        }
        self.round = self.round.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(u: u8, i: bool) -> Priority {
        Priority::new(u, i).unwrap()
    }

    fn ids(ready: &[(StreamId, Priority)]) -> Vec<u32> {
        ready.iter().map(|(id, _)| id.value()).collect()
    }

    #[test]
    fn urgency_then_request_order_then_round_robin() {
        let mut s = Scheduler::new();
        let mut ready: Vec<_> = [
            (9, p(3, true)),
            (1, p(7, false)),
            (7, p(3, false)),
            (5, p(3, true)),
            (3, p(0, false)),
            (11, p(3, true)),
            (13, p(3, false)),
        ]
        .into_iter()
        .map(|(id, p)| (StreamId::new(id).unwrap(), p))
        .collect();
        s.order(&mut ready);
        assert_eq!(ids(&ready), [3, 7, 13, 5, 9, 11, 1]);
        s.order(&mut ready);
        assert_eq!(ids(&ready), [3, 7, 13, 9, 11, 5, 1]);
        s.order(&mut ready);
        assert_eq!(ids(&ready), [3, 7, 13, 11, 5, 9, 1]);
        s.order(&mut ready);
        assert_eq!(ids(&ready), [3, 7, 13, 5, 9, 11, 1]);
        s.order(&mut []);
    }
}
