//! The client cache's `Cache-Status` member (RFC 9211).

use whitetext_core::HeaderMap;
use whitetext_core::cache_status::{Entry, Forward};

use super::{Handling, Reason};

/// Adds the member of the cache named by `named` (an entry without
/// parameters) for `handling` to `headers`, after those of the caches
/// before.
pub(super) fn add(named: &Entry, handling: Handling, headers: &mut HeaderMap) {
    let mut entry = named.clone();
    match handling {
        Handling::Hit { ttl } => {
            entry.hit = true;
            entry.ttl = Some(ttl);
        }
        Handling::Forwarded {
            reason,
            status,
            ttl,
            stored,
        } => {
            entry.forward = Some(match reason {
                Reason::Bypass => Forward::Bypass,
                Reason::Method => Forward::Method,
                Reason::UriMiss => Forward::UriMiss,
                Reason::VaryMiss => Forward::VaryMiss,
                Reason::Request => Forward::Request,
                Reason::Stale => Forward::Stale,
            });
            entry.forward_status = status;
            entry.ttl = ttl;
            entry.stored = stored;
        }
        Handling::Local => return,
    }
    // The entry has only valid parameters, and a name that was checked.
    let _ = entry.append_to(headers);
}
