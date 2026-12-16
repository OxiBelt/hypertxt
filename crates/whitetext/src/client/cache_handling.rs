//! How the client's cache handled a request, for `Cache-Status` (RFC
//! 9211).

use whitetext_core::cache::CachePolicy;
use whitetext_core::date::HttpDate;

/// Why a stored response could not be found for a request.
#[derive(Clone, Copy, Debug)]
pub(super) enum Miss {
    /// Nothing is stored for its key.
    Uri,
    /// Responses are stored for its key, but `Vary` (or the method)
    /// selected none.
    Vary,
}

/// How the cache handled a request, for `Cache-Status` (RFC 9211 §2).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(feature = "cache-status"),
    allow(dead_code, reason = "read only to write `Cache-Status`")
)]
pub(super) enum Handling {
    /// A stored response answered, fresh or stale (`ttl` seconds of
    /// freshness left, negative when stale).
    Hit { ttl: i64 },
    /// The request went forward.
    Forwarded {
        reason: Reason,
        /// The status of the next hop, when it is not the response's.
        status: Option<u16>,
        ttl: Option<i64>,
        /// Whether the cache keeps a copy of the response to store.
        stored: Option<bool>,
    },
    /// The cache made the response itself (`504` for `only-if-cached`).
    Local,
}

impl Handling {
    pub(super) fn forwarded(reason: Reason) -> Self {
        Self::Forwarded {
            reason,
            status: None,
            ttl: None,
            stored: None,
        }
    }

    /// A response received at `received` for a forwarded request, with
    /// its freshness if it may be stored.
    pub(super) fn received(reason: Reason, policy: &CachePolicy, received: HttpDate) -> Self {
        Self::Forwarded {
            reason,
            status: None,
            ttl: policy.is_storable().then(|| ttl(policy, received)),
            stored: None,
        }
    }

    pub(super) fn with_stored(mut self, kept: bool) -> Self {
        if let Self::Forwarded { stored, .. } = &mut self {
            *stored = Some(kept);
        }
        self
    }
}

/// Why a request went forward (RFC 9211 §2.2).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(feature = "cache-status"),
    allow(dead_code, reason = "read only to write `Cache-Status`")
)]
pub(super) enum Reason {
    /// The request is one the cache does not handle: its own
    /// preconditions or `Range`, or a target it does not store.
    Bypass,
    /// A method the cache does not store responses to.
    Method,
    UriMiss,
    VaryMiss,
    /// A fresh response was stored, but the request asked for more.
    Request,
    Stale,
}

/// The freshness left at `now`, negative when stale.
pub(super) fn ttl(policy: &CachePolicy, now: HttpDate) -> i64 {
    // Both are at most 2^31.
    policy.freshness_lifetime() as i64 - policy.age(now) as i64
}
