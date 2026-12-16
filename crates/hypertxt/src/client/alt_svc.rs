//! The alternative services that servers advertised to a client (RFC
//! 7838): from `Alt-Svc` response fields and, over HTTP/2, `ALTSVC`
//! frames. They are kept, not used: a client may connect to an
//! alternative only with reasonable assurance that it speaks for the
//! origin, such as a TLS certificate (§2.1).

use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use whitetext_core::alt_svc::{AltSvc, Alternative, Cache};
use whitetext_core::{HeaderName, ResponseHead};

use super::pool::Key;

/// The cache of a client, on a clock that starts with the client: a
/// monotonic clock, which may stand still while the system sleeps, so
/// entries can outlive their `ma` by that long.
#[derive(Debug)]
pub(super) struct Known {
    cache: Mutex<Cache>,
    start: Instant,
}

impl Known {
    pub(super) fn new(max_origins: usize) -> Self {
        Self {
            cache: Mutex::new(Cache::new(max_origins)),
            start: Instant::now(),
        }
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        // The cache stays consistent whatever panicked while it was held.
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the `Alt-Svc` field of a response from `origin`, unless the
    /// response is 421 (§6). Its `Age` (RFC 9111 §5.1) shortens the
    /// freshness of what it advertises (§3.1).
    pub(super) fn record_response(&self, origin: &str, head: &ResponseHead) {
        if let Some(alt_svc) = AltSvc::from_response(head) {
            let now = self.now();
            self.cache().update(origin, &alt_svc, now, age(head));
        }
    }

    /// Records what an `ALTSVC` frame advertised for `origin`.
    #[cfg(feature = "h2")]
    pub(super) fn record(&self, origin: &str, alt_svc: &AltSvc) {
        let now = self.now();
        self.cache().update(origin, alt_svc, now, 0);
    }

    /// The fresh alternatives of `origin`, the most preferred first.
    pub(super) fn get(&self, origin: &str) -> Vec<Alternative> {
        let now = self.now();
        self.cache().get(origin, now).cloned().collect()
    }

    /// Forgets the alternatives without `persist` (§2.2).
    pub(super) fn network_changed(&self) {
        self.cache().network_changed();
    }
}

/// The origin of the connections to `key`, which are `http`, in the form
/// that `alt_svc::origin` gives.
pub(super) fn origin_of(key: &Key) -> String {
    let mut origin = String::from("http://");
    if key.host.contains(':') {
        origin.push('[');
        origin.push_str(&key.host);
        origin.push(']');
    } else {
        origin.push_str(&key.host);
    }
    if key.port != 80 {
        origin.push(':');
        origin.push_str(&key.port.to_string());
    }
    origin
}

/// The `Age` of a response in seconds: 0 when absent or invalid, which
/// RFC 9111 §5.1 says to ignore, and the first value when there are
/// several, on several lines or as a list.
fn age(head: &ResponseHead) -> u64 {
    let Some(value) = head.headers.get(HeaderName::AGE) else {
        return 0;
    };
    let Some(bytes) = whitetext_core::field::list(value.as_bytes()).next() else {
        return 0;
    };
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    bytes.iter().fold(0u64, |n, &d| {
        n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use whitetext_core::{HeaderValue, StatusCode};

    #[test]
    fn origins_match_the_core_form() {
        let key = |host: &str, port| Key {
            host: host.into(),
            port,
        };
        assert_eq!(origin_of(&key("example.com", 80)), "http://example.com");
        assert_eq!(origin_of(&key("a", 8080)), "http://a:8080");
        assert_eq!(origin_of(&key("::1", 80)), "http://[::1]");
        let authority = whitetext_core::Authority::from_bytes(b"[::1]:8080").unwrap();
        assert_eq!(
            origin_of(&key("::1", 8080)),
            whitetext_core::alt_svc::origin(&whitetext_core::Scheme::HTTP, &authority)
        );
    }

    #[test]
    fn ages() {
        let mut head = ResponseHead::new(StatusCode::OK);
        assert_eq!(age(&head), 0);
        head.headers
            .append(HeaderName::AGE, HeaderValue::from_static("30"));
        assert_eq!(age(&head), 30);
        let mut list = ResponseHead::new(StatusCode::OK);
        list.headers
            .append(HeaderName::AGE, HeaderValue::from_static(" 40 , 50"));
        assert_eq!(age(&list), 40);
        let mut bad = ResponseHead::new(StatusCode::OK);
        bad.headers
            .append(HeaderName::AGE, HeaderValue::from_static("-1"));
        assert_eq!(age(&bad), 0);
    }
}
