//! HTTP cookies in the client (draft-ietf-httpbis-rfc6265bis-22): a jar
//! that the client fills from `Set-Cookie` fields and that adds the
//! `Cookie` field to its requests.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use whitetext_core::cookie::{Context, Jar};
use whitetext_core::{HeaderName, Method, Protocol, RequestHead, ResponseHead};

use super::Client;
use crate::clock;

/// A cookie jar for [`Client`]s ([`Builder::cookie_jar`]): a
/// [`whitetext_core::cookie::Jar`] behind a mutex, on the system clock.
///
/// Clones share the jar, so several clients can share one, and the
/// application can look into it or change it with [`lock`](Self::lock)
/// while clients use it.
///
/// The client treats a request as same-site: it has no browsing context,
/// and a request without a client is same-site (§5.2). Its connection is
/// secure if the target's scheme is `https` or `wss` or, unless
/// [`with_loopback_secure`](Self::with_loopback_secure) turns it off, if
/// the host is a loopback one (`localhost`, `127.0.0.0/8`, `::1`), which
/// user agents commonly trust, `localhost` because resolvers keep it on
/// the host by convention (RFC 6761 §6.3). Names under `localhost` do
/// not count: resolvers commonly look them up like other names.
///
/// Tunnels (`CONNECT` requests, extended ones too, other than WebSocket
/// handshakes) neither get nor set cookies.
///
/// ```
/// use whitetext::client::{Client, CookieJar};
///
/// let jar = CookieJar::new();
/// let client = Client::builder().cookie_jar(jar.clone()).build();
/// // ... requests ...
/// for cookie in jar.lock().iter() {
///     println!("{}", String::from_utf8_lossy(cookie.name()));
/// }
/// ```
///
/// [`Builder::cookie_jar`]: super::Builder::cookie_jar
#[derive(Clone)]
pub struct CookieJar {
    jar: Arc<Mutex<Jar>>,
    loopback_secure: bool,
}

impl CookieJar {
    /// An empty jar with the default limits, which treats single-label
    /// domains as public suffixes ([`Jar::new`]).
    pub fn new() -> Self {
        Self::from_jar(Jar::new())
    }

    /// A jar that starts with `jar`, its cookies, configuration and
    /// public suffix list.
    pub fn from_jar(jar: Jar) -> Self {
        Self {
            jar: Arc::new(Mutex::new(jar)),
            loopback_secure: true,
        }
    }

    /// Whether requests to loopback hosts count as secure, so that they
    /// can set and get `Secure` cookies (on by default).
    pub fn with_loopback_secure(mut self, secure: bool) -> Self {
        self.loopback_secure = secure;
        self
    }

    /// The jar itself, locked until the guard is dropped.
    pub fn lock(&self) -> MutexGuard<'_, Jar> {
        // A panic while the jar was locked leaves it consistent: every
        // change of `Jar` is complete before it returns.
        self.jar
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Adds the jar's cookies for `head`, an absolute request other than
    /// a tunnel, as a `Cookie` field, unless `head` already has one.
    /// Returns whether a field was added.
    pub fn add_cookie_header(&self, head: &mut RequestHead) -> bool {
        if head.headers.contains(HeaderName::COOKIE) {
            return false;
        }
        let Some(target) = Target::of(head, self.loopback_secure) else {
            return false;
        };
        let context = target.context().with_method(&head.method);
        self.lock()
            .add_cookie_header(&mut head.headers, &context, clock::now())
    }

    /// Stores the cookies that `response` sets for `request`, an absolute
    /// request other than a tunnel. Returns how many were stored or
    /// removed.
    pub fn store_response(&self, request: &RequestHead, response: &ResponseHead) -> usize {
        Target::of(request, self.loopback_secure).map_or(0, |target| target.store(self, response))
    }
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("CookieJar");
        // Formatting must not wait for (or deadlock on) a held lock.
        match self.jar.try_lock() {
            Ok(jar) => f.field("jar", &*jar),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                f.field("jar", &*poisoned.into_inner())
            }
            Err(std::sync::TryLockError::WouldBlock) => f.field("jar", &format_args!("<locked>")),
        };
        f.field("loopback_secure", &self.loopback_secure).finish()
    }
}

/// What the jar needs of a request after the request is gone: its host,
/// path and whether its connection is secure.
pub(super) struct Target {
    host: String,
    path: String,
    secure: bool,
}

impl Target {
    /// The target of `head`; `None` for a tunnel, a `CONNECT` request
    /// that is not a WebSocket handshake (RFC 8441).
    fn of(head: &RequestHead, loopback_secure: bool) -> Option<Self> {
        if head.method == Method::CONNECT && head.protocol != Some(Protocol::WEBSOCKET) {
            return None;
        }
        let context = Context::for_request(head)?;
        let secure = context.is_secure() || (loopback_secure && is_loopback(context.host()));
        Some(Self {
            host: context.host().to_owned(),
            path: context.path().to_owned(),
            secure,
        })
    }

    fn context(&self) -> Context<'_> {
        Context::new(&self.host, &self.path).with_secure(self.secure)
    }

    fn store(&self, jar: &CookieJar, response: &ResponseHead) -> usize {
        jar.lock().store_response(
            response.status,
            &response.headers,
            &self.context(),
            clock::now(),
        )
    }
}

/// Whether `host` (from a URI, IPv6 in brackets) is a loopback host.
fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let inner = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    inner.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl Client {
    /// Adds the cookies of the client's jar to `head`.
    pub(super) fn add_cookies(&self, head: &mut RequestHead) {
        if let Some(jar) = &self.inner.config.cookie_jar {
            jar.add_cookie_header(head);
        }
    }

    /// What the client's jar needs to store the cookies of the response
    /// to `head`, if the client has a jar.
    pub(super) fn cookie_target(&self, head: &RequestHead) -> Option<Target> {
        let jar = self.inner.config.cookie_jar.as_ref()?;
        Target::of(head, jar.loopback_secure)
    }

    /// Stores the cookies `response` sets for the request of `target`.
    pub(super) fn store_cookies(&self, target: Option<&Target>, response: &ResponseHead) {
        if let (Some(jar), Some(target)) = (&self.inner.config.cookie_jar, target) {
            target.store(jar, response);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_loopback;

    #[test]
    fn loopback_hosts() {
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "[::1]"] {
            assert!(is_loopback(host), "{host}");
        }
        for host in [
            "example.com",
            "localhost.example",
            "[::2]",
            "10.0.0.1",
            "localhostx",
            "a.localhost",
            "localhost.",
        ] {
            assert!(!is_loopback(host), "{host}");
        }
    }
}
