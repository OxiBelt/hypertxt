//! The user agent's cookie store: the storage model (§5.7) and its
//! limits (§5.5, §6.1).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use super::host::{self, CanonicalHost};
use super::set_cookie::{is_ctl_but_tab, trim_wsp};
use super::{Api, Context, MAX_ATTRIBUTE_VALUE, MAX_NAME_VALUE, SameSite, SetCookie, Site};
use super::{PublicSuffixes, SingleLabel, has_prefix};
use crate::date::HttpDate;
use crate::{HeaderMap, HeaderName, StatusCode};

/// 400 days, the recommended limit of a cookie's lifetime (§5.5).
pub const MAX_LIFETIME_SECS: i64 = 400 * 86_400;

/// The limits and options of a [`Jar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct JarConfig {
    /// The longest lifetime, in seconds, an `Expires` or `Max-Age`
    /// attribute can give a cookie (§5.5): 400 days by default, which
    /// should not be raised.
    pub max_lifetime_secs: i64,
    /// The most cookies the jar holds (§5.7: "such as 3000"); the least
    /// recently used go first, the cookie just stored last. With 0 the
    /// jar keeps nothing.
    pub max_cookies: usize,
    /// The most cookies with one `domain` field (§5.7: "such as 50");
    /// with 0 the jar keeps nothing.
    pub max_cookies_per_domain: usize,
    /// "Lax-allowing-unsafe" enforcement (§5.6.7.2): cookies without a
    /// `SameSite` attribute that are at most this many seconds old go
    /// along with cross-site top-level requests whatever the method.
    /// `None` (the default) applies `Lax` to them strictly.
    pub lax_allowing_unsafe_secs: Option<i64>,
}

impl Default for JarConfig {
    fn default() -> Self {
        Self {
            max_lifetime_secs: MAX_LIFETIME_SECS,
            max_cookies: 3000,
            max_cookies_per_domain: 50,
            lax_allowing_unsafe_secs: None,
        }
    }
}

/// A stored cookie and the fields of §5.7.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub(super) name: Vec<u8>,
    pub(super) value: Vec<u8>,
    pub(super) expiry: Option<HttpDate>,
    pub(super) domain: String,
    pub(super) path: Vec<u8>,
    pub(super) creation: HttpDate,
    /// Breaks ties between cookies created in the same second.
    pub(super) order: u64,
    pub(super) last_access: HttpDate,
    pub(super) host_only: bool,
    pub(super) secure: bool,
    pub(super) http_only: bool,
    pub(super) same_site: SameSite,
}

impl Cookie {
    /// The name.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The value.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// When the cookie expires; `None` for a session cookie (its
    /// `persistent-flag` is false), which lasts until
    /// [`Jar::end_session`].
    pub fn expiry(&self) -> Option<HttpDate> {
        self.expiry
    }

    /// Whether the cookie outlives the session.
    pub fn is_persistent(&self) -> bool {
        self.expiry.is_some()
    }

    /// The host (if [`is_host_only`](Self::is_host_only)) or domain the
    /// cookie goes to, canonical.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The path.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    /// When the cookie was first created; replacing it keeps this time.
    pub fn creation_time(&self) -> HttpDate {
        self.creation
    }

    /// When the cookie was last sent or set.
    pub fn last_access_time(&self) -> HttpDate {
        self.last_access
    }

    /// Whether the cookie goes to its exact host only (no `Domain`).
    pub fn is_host_only(&self) -> bool {
        self.host_only
    }

    /// Whether the cookie goes over secure connections only.
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    /// Whether non-HTTP APIs cannot see the cookie.
    pub fn is_http_only(&self) -> bool {
        self.http_only
    }

    /// The `same-site-flag`.
    pub fn same_site(&self) -> SameSite {
        self.same_site
    }

    /// Whether the cookie has expired at `now`. A cookie that expires
    /// exactly at `now` counts as expired, so `Expires` set to the current
    /// time removes a cookie as `Max-Age=0` does.
    pub(super) fn is_expired(&self, now: HttpDate) -> bool {
        self.expiry.is_some_and(|expiry| expiry <= now)
    }
}

/// Why a [`Jar`] ignored a received cookie (§5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Ignored {
    /// The name and value are both empty (step 2).
    Empty,
    /// The name or value holds a control character (step 3).
    Control,
    /// The name or value is one no `Set-Cookie` field yields (§5.6): the
    /// name holds `;` or `=`, the value holds `;`, or either has
    /// whitespace at its ends. Only a cookie built with
    /// [`SetCookie::new`] rather than [`SetCookie::parse`] can be one.
    Syntax,
    /// The name and value are longer than 4096 bytes together (step 4).
    TooLong,
    /// The request's host cannot be canonicalized (§5.1.2).
    Host,
    /// The `Domain` attribute holds a non-ASCII byte, or does not
    /// domain-match the request's host (steps 8 and 10).
    Domain,
    /// The `Domain` attribute is a public suffix other than the request's
    /// host (step 9).
    PublicSuffix,
    /// A `Secure` cookie from a connection that is not secure (step 13).
    Secure,
    /// An `HttpOnly` cookie from a non-HTTP API, or a non-HTTP API that
    /// would replace one (steps 15 and 23).
    HttpOnly,
    /// A cookie from a connection that is not secure would overlay a
    /// `Secure` cookie of the same name (step 16).
    OverlaysSecure,
    /// A cookie with a `SameSite` restriction from a cross-site request
    /// that does not navigate a top-level traversable (step 18).
    CrossSite,
    /// A `SameSite=None` cookie without `Secure` (step 19).
    SameSiteNone,
    /// The `__Secure-` or `__Host-` prefix rules are broken, or a
    /// nameless cookie's value starts with a prefix (steps 20 to 22).
    Prefix,
}

impl fmt::Display for Ignored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "cookie has an empty name and value",
            Self::Control => "cookie holds a control character",
            Self::Syntax => "cookie name or value cannot come from a Set-Cookie field",
            Self::TooLong => "cookie name and value are over 4096 bytes",
            Self::Host => "request host cannot be canonicalized",
            Self::Domain => "cookie domain does not match the request host",
            Self::PublicSuffix => "cookie domain is a public suffix",
            Self::Secure => "secure cookie from a connection that is not secure",
            Self::HttpOnly => "HttpOnly cookie from a non-HTTP API",
            Self::OverlaysSecure => "cookie would overlay a secure cookie",
            Self::CrossSite => "same-site cookie from a cross-site request",
            Self::SameSiteNone => "SameSite=None cookie without Secure",
            Self::Prefix => "cookie breaks its name prefix rules",
        })
    }
}

impl core::error::Error for Ignored {}

/// A cookie store with the storage model (§5.7) and retrieval algorithm
/// (§5.8.3) of a user agent.
///
/// The jar has no clock: every call takes the current time. It treats
/// single-label domains (`com`, `localhost`) as public suffixes unless
/// given a [`PublicSuffixes`] list, such as the Public Suffix List
/// (§8.9), with [`with_public_suffixes`](Self::with_public_suffixes).
///
/// ```
/// use whitetext_core::cookie::{Context, Jar, SetCookie};
/// use whitetext_core::date::HttpDate;
///
/// let now = HttpDate::from_unix_secs(1_700_000_000).unwrap();
/// let mut jar = Jar::new();
/// let login = Context::new("www.example.com", "/login");
/// let set = SetCookie::parse(b"SID=31d4d96e407aad42; Domain=example.com; Path=/").unwrap();
/// jar.store(&set, &login, now)?;
/// let set = SetCookie::parse(b"lang=en-US; Max-Age=3600").unwrap();
/// jar.store(&set, &login, now)?;
///
/// let home = Context::new("docs.example.com", "/");
/// assert_eq!(jar.cookie_string(&home, now).as_deref(), Some(&b"SID=31d4d96e407aad42"[..]));
/// let page = Context::new("www.example.com", "/login");
/// assert_eq!(
///     jar.cookie_string(&page, now).as_deref(),
///     Some(&b"SID=31d4d96e407aad42; lang=en-US"[..]),
/// );
/// # Ok::<(), whitetext_core::cookie::Ignored>(())
/// ```
#[derive(Clone)]
pub struct Jar {
    /// Cookies by their `domain` field.
    pub(super) domains: BTreeMap<String, Vec<Cookie>>,
    pub(super) len: usize,
    pub(super) config: JarConfig,
    pub(super) suffixes: Option<Arc<dyn PublicSuffixes>>,
    next_order: u64,
}

impl fmt::Debug for Jar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jar")
            .field("len", &self.len)
            .field("config", &self.config)
            .field("public_suffixes", &self.suffixes.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for Jar {
    fn default() -> Self {
        Self::new()
    }
}

impl Jar {
    /// An empty jar with the default limits, treating single-label
    /// domains as public suffixes.
    pub fn new() -> Self {
        Self::with_config(JarConfig::default())
    }

    /// An empty jar with `config`.
    pub fn with_config(config: JarConfig) -> Self {
        Self {
            domains: BTreeMap::new(),
            len: 0,
            config,
            suffixes: Some(Arc::new(SingleLabel)),
            next_order: 0,
        }
    }

    /// Rejects `Domain` attributes that `suffixes` names (§5.7 step 9).
    pub fn with_public_suffixes(mut self, suffixes: impl PublicSuffixes + 'static) -> Self {
        self.suffixes = Some(Arc::new(suffixes));
        self
    }

    /// Accepts any `Domain` attribute that domain-matches the request's
    /// host, even `com`: a user agent "not configured to reject public
    /// suffixes". Only for jars whose servers are all trusted.
    pub fn without_public_suffixes(mut self) -> Self {
        self.suffixes = None;
        self
    }

    /// The configuration.
    pub fn config(&self) -> &JarConfig {
        &self.config
    }

    /// How many cookies the jar holds, expired ones included until they
    /// are evicted.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the jar holds no cookies.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Every stored cookie, by domain.
    pub fn iter(&self) -> impl Iterator<Item = &Cookie> {
        self.domains.values().flatten()
    }

    /// Removes every cookie.
    pub fn clear(&mut self) {
        self.domains.clear();
        self.len = 0;
    }

    /// Removes the session cookies: "the current session is over" (§5.7).
    pub fn end_session(&mut self) {
        self.retain(|cookie| cookie.is_persistent());
    }

    /// Evicts the expired cookies (§5.7).
    pub fn remove_expired(&mut self, now: HttpDate) {
        self.retain(|cookie| !cookie.is_expired(now));
    }

    /// Keeps the cookies for which `keep` is true.
    pub fn retain(&mut self, mut keep: impl FnMut(&Cookie) -> bool) {
        self.domains.retain(|_, cookies| {
            cookies.retain(&mut keep);
            !cookies.is_empty()
        });
        self.len = self.domains.values().map(Vec::len).sum();
    }

    /// Stores the cookies of every `Set-Cookie` field line of a response
    /// to the request `context` describes, ignoring the lines that do not
    /// parse and the cookies the storage model ignores. Interim (1xx)
    /// responses set no cookies (§5.3), but 101 (Switching Protocols) is
    /// the last HTTP response of its connection and does: a WebSocket
    /// server's opening handshake may set cookies (RFC 6455 §4.1).
    /// Returns how many cookies were stored or removed.
    pub fn store_response(
        &mut self,
        status: StatusCode,
        headers: &HeaderMap,
        context: &Context<'_>,
        now: HttpDate,
    ) -> usize {
        if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
            return 0;
        }
        headers
            .get_all(HeaderName::SET_COOKIE)
            .filter_map(|line| SetCookie::parse(line.as_bytes()))
            .filter(|cookie| self.store(cookie, context, now).is_ok())
            .count()
    }

    /// "Receives a cookie" from the request `context` describes (§5.7):
    /// stores it, replaces the stored cookie with the same name, domain,
    /// host-only flag and path, or removes that cookie if the new one has
    /// already expired. Then evicts cookies over the limits.
    pub fn store(
        &mut self,
        cookie: &SetCookie,
        context: &Context<'_>,
        now: HttpDate,
    ) -> Result<(), Ignored> {
        let (name, value) = (cookie.name(), cookie.value());
        if name.is_empty() && value.is_empty() {
            return Err(Ignored::Empty);
        }
        if name.iter().chain(value).any(|&b| is_ctl_but_tab(b)) {
            return Err(Ignored::Control);
        }
        // `SetCookie::parse` guarantees these (§5.6 steps 2 to 4); a built
        // cookie could otherwise inject pairs, such as a prefixed name
        // that skipped steps 20 to 22, into the `Cookie` field.
        if name.iter().any(|&b| b == b';' || b == b'=')
            || value.contains(&b';')
            || trim_wsp(name).len() != name.len()
            || trim_wsp(value).len() != value.len()
        {
            return Err(Ignored::Syntax);
        }
        if name.len() + value.len() > MAX_NAME_VALUE {
            return Err(Ignored::TooLong);
        }
        let expiry = self.expiry(cookie, now);
        let host = host::canonicalize(context.host()).ok_or(Ignored::Host)?;
        let (domain, host_only) = self.domain(cookie, &host)?;
        let path_attribute = cookie.path().filter(|p| p.len() <= MAX_ATTRIBUTE_VALUE);
        let path = match path_attribute {
            Some(path) if path.first() == Some(&b'/') => path,
            _ => host::default_path(context.path().as_bytes()),
        };
        let secure = cookie.secure();
        if secure && !context.is_secure() {
            return Err(Ignored::Secure);
        }
        if cookie.http_only() && context.api() == Api::NonHttp {
            return Err(Ignored::HttpOnly);
        }
        if !secure && !context.is_secure() && self.overlays_secure(name, &domain, path, now) {
            return Err(Ignored::OverlaysSecure);
        }
        let same_site = cookie.same_site();
        if same_site != SameSite::None && context.site() == Site::CrossSite {
            // A non-HTTP API from a cross-site document never sets one; an
            // HTTP response does only for a top-level navigation.
            if context.api() == Api::NonHttp || !context.is_top_level_navigation() {
                return Err(Ignored::CrossSite);
            }
        }
        if same_site == SameSite::None && !secure {
            return Err(Ignored::SameSiteNone);
        }
        if has_prefix(name, b"__secure-") && !secure {
            return Err(Ignored::Prefix);
        }
        if has_prefix(name, b"__host-")
            && !(secure && host_only && path_attribute.is_some() && path == b"/")
        {
            return Err(Ignored::Prefix);
        }
        if name.is_empty() && (has_prefix(value, b"__secure-") || has_prefix(value, b"__host-")) {
            return Err(Ignored::Prefix);
        }
        let mut new = Cookie {
            name: name.to_vec(),
            value: value.to_vec(),
            expiry,
            domain,
            path: path.to_vec(),
            creation: now,
            order: self.next_order,
            last_access: now,
            host_only,
            secure,
            http_only: cookie.http_only(),
            same_site,
        };
        let cookies = self.domains.entry(new.domain.clone()).or_default();
        let old = cookies
            .iter()
            .position(|c| c.name == new.name && c.host_only == new.host_only && c.path == new.path);
        if let Some(index) = old {
            if context.api() == Api::NonHttp && cookies[index].http_only {
                return Err(Ignored::HttpOnly);
            }
            let old = cookies.remove(index);
            self.len -= 1;
            new.creation = old.creation;
            new.order = old.order;
        } else {
            self.next_order += 1;
        }
        if new.is_expired(now) {
            // Inserting an expired cookie evicts it at once: it only
            // removes the old one.
            if cookies.is_empty() {
                self.domains.remove(&new.domain);
            }
            return Ok(());
        }
        let (domain, order) = (new.domain.clone(), new.order);
        cookies.push(new);
        self.len += 1;
        self.evict(&domain, order, now);
        Ok(())
    }

    /// The expiry time of §5.7 step 6, `None` for a session cookie.
    fn expiry(&self, cookie: &SetCookie, now: HttpDate) -> Option<HttpDate> {
        let limit = self.config.max_lifetime_secs.max(0);
        let latest = now.checked_add_secs(limit).unwrap_or(now);
        if let Some(secs) = cookie.max_age() {
            if secs <= 0 {
                return Some(HttpDate::UNIX_EPOCH.min(now));
            }
            return Some(now.checked_add_secs(secs.min(limit)).unwrap_or(latest));
        }
        cookie.expires().map(|expires| expires.min(latest))
    }

    /// The `domain` field and host-only flag of §5.7 steps 7 to 10.
    fn domain(&self, cookie: &SetCookie, host: &CanonicalHost) -> Result<(String, bool), Ignored> {
        let attribute = cookie
            .domain()
            .filter(|d| d.len() <= MAX_ATTRIBUTE_VALUE)
            .unwrap_or(b"");
        if attribute.iter().any(|&b| b == 0 || b > 0x7f) {
            return Err(Ignored::Domain);
        }
        // ASCII only, as just checked.
        let mut attribute = String::from_utf8_lossy(attribute).to_ascii_lowercase();
        if !attribute.is_empty()
            && let Some(suffixes) = &self.suffixes
            && suffixes.is_public_suffix(&attribute)
        {
            if attribute != host.name {
                return Err(Ignored::PublicSuffix);
            }
            attribute.clear();
        }
        if attribute.is_empty() {
            return Ok((host.name.clone(), true));
        }
        if !host::domain_match(&host.name, host.ip, &attribute) {
            return Err(Ignored::Domain);
        }
        Ok((attribute, false))
    }

    /// Whether a stored `Secure` cookie named `name` would be overlaid by
    /// a new one with `domain` and `path` (§5.7 step 16).
    /// Expired cookies, which the jar may evict at any time, do not count.
    fn overlays_secure(&self, name: &[u8], domain: &str, path: &[u8], now: HttpDate) -> bool {
        self.iter().any(|c| {
            c.secure
                && !c.is_expired(now)
                && c.name == name
                && (host::domain_match(&c.domain, is_ip(&c.domain), domain)
                    || host::domain_match(domain, is_ip(domain), &c.domain))
                && host::path_match(path, &c.path)
        })
    }

    /// Removes excess cookies (§5.7): first in `domain`, then in the
    /// whole jar, expired cookies first, then those not `Secure` (within
    /// a domain over its limit), then the least recently used. The cookie
    /// numbered `keep`, just stored, goes last, so that a `now` earlier
    /// than other cookies' last access does not evict it first.
    fn evict(&mut self, domain: &str, keep: u64, now: HttpDate) {
        if let Some(cookies) = self.domains.get_mut(domain)
            && cookies.len() > self.config.max_cookies_per_domain
        {
            let before = cookies.len();
            cookies.retain(|c| !c.is_expired(now));
            while cookies.len() > self.config.max_cookies_per_domain {
                let others = || cookies.iter().enumerate().filter(|(_, c)| c.order != keep);
                let victim = least_recently_used(others().filter(|(_, c)| !c.secure))
                    .or_else(|| least_recently_used(others()))
                    .or_else(|| least_recently_used(cookies.iter().enumerate()));
                match victim {
                    Some(index) => drop(cookies.remove(index)),
                    None => break,
                }
            }
            self.len -= before - cookies.len();
            if cookies.is_empty() {
                self.domains.remove(domain);
            }
        }
        if self.len > self.config.max_cookies {
            self.remove_expired(now);
        }
        while self.len > self.config.max_cookies {
            let victim = self
                .domains
                .iter()
                .flat_map(|(domain, cookies)| {
                    cookies.iter().enumerate().map(move |(i, c)| (domain, i, c))
                })
                .min_by_key(|(_, _, c)| (c.order == keep, c.last_access, c.order))
                .map(|(domain, i, _)| (domain.clone(), i));
            let Some((domain, index)) = victim else {
                break;
            };
            if let Some(cookies) = self.domains.get_mut(&domain) {
                cookies.remove(index);
                self.len -= 1;
                if cookies.is_empty() {
                    self.domains.remove(&domain);
                }
            }
        }
    }
}

/// The index of the least recently used cookie, the oldest on a tie.
fn least_recently_used<'a>(cookies: impl Iterator<Item = (usize, &'a Cookie)>) -> Option<usize> {
    cookies
        .min_by_key(|(_, c)| (c.last_access, c.order))
        .map(|(i, _)| i)
}

/// Whether a canonical `domain` field is an IP address.
pub(super) fn is_ip(domain: &str) -> bool {
    domain.starts_with('[') || domain.parse::<core::net::Ipv4Addr>().is_ok()
}
