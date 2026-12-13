//! Alternative services (RFC 7838): the `Alt-Svc` field, which tells a
//! client that an origin is also reachable another way, and a cache of
//! what origins advertised.
//!
//! An alternative is a protocol (an ALPN protocol name, such as `h2` or
//! `h3`), an optional host and a port (§3). The field is either a list of
//! alternatives, the most preferred first, each with a freshness lifetime
//! (`ma`) and a hint to keep it across network changes (`persist`), or
//! `clear`:
//!
//! ```
//! use whitetext_core::alt_svc::AltSvc;
//!
//! let AltSvc::Alternatives(list) = AltSvc::parse(br#"h3=":443"; ma=3600, h2="alt.example:443""#)?
//! else {
//!     unreachable!()
//! };
//! assert_eq!(list[0].protocol(), b"h3");
//! assert_eq!((list[0].host(), list[0].port(), list[0].max_age()), (None, 443, 3600));
//! assert_eq!(list[1].host(), Some("alt.example"));
//! assert_eq!(AltSvc::parse(b"clear")?, AltSvc::Clear);
//! # Ok::<(), whitetext_core::alt_svc::InvalidAltSvc>(())
//! ```
//!
//! A client may use an alternative only with reasonable assurance that it
//! speaks for the whole origin, such as a TLS certificate valid for the
//! origin (§2.1). Cleartext HTTP gives none, so this crate only parses,
//! writes and caches alternatives; the `Alt-Used` request field (§5),
//! which names the alternative in use, has the syntax of an [`Authority`].
//!
//! [`Authority`]: crate::Authority

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::field::{self, Cursor, InvalidField};
use crate::{Authority, HeaderMap, HeaderName, HeaderValue, ResponseHead, Scheme, StatusCode};

/// The value of an `Alt-Svc` field (§3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AltSvc {
    /// `clear`: every alternative of the origin is invalidated.
    Clear,
    /// The alternatives, the most preferred first. Parsing never gives an
    /// empty list, and an empty list cannot be serialized.
    Alternatives(Vec<Alternative>),
}

/// One alternative service (§3): a protocol at a host and port, with its
/// `ma` and `persist` parameters. Unknown parameters are ignored, as §3
/// requires, and are not kept.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Alternative {
    protocol: Vec<u8>,
    host: Option<String>,
    port: u16,
    max_age: u64,
    persist: bool,
}

/// An `Alt-Svc` value or alternative that does not follow §3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvalidAltSvc;

impl fmt::Display for InvalidAltSvc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Alt-Svc value")
    }
}

impl core::error::Error for InvalidAltSvc {}

impl From<InvalidField> for InvalidAltSvc {
    fn from(_: InvalidField) -> Self {
        Self
    }
}

impl Alternative {
    /// The freshness lifetime of an alternative without `ma`: 24 hours
    /// (§3.1).
    pub const DEFAULT_MAX_AGE: u64 = 86_400;

    /// The largest `ma` kept: larger values count as this one, as for
    /// every `delta-seconds` (RFC 9111 §1.2.2).
    pub const MAX_MAX_AGE: u64 = 1 << 31;

    /// The longest protocol name, and the longest host: an ALPN protocol
    /// name has at most 255 octets (RFC 7301 §3.1), as has a DNS name.
    pub const MAX_LEN: usize = 255;

    /// An alternative with the ALPN protocol name `protocol`, on `host`
    /// (`None` for the origin's host) and `port`, fresh for a day and not
    /// persistent. Fails if `protocol` is empty or longer than
    /// [`MAX_LEN`](Self::MAX_LEN), if `port` is 0, or if `host` is not a
    /// URI host (RFC 3986 §3.2.2), such as a name, an IPv4 address or a
    /// bracketed IP literal, of at most `MAX_LEN` bytes.
    pub fn new(
        protocol: impl Into<Vec<u8>>,
        host: Option<&str>,
        port: u16,
    ) -> Result<Self, InvalidAltSvc> {
        let protocol = protocol.into();
        if protocol.is_empty() || protocol.len() > Self::MAX_LEN || port == 0 {
            return Err(InvalidAltSvc);
        }
        let host = match host {
            Some(host) => Some(valid_host(host.as_bytes())?),
            None => None,
        };
        Ok(Self {
            protocol,
            host,
            port,
            max_age: Self::DEFAULT_MAX_AGE,
            persist: false,
        })
    }

    /// This alternative with a freshness lifetime of `seconds`, at most
    /// [`MAX_MAX_AGE`](Self::MAX_MAX_AGE).
    #[must_use]
    pub fn with_max_age(mut self, seconds: u64) -> Self {
        self.max_age = seconds.min(Self::MAX_MAX_AGE);
        self
    }

    /// This alternative with the `persist` hint: useful beyond a change
    /// of network (§3.1).
    #[must_use]
    pub fn with_persist(mut self, persist: bool) -> Self {
        self.persist = persist;
        self
    }

    /// The ALPN protocol name, decoded from its percent-encoding.
    pub fn protocol(&self) -> &[u8] {
        &self.protocol
    }

    /// The host, or `None` for the origin's host.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// For how many seconds after the response was generated the
    /// alternative is fresh (`ma`, §3.1).
    pub fn max_age(&self) -> u64 {
        self.max_age
    }

    /// Whether the alternative stays useful after a change of network
    /// (`persist=1`, §3.1).
    pub fn persist(&self) -> bool {
        self.persist
    }

    /// Parses one `alt-value`: `protocol-id="[host]:port"` and its
    /// parameters.
    fn parse(element: &[u8]) -> Result<Self, InvalidAltSvc> {
        let mut cursor = Cursor::new(element);
        let id = cursor.token().ok_or(InvalidAltSvc)?;
        let protocol = percent_decode(id.as_bytes())?;
        if !cursor.eat(b'=') {
            return Err(InvalidAltSvc);
        }
        let authority = cursor.quoted_string()?.ok_or(InvalidAltSvc)?;
        let params = cursor.parameters()?;
        if !cursor.is_empty() {
            return Err(InvalidAltSvc);
        }
        let colon = authority
            .iter()
            .rposition(|&b| b == b':')
            .ok_or(InvalidAltSvc)?;
        let port = parse_port(&authority[colon + 1..])?;
        let host = match &authority[..colon] {
            [] => None,
            host => Some(valid_host(host)?),
        };
        let mut alternative = Self::new(protocol, None, port)?;
        alternative.host = host;
        // A value that is not `delta-seconds` makes the alternative stale
        // at once, as invalid freshness information should (RFC 9111
        // §4.2.1), rather than fresh for the default day.
        if let Some(ma) = params.get("ma") {
            alternative.max_age = parse_delta_seconds(ma.as_bytes()).unwrap_or(0);
        }
        // Values other than "1" are ignored (§3.1).
        alternative.persist = params.get("persist").is_some_and(|v| v.as_bytes() == b"1");
        Ok(alternative)
    }

    /// Whether `other` names the same protocol, host and port.
    fn same_service(&self, other: &Self) -> bool {
        self.protocol == other.protocol && self.host == other.host && self.port == other.port
    }

    /// Appends the alternative as an `alt-value`.
    fn write_to(&self, out: &mut Vec<u8>) {
        percent_encode(&self.protocol, out);
        out.push(b'=');
        let mut authority = Vec::new();
        if let Some(host) = &self.host {
            authority.extend_from_slice(host.as_bytes());
        }
        authority.push(b':');
        authority.extend_from_slice(self.port.to_string().as_bytes());
        // A URI host and digits are visible ASCII.
        let _ = field::write_quoted(&authority, out);
        if self.max_age != Self::DEFAULT_MAX_AGE {
            out.extend_from_slice(b"; ma=");
            out.extend_from_slice(self.max_age.to_string().as_bytes());
        }
        if self.persist {
            out.extend_from_slice(b"; persist=1");
        }
    }
}

impl AltSvc {
    /// Parses one `Alt-Svc` field value.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidAltSvc> {
        Self::parse_lines([value])
    }

    /// Parses the field lines of one `Alt-Svc` field, which form a single
    /// list. A value that holds `clear` is `Clear`, whatever else it holds,
    /// since `clear` invalidates the alternatives of the same reply too
    /// (§3); otherwise a malformed element makes the whole value invalid.
    pub fn parse_lines<'a, I>(lines: I) -> Result<Self, InvalidAltSvc>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut alternatives = Ok(Vec::new());
        for line in lines {
            for element in field::list(line) {
                if element == b"clear" {
                    return Ok(Self::Clear);
                }
                if let Ok(list) = &mut alternatives {
                    match Alternative::parse(element) {
                        Ok(alternative) => list.push(alternative),
                        Err(error) => alternatives = Err(error),
                    }
                }
            }
        }
        match alternatives? {
            list if list.is_empty() => Err(InvalidAltSvc),
            list => Ok(Self::Alternatives(list)),
        }
    }

    /// The `Alt-Svc` field of `headers`, or `None` when there is none or
    /// it does not parse.
    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let mut lines = headers.get_all(HeaderName::ALT_SVC).peekable();
        lines.peek()?;
        Self::parse_lines(lines.map(HeaderValue::as_bytes)).ok()
    }

    /// The `Alt-Svc` field of a response, or `None` when there is none, it
    /// does not parse, or the response is 421 (Misdirected Request),
    /// whose `Alt-Svc` must be ignored (§6).
    pub fn from_response(head: &ResponseHead) -> Option<Self> {
        if head.status == StatusCode::MISDIRECTED_REQUEST {
            return None;
        }
        Self::from_headers(&head.headers)
    }

    /// The field value: `clear`, or the alternatives in order, with the
    /// parameters that differ from their defaults. Fails for an empty list
    /// of alternatives, which the field cannot carry.
    pub fn serialize(&self) -> Result<String, InvalidAltSvc> {
        let mut out = Vec::new();
        match self {
            Self::Clear => out.extend_from_slice(b"clear"),
            Self::Alternatives(list) if list.is_empty() => return Err(InvalidAltSvc),
            Self::Alternatives(list) => {
                for (i, alternative) in list.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b", ");
                    }
                    alternative.write_to(&mut out);
                }
            }
        }
        // Protocols are percent-encoded to tokens, and hosts are ASCII.
        String::from_utf8(out).map_err(|_| InvalidAltSvc)
    }

    /// The value as a field value: see [`serialize`](Self::serialize).
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidAltSvc> {
        HeaderValue::try_from(self.serialize()?).map_err(|_| InvalidAltSvc)
    }
}

/// The ASCII serialization of the origin of `scheme` and `authority`
/// (RFC 6454 §6.2), which keys a [`Cache`]: scheme and host in lowercase,
/// and the port unless it is the scheme's default. Percent-encoded octets
/// of a host are not decoded; their hex digits are lowercased with the
/// rest, which RFC 3986 §6.2.2.1 treats as equivalent.
pub fn origin(scheme: &Scheme, authority: &Authority) -> String {
    let mut out = scheme.as_str().to_ascii_lowercase();
    out.push_str("://");
    out.push_str(&authority.host().to_ascii_lowercase());
    if let Some(port) = authority.port()
        && Some(port) != scheme.default_port()
    {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out
}

/// An alternative in a [`Cache`], with the time it stops being fresh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cached {
    /// The alternative as advertised.
    pub alternative: Alternative,
    /// When it stops being fresh, on the clock of the cache's caller.
    pub expires: u64,
}

/// The alternative services that origins advertised (§2.2, §3.1), keyed by
/// origin ([`origin`]). Times are seconds on a clock of the caller's
/// choosing, such as the seconds since the client started.
///
/// An advertisement replaces what the origin advertised before, and
/// `clear` removes it. The cache keeps at most
/// [`MAX_ALTERNATIVES`](Self::MAX_ALTERNATIVES) distinct alternatives of
/// an origin, the most preferred, each with a protocol and host of at most
/// [`Alternative::MAX_LEN`] bytes, and at most the number of origins it was
/// created with. When a new origin finds the cache full, the stale
/// alternatives go first (as [`purge`](Self::purge) drops them, from every
/// origin), and then the origin, other than the new one, whose last
/// alternative expires first. A server cannot make
/// it grow beyond those bounds; adding an origin to a full cache costs a
/// pass over it.
#[derive(Clone, Debug)]
pub struct Cache {
    origins: BTreeMap<String, Vec<Cached>>,
    max_origins: usize,
}

impl Cache {
    /// The most alternatives kept for one origin.
    pub const MAX_ALTERNATIVES: usize = 16;

    /// An empty cache for at most `max_origins` origins.
    pub fn new(max_origins: usize) -> Self {
        Self {
            origins: BTreeMap::new(),
            max_origins,
        }
    }

    /// Records what `origin` advertised in a response that was `age`
    /// seconds old (its `Age` field, RFC 9111 §5.1) when it came at `now`:
    /// it replaces what the origin advertised before (§3.1), and `clear`
    /// removes it.
    pub fn update(&mut self, origin: &str, value: &AltSvc, now: u64, age: u64) {
        let AltSvc::Alternatives(list) = value else {
            self.origins.remove(origin);
            return;
        };
        // At most 16 comparisons per element of the value, which was
        // parsed already: linear in its size.
        let mut entries: Vec<Cached> = Vec::new();
        for a in list.iter().filter(|a| a.max_age > age) {
            if entries.len() == Self::MAX_ALTERNATIVES {
                break;
            }
            if !entries.iter().any(|e| e.alternative.same_service(a)) {
                entries.push(Cached {
                    alternative: a.clone(),
                    expires: now.saturating_add(a.max_age - age),
                });
            }
        }
        if entries.is_empty() {
            self.origins.remove(origin);
            return;
        }
        if !self.origins.contains_key(origin) {
            if self.max_origins == 0 {
                return;
            }
            if self.origins.len() >= self.max_origins {
                self.purge(now);
            }
            if self.origins.len() >= self.max_origins {
                self.evict();
            }
        }
        self.origins.insert(origin.into(), entries);
    }

    /// Removes the origin whose alternatives all expire first.
    fn evict(&mut self) {
        let first = self
            .origins
            .iter()
            .min_by_key(|(_, entries)| entries.iter().map(|e| e.expires).max())
            .map(|(origin, _)| origin.clone());
        if let Some(origin) = first {
            self.origins.remove(&origin);
        }
    }

    /// The fresh alternatives of `origin` at `now`, the most preferred
    /// first.
    pub fn get(&self, origin: &str, now: u64) -> impl Iterator<Item = &Alternative> {
        self.origins
            .get(origin)
            .into_iter()
            .flatten()
            .filter(move |e| e.expires > now)
            .map(|e| &e.alternative)
    }

    /// The alternatives of `origin` with their expiry, fresh or not.
    pub fn entries(&self, origin: &str) -> &[Cached] {
        self.origins.get(origin).map_or(&[], Vec::as_slice)
    }

    /// Removes `alternative` from what `origin` advertised, as a client
    /// must when the alternative answers 421 (Misdirected Request) (§6).
    /// Protocol, host and port are compared as advertised, so an
    /// alternative without a host differs from one that names the origin's
    /// host.
    pub fn remove(&mut self, origin: &str, alternative: &Alternative) {
        if let Some(entries) = self.origins.get_mut(origin) {
            entries.retain(|e| !e.alternative.same_service(alternative));
            if entries.is_empty() {
                self.origins.remove(origin);
            }
        }
    }

    /// Forgets the alternatives without `persist`, as a client should
    /// when its network changes (§2.2).
    pub fn network_changed(&mut self) {
        self.origins.retain(|_, entries| {
            entries.retain(|e| e.alternative.persist);
            !entries.is_empty()
        });
    }

    /// Forgets the alternatives that are no longer fresh at `now`.
    pub fn purge(&mut self, now: u64) {
        self.origins.retain(|_, entries| {
            entries.retain(|e| e.expires > now);
            !entries.is_empty()
        });
    }

    /// The number of origins with alternatives.
    pub fn len(&self) -> usize {
        self.origins.len()
    }

    /// Whether no origin has alternatives.
    pub fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }
}

/// `host`, if it is a URI host (RFC 3986 §3.2.2).
fn valid_host(host: &[u8]) -> Result<String, InvalidAltSvc> {
    if host.len() > Alternative::MAX_LEN {
        return Err(InvalidAltSvc);
    }
    // A port-less authority is a host alone; `Authority` also refuses a
    // colon outside an IP literal.
    let authority = Authority::from_bytes(host).map_err(|_| InvalidAltSvc)?;
    if authority.port().is_some() || authority.as_str().len() != host.len() {
        return Err(InvalidAltSvc);
    }
    if host.last() == Some(&b':') {
        return Err(InvalidAltSvc);
    }
    Ok(authority.host().into())
}

fn parse_port(digits: &[u8]) -> Result<u16, InvalidAltSvc> {
    if digits.is_empty() || digits.len() > 5 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(InvalidAltSvc);
    }
    digits
        .iter()
        .try_fold(0u32, |n, &d| Some(n * 10 + u32::from(d - b'0')))
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(InvalidAltSvc)
}

/// `delta-seconds` (RFC 9111 §1.2.2), with values beyond 2^31 counted as
/// 2^31.
fn parse_delta_seconds(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(digits.iter().fold(0u64, |n, &d| {
        (n * 10 + u64::from(d - b'0')).min(Alternative::MAX_MAX_AGE)
    }))
}

/// Decodes the percent-encoding of a `protocol-id` (§3). Lowercase hex
/// digits are accepted, although senders must use uppercase ones.
fn percent_decode(id: &[u8]) -> Result<Vec<u8>, InvalidAltSvc> {
    let mut out = Vec::with_capacity(id.len());
    let mut i = 0;
    while i < id.len() {
        if id[i] == b'%' {
            let hex = id.get(i + 1..i + 3).ok_or(InvalidAltSvc)?;
            let high = hex_value(hex[0]).ok_or(InvalidAltSvc)?;
            let low = hex_value(hex[1]).ok_or(InvalidAltSvc)?;
            out.push(high << 4 | low);
            i += 3;
        } else {
            out.push(id[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes an ALPN protocol name as a `protocol-id`: the octets that are
/// not token characters, and `%`, as `%XX` in uppercase (§3).
fn percent_encode(protocol: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in protocol {
        if field::is_tchar(b) && b != b'%' {
            out.push(b);
        } else {
            out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
        }
    }
}

#[cfg(test)]
#[path = "alt_svc_tests.rs"]
mod tests;
