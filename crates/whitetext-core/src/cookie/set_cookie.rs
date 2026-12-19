//! The `Set-Cookie` response field: the user agent's lenient parsing
//! (§5.6) and the server's strict serialization (§4.1).

use alloc::vec::Vec;
use core::fmt;

use super::{
    InvalidCookie, InvalidCookieKind, MAX_ATTRIBUTE_VALUE, MAX_NAME_VALUE, has_prefix,
    parse_cookie_date,
};
use crate::date::HttpDate;
use crate::token::is_token;
use crate::{HeaderMap, HeaderName, HeaderValue};

/// The `SameSite` attribute (§4.1.2.7, §5.6.7): when a cookie goes along
/// with cross-site requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SameSite {
    /// No attribute, or one with an unrecognized value: the user agent's
    /// default enforcement (the cookie's `same-site-flag` is "Default").
    #[default]
    Default,
    /// Only with same-site requests.
    Strict,
    /// With same-site requests and cross-site top-level navigations that
    /// use a safe method.
    Lax,
    /// With every request; the cookie must also be `Secure` (§5.7 step
    /// 19).
    None,
}

impl SameSite {
    /// The attribute value, or `None` for [`SameSite::Default`], which has
    /// none.
    pub const fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Strict => Some("Strict"),
            Self::Lax => Some("Lax"),
            Self::None => Some("None"),
        }
    }
}

/// A cookie and its attributes, as one `Set-Cookie` field line carries
/// them.
///
/// A server builds one with [`new`](Self::new) and the `with_*` methods,
/// and [`to_header_value`](Self::to_header_value) checks it against the
/// grammar servers must follow (§4.1.1) before writing it. A user agent
/// reads one with [`parse`](Self::parse), the lenient algorithm of §5.6,
/// and hands it to a [`Jar`](super::Jar), which applies the storage model
/// of §5.7.
///
/// ```
/// use whitetext_core::cookie::{SameSite, SetCookie};
///
/// let cookie = SetCookie::new("SID", "31d4d96e407aad42")
///     .with_path("/")
///     .with_secure(true)
///     .with_http_only(true)
///     .with_same_site(SameSite::Lax);
/// let value = cookie.to_header_value()?;
/// assert_eq!(value.as_bytes(), b"SID=31d4d96e407aad42; Path=/; Secure; HttpOnly; SameSite=Lax");
///
/// let parsed = SetCookie::parse(b" SID = 31d4d96e407aad42 ; path=/ ;SECURE; httponly; samesite=lax").unwrap();
/// assert_eq!(parsed, cookie);
/// # Ok::<(), whitetext_core::cookie::InvalidCookie>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetCookie {
    name: Vec<u8>,
    value: Vec<u8>,
    expires: Option<HttpDate>,
    max_age: Option<i64>,
    domain: Option<Vec<u8>>,
    path: Option<Vec<u8>>,
    secure: bool,
    http_only: bool,
    same_site: SameSite,
    extensions: Vec<Vec<u8>>,
}

impl SetCookie {
    /// A cookie named `name` with `value` and no attributes. Nothing is
    /// checked until [`to_header_value`](Self::to_header_value).
    pub fn new(name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Self {
        Self {
            name: name.as_ref().to_vec(),
            value: value.as_ref().to_vec(),
            ..Self::default()
        }
    }

    /// A cookie that removes the user agent's cookie named `name` (with
    /// the same `Domain` and `Path`, which the caller adds): an empty
    /// value that expired at the Unix epoch. The server grammar has no
    /// `Max-Age=0` (§4.1.1), so an `Expires` date in the past does it.
    pub fn removal(name: impl AsRef<[u8]>) -> Self {
        Self::new(name, "").with_expires(HttpDate::UNIX_EPOCH)
    }

    /// Parses a `set-cookie-string` as a user agent does (§5.6). Returns
    /// `None` if the user agent ignores the whole field line: it holds a
    /// control character other than a tab, or the name and value are
    /// longer than 4096 bytes together.
    ///
    /// The name and value lose their leading and trailing spaces and
    /// tabs. A line without `=` before the first `;` is a cookie with an
    /// empty name. Attributes with unknown names, values over 1024 bytes,
    /// unparsable `Expires` dates and malformed `Max-Age` values are
    /// ignored; of repeated attributes, the last one counts. The `Domain`
    /// value loses one leading `.` and is lowercased (§5.6.3). Nothing is
    /// percent-decoded.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.iter().any(|&b| is_ctl_but_tab(b)) {
            return None;
        }
        let (pair, mut attributes) = match bytes.iter().position(|&b| b == b';') {
            Some(i) => (&bytes[..i], &bytes[i..]),
            None => (bytes, &b""[..]),
        };
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (&b""[..], pair),
        };
        let (name, value) = (trim_wsp(name), trim_wsp(value));
        if name.len() + value.len() > MAX_NAME_VALUE {
            return None;
        }
        let mut cookie = Self::new(name, value);
        while let [b';', rest @ ..] = attributes {
            let end = rest.iter().position(|&b| b == b';').unwrap_or(rest.len());
            let av = &rest[..end];
            attributes = &rest[end..];
            let (name, value) = match av.iter().position(|&b| b == b'=') {
                Some(i) => (&av[..i], &av[i + 1..]),
                None => (av, &b""[..]),
            };
            let (name, value) = (trim_wsp(name), trim_wsp(value));
            if value.len() > MAX_ATTRIBUTE_VALUE {
                continue;
            }
            cookie.parse_attribute(name, value, av);
        }
        Some(cookie)
    }

    fn parse_attribute(&mut self, name: &[u8], value: &[u8], av: &[u8]) {
        if name.eq_ignore_ascii_case(b"expires") {
            if let Some(date) = parse_cookie_date(value) {
                self.expires = Some(date);
            }
        } else if name.eq_ignore_ascii_case(b"max-age") {
            if let Some(secs) = parse_max_age(value) {
                self.max_age = Some(secs);
            }
        } else if name.eq_ignore_ascii_case(b"domain") {
            let domain = value.strip_prefix(b".").unwrap_or(value);
            self.domain = Some(domain.to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case(b"path") {
            self.path = Some(value.to_vec());
        } else if name.eq_ignore_ascii_case(b"secure") {
            self.secure = true;
        } else if name.eq_ignore_ascii_case(b"httponly") {
            self.http_only = true;
        } else if name.eq_ignore_ascii_case(b"samesite") {
            self.same_site = if value.eq_ignore_ascii_case(b"strict") {
                SameSite::Strict
            } else if value.eq_ignore_ascii_case(b"lax") {
                SameSite::Lax
            } else if value.eq_ignore_ascii_case(b"none") {
                SameSite::None
            } else {
                SameSite::Default
            };
        } else {
            self.extensions.push(trim_wsp(av).to_vec());
        }
    }

    /// Sets the `Expires` attribute.
    pub fn with_expires(mut self, date: HttpDate) -> Self {
        self.expires = Some(date);
        self
    }

    /// Sets the `Max-Age` attribute, in seconds. A server may send only
    /// positive values (§4.1.1); to remove a cookie, see
    /// [`removal`](Self::removal).
    pub fn with_max_age(mut self, secs: i64) -> Self {
        self.max_age = Some(secs);
        self
    }

    /// Sets the `Domain` attribute: the cookie also goes to the
    /// subdomains of `domain`, which must domain-match the host that sets
    /// it (§4.1.2.3). One leading `.` is dropped, as a received `Domain`
    /// attribute's is (§5.6.3).
    pub fn with_domain(mut self, domain: impl AsRef<[u8]>) -> Self {
        let domain = domain.as_ref();
        self.domain = Some(domain.strip_prefix(b".").unwrap_or(domain).to_vec());
        self
    }

    /// Sets the `Path` attribute.
    pub fn with_path(mut self, path: impl AsRef<[u8]>) -> Self {
        self.path = Some(path.as_ref().to_vec());
        self
    }

    /// Sets or clears the `Secure` attribute.
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    /// Sets or clears the `HttpOnly` attribute.
    pub fn with_http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }

    /// Sets the `SameSite` attribute; [`SameSite::Default`] leaves it
    /// out.
    pub fn with_same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// Adds an attribute this module does not know (`extension-av`), such
    /// as `Partitioned`, written as is.
    pub fn with_extension(mut self, av: impl AsRef<[u8]>) -> Self {
        self.extensions.push(av.as_ref().to_vec());
        self
    }

    /// The cookie's name.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The cookie's value, with its double quotes if it has them.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// The `Expires` attribute.
    pub fn expires(&self) -> Option<HttpDate> {
        self.expires
    }

    /// The `Max-Age` attribute, in seconds; parsed values may be zero or
    /// negative, and saturate at the `i64` limits.
    pub fn max_age(&self) -> Option<i64> {
        self.max_age
    }

    /// The `Domain` attribute, without a leading `.` once parsed.
    pub fn domain(&self) -> Option<&[u8]> {
        self.domain.as_deref()
    }

    /// The `Path` attribute, as written: a parsed value that is empty or
    /// does not start with `/` stands for the default path (§5.6.4).
    pub fn path(&self) -> Option<&[u8]> {
        self.path.as_deref()
    }

    /// Whether the `Secure` attribute is set.
    pub fn secure(&self) -> bool {
        self.secure
    }

    /// Whether the `HttpOnly` attribute is set.
    pub fn http_only(&self) -> bool {
        self.http_only
    }

    /// The `SameSite` attribute.
    pub fn same_site(&self) -> SameSite {
        self.same_site
    }

    /// The attributes this module does not know, as written.
    pub fn extensions(&self) -> impl Iterator<Item = &[u8]> {
        self.extensions.iter().map(Vec::as_slice)
    }

    /// Checks the cookie against the grammar and rules of servers (§4.1)
    /// and writes it as a field value, marked sensitive so that HTTP/2
    /// never indexes it.
    ///
    /// The name must be a token and the value `cookie-octet`s, optionally
    /// in double quotes; `Max-Age` must be positive and `Domain` a host
    /// name. A `SameSite=None` cookie, and one whose name starts with
    /// `__Secure-` or `__Host-` (in any case), must be `Secure`; a
    /// `__Host-` one must also have `Path=/` and no `Domain` (§4.1.3).
    /// User agents ignore cookies that break these rules.
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidCookie> {
        self.check()?;
        let mut out = Vec::with_capacity(self.name.len() + self.value.len() + 64);
        out.extend_from_slice(&self.name);
        out.push(b'=');
        out.extend_from_slice(&self.value);
        if let Some(date) = self.expires {
            out.extend_from_slice(b"; Expires=");
            out.extend_from_slice(date.to_header_value().as_bytes());
        }
        if let Some(secs) = self.max_age {
            out.extend_from_slice(b"; Max-Age=");
            out.extend_from_slice(HeaderValue::from_u64(secs as u64).as_bytes());
        }
        if let Some(domain) = &self.domain {
            out.extend_from_slice(b"; Domain=");
            out.extend_from_slice(domain);
        }
        if let Some(path) = &self.path {
            out.extend_from_slice(b"; Path=");
            out.extend_from_slice(path);
        }
        if self.secure {
            out.extend_from_slice(b"; Secure");
        }
        if self.http_only {
            out.extend_from_slice(b"; HttpOnly");
        }
        if let Some(same_site) = self.same_site.as_str() {
            out.extend_from_slice(b"; SameSite=");
            out.extend_from_slice(same_site.as_bytes());
        }
        for av in &self.extensions {
            out.extend_from_slice(b"; ");
            out.extend_from_slice(av);
        }
        let mut value =
            HeaderValue::from_vec(out).map_err(|_| InvalidCookie(InvalidCookieKind::Value))?;
        value.set_sensitive(true);
        Ok(value)
    }

    fn check(&self) -> Result<(), InvalidCookie> {
        let fail = |kind| Err(InvalidCookie(kind));
        if !is_token(&self.name) {
            return fail(InvalidCookieKind::Name);
        }
        let value = match &self.value[..] {
            [b'"', inner @ .., b'"'] => inner,
            value => value,
        };
        if !value.iter().all(|&b| is_cookie_octet(b)) {
            return fail(InvalidCookieKind::Value);
        }
        if self.name.len() + self.value.len() > MAX_NAME_VALUE {
            return fail(InvalidCookieKind::TooLong);
        }
        if self.max_age.is_some_and(|secs| secs <= 0) {
            return fail(InvalidCookieKind::MaxAge);
        }
        if let Some(domain) = &self.domain
            && !is_subdomain(domain)
        {
            return fail(InvalidCookieKind::Domain);
        }
        if let Some(path) = &self.path
            && (path.len() > MAX_ATTRIBUTE_VALUE
                || !path.iter().all(|&b| is_av_octet(b))
                || trim_wsp(path).len() != path.len())
        {
            return fail(InvalidCookieKind::Path);
        }
        for (i, av) in self.extensions.iter().enumerate() {
            // A server must not send one attribute twice (§4.1.1).
            let repeated = self.extensions[..i]
                .iter()
                .any(|earlier| extension_name(earlier).eq_ignore_ascii_case(extension_name(av)));
            if !is_extension(av) || repeated {
                return fail(InvalidCookieKind::Extension);
            }
        }
        let secure_prefix = has_prefix(&self.name, b"__secure-");
        let host_prefix = has_prefix(&self.name, b"__host-");
        if (secure_prefix || host_prefix || self.same_site == SameSite::None) && !self.secure {
            return fail(InvalidCookieKind::NotSecure);
        }
        if host_prefix && (self.domain.is_some() || self.path.as_deref() != Some(b"/")) {
            return fail(InvalidCookieKind::HostPrefix);
        }
        Ok(())
    }
}

impl fmt::Display for SetCookie {
    /// The cookie's name, `=` and value, with control bytes and non-ASCII
    /// bytes escaped; attributes are left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::token::write_escaped(f, &self.name, false)?;
        f.write_str("=")?;
        crate::token::write_escaped(f, &self.value, false)
    }
}

/// Adds `cookie` to `headers` as a new `Set-Cookie` field line. Fails if
/// the cookie breaks the server rules ([`SetCookie::to_header_value`]) or
/// if `headers` already sets a cookie of the same name: a response must
/// not set one name twice (§4.1.1).
pub fn append_set_cookie(headers: &mut HeaderMap, cookie: &SetCookie) -> Result<(), InvalidCookie> {
    let value = cookie.to_header_value()?;
    let duplicate = headers
        .get_all(HeaderName::SET_COOKIE)
        .filter_map(|line| SetCookie::parse(line.as_bytes()))
        .any(|other| other.name == cookie.name);
    if duplicate {
        return Err(InvalidCookie(InvalidCookieKind::Duplicate));
    }
    headers.append(HeaderName::SET_COOKIE, value);
    Ok(())
}

/// The `Max-Age` value of §5.6.2: an optional `-` and digits. Values
/// beyond `i64` saturate.
fn parse_max_age(value: &[u8]) -> Option<i64> {
    let (negative, digits) = match value {
        [b'-', rest @ ..] => (true, rest),
        _ => (false, value),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let magnitude = digits.iter().fold(0_i64, |n, &d| {
        n.saturating_mul(10).saturating_add(i64::from(d - b'0'))
    });
    Some(if negative { -magnitude } else { magnitude })
}

/// `%x00-08 / %x0A-1F / %x7F`: the control characters other than a tab
/// that make a user agent ignore a cookie (§5.6 step 1, §5.7 step 3).
pub(super) const fn is_ctl_but_tab(b: u8) -> bool {
    matches!(b, 0x00..=0x08 | 0x0a..=0x1f | 0x7f)
}

/// The bytes without leading and trailing `WSP` (space and tab).
pub(super) fn trim_wsp(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// `cookie-octet`: visible ASCII without `"`, `,`, `;` and `\`.
const fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
}

/// `av-octet`: any `CHAR` except controls and `;`.
const fn is_av_octet(b: u8) -> bool {
    matches!(b, 0x20..=0x3a | 0x3c..=0x7e)
}

/// `extension-av`: `av-octet`s without leading or trailing whitespace,
/// and not named like an attribute this module writes itself (a server
/// must not send one attribute twice).
fn is_extension(av: &[u8]) -> bool {
    const KNOWN: [&[u8]; 7] = [
        b"expires",
        b"max-age",
        b"domain",
        b"path",
        b"secure",
        b"httponly",
        b"samesite",
    ];
    if av.is_empty() || !av.iter().all(|&b| is_av_octet(b)) || trim_wsp(av).len() != av.len() {
        return false;
    }
    let name = extension_name(av);
    !KNOWN.iter().any(|known| name.eq_ignore_ascii_case(known))
}

/// The name of an `extension-av`: the part before any `=`, without
/// surrounding whitespace.
fn extension_name(av: &[u8]) -> &[u8] {
    trim_wsp(av.split(|&b| b == b'=').next().unwrap_or(av))
}

/// A `subdomain` (RFC 1034 §3.5, as RFC 1123 §2.1 relaxes it): labels of
/// letters, digits and hyphens that start and end with a letter or
/// digit, at most 63 bytes each and 253 in all.
fn is_subdomain(domain: &[u8]) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split(|&b| b == b'.').all(|label| {
            label.first().is_some_and(u8::is_ascii_alphanumeric)
                && label.last().is_some_and(u8::is_ascii_alphanumeric)
                && label.len() <= 63
                && label
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
