//! The `Cookie` request field (§4.2, §5.8.1) as a server reads it.

use core::fmt;

use super::set_cookie::trim_wsp;
use crate::{HeaderMap, HeaderName};

/// One `cookie-pair` of a `Cookie` field: a name and a value, as the
/// user agent stored them.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CookiePair<'a> {
    name: &'a [u8],
    value: &'a [u8],
}

impl<'a> CookiePair<'a> {
    /// The name; empty for a cookie that was set without one.
    pub fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The value, with its double quotes if it has them (they are part
    /// of the value, §4.1.1).
    pub fn value(&self) -> &'a [u8] {
        self.value
    }
}

impl fmt::Debug for CookiePair<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookiePair(")?;
        crate::token::write_escaped(f, self.name, false)?;
        // The value is a secret more often than not.
        f.write_str("=…)")
    }
}

/// The cookies of one `Cookie` field line, in order.
///
/// The line is read leniently, as servers must tolerate what user agents
/// send: it is split at every `;`, each piece loses its surrounding
/// whitespace, empty pieces are skipped, and a piece without `=` is a
/// cookie with an empty name, which is how user agents send one (§5.8.3).
/// Nothing is unquoted or decoded.
///
/// ```
/// use whitetext_core::cookie::parse_cookie_line;
///
/// let pairs: Vec<_> = parse_cookie_line(b"SID=31d4d96e407aad42; lang=en-US;;bare")
///     .map(|p| (p.name(), p.value()))
///     .collect();
/// assert_eq!(
///     pairs,
///     [(&b"SID"[..], &b"31d4d96e407aad42"[..]), (b"lang", b"en-US"), (b"", b"bare")],
/// );
/// ```
pub fn parse_cookie_line(line: &[u8]) -> impl Iterator<Item = CookiePair<'_>> {
    line.split(|&b| b == b';')
        .map(trim_wsp)
        .filter(|piece| !piece.is_empty())
        .map(|piece| match piece.iter().position(|&b| b == b'=') {
            Some(i) => CookiePair {
                name: trim_wsp(&piece[..i]),
                value: trim_wsp(&piece[i + 1..]),
            },
            None => CookiePair {
                name: b"",
                value: piece,
            },
        })
}

/// The cookies of every `Cookie` field line of a request, in order: a
/// server must accept a field that HTTP/2 or HTTP/3 split into several
/// lines (§4.2.1). A server should not rely on the order, nor on there
/// being one cookie per name (§4.2.2).
pub fn request_cookies(headers: &HeaderMap) -> impl Iterator<Item = CookiePair<'_>> {
    headers
        .get_all(HeaderName::COOKIE)
        .flat_map(|line| parse_cookie_line(line.as_bytes()))
}

/// The value of the first cookie named `name` in the request's `Cookie`
/// field lines.
///
/// ```
/// use whitetext_core::cookie::find_cookie;
/// use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
///
/// let mut headers = HeaderMap::new();
/// headers.append(HeaderName::COOKIE, HeaderValue::from_static("a=1"));
/// headers.append(HeaderName::COOKIE, HeaderValue::from_static("SID=xyz; b=2"));
/// assert_eq!(find_cookie(&headers, b"SID"), Some(&b"xyz"[..]));
/// assert_eq!(find_cookie(&headers, b"sid"), None);
/// ```
pub fn find_cookie<'a>(headers: &'a HeaderMap, name: &[u8]) -> Option<&'a [u8]> {
    request_cookies(headers)
        .find(|pair| pair.name == name)
        .map(|pair| pair.value)
}
