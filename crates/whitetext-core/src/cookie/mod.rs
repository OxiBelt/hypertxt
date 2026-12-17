//! HTTP cookies: the `Set-Cookie` and `Cookie` fields, after
//! draft-ietf-httpbis-rfc6265bis-22 ("RFC 6265bis"), which obsoletes RFC
//! 6265.
//!
//! Servers build cookies with [`SetCookie`], which checks the grammar
//! and rules that servers must follow (§4.1) when it writes the field,
//! and read the cookies of a request with [`request_cookies`] or
//! [`find_cookie`] (§4.2).
//!
//! User agents parse `Set-Cookie` lines with the lenient algorithm of
//! §5.6 ([`SetCookie::parse`], [`parse_cookie_date`]).
//!
//! ```
//! use whitetext_core::cookie::{self, SameSite, SetCookie};
//! use whitetext_core::{HeaderMap, HeaderName};
//!
//! // The server sets a cookie.
//! let mut response = HeaderMap::new();
//! let sid = SetCookie::new("SID", "31d4d96e407aad42").with_path("/").with_http_only(true);
//! cookie::append_set_cookie(&mut response, &sid.with_same_site(SameSite::Lax))?;
//!
//! // The user agent reads it.
//! let line = response.get(HeaderName::SET_COOKIE).unwrap();
//! let parsed = SetCookie::parse(line.as_bytes()).unwrap();
//! assert_eq!(parsed.same_site(), SameSite::Lax);
//! # Ok::<(), cookie::InvalidCookie>(())
//! ```
//!
//! # Earlier specifications
//!
//! The newest specification wins. RFC 6265bis obsoletes RFC 6265, which
//! obsoleted RFC 2965 and RFC 2109 (RFC 6265 §1), so:
//!
//! - RFC 2965's `Set-Cookie2` and `Cookie2` fields are not supported:
//!   nothing reads `Set-Cookie2` or sends `Cookie2`.
//! - RFC 2109's attributes (`Comment`, `Version`) are unknown attributes,
//!   ignored by user agents and kept by [`SetCookie::extensions`]. A
//!   comma does not separate cookies in a `Set-Cookie` line, and the
//!   `$Version`, `$Path` and `$Domain` items of an RFC 2109 `Cookie`
//!   field are cookies with those names.
//! - RFC 6265's rules give way to RFC 6265bis's: `SameSite`, the
//!   `__Secure-` and `__Host-` prefixes, the 400-day lifetime limit, the
//!   4096-byte name and value limit, the refusal of control characters,
//!   and the protection of `Secure` cookies from insecure origins.

mod cookie_field;
mod date;
mod set_cookie;
#[cfg(test)]
mod syntax_tests;

use core::fmt;

pub use cookie_field::{CookiePair, find_cookie, parse_cookie_line, request_cookies};
pub use date::parse_cookie_date;
pub use set_cookie::{SameSite, SetCookie, append_set_cookie};

/// The most bytes a cookie's name and value may have together (§5.6
/// step 5).
pub const MAX_NAME_VALUE: usize = 4096;

/// The most bytes an attribute value may have; longer ones are ignored
/// (§5.6).
pub const MAX_ATTRIBUTE_VALUE: usize = 1024;

/// Why a [`SetCookie`] cannot be sent by a server (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCookie(InvalidCookieKind);

impl InvalidCookie {
    /// What is wrong.
    pub fn kind(&self) -> InvalidCookieKind {
        self.0
    }
}

/// The rule a [`SetCookie`] breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InvalidCookieKind {
    /// The name is not a token.
    Name,
    /// The value holds a byte other than a `cookie-octet`.
    Value,
    /// The name and value are over 4096 bytes together.
    TooLong,
    /// `Max-Age` is not positive.
    MaxAge,
    /// `Domain` is not a host name.
    Domain,
    /// `Path` holds a control character or `;`, or is over 1024 bytes.
    Path,
    /// An extension attribute is empty, holds a control character or
    /// `;`, has surrounding whitespace, or has the name of a known
    /// attribute.
    Extension,
    /// A `SameSite=None`, `__Secure-` or `__Host-` cookie is not
    /// `Secure`.
    NotSecure,
    /// A `__Host-` cookie has a `Domain` or a `Path` other than `/`.
    HostPrefix,
    /// The response already sets a cookie with this name.
    Duplicate,
}

impl fmt::Display for InvalidCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            InvalidCookieKind::Name => "cookie name is not a token",
            InvalidCookieKind::Value => "cookie value holds an invalid byte",
            InvalidCookieKind::TooLong => "cookie name and value are over 4096 bytes",
            InvalidCookieKind::MaxAge => "cookie Max-Age is not positive",
            InvalidCookieKind::Domain => "cookie Domain is not a host name",
            InvalidCookieKind::Path => "cookie Path is invalid",
            InvalidCookieKind::Extension => "cookie extension attribute is invalid",
            InvalidCookieKind::NotSecure => "cookie must be Secure",
            InvalidCookieKind::HostPrefix => "__Host- cookie must have Path=/ and no Domain",
            InvalidCookieKind::Duplicate => "response already sets a cookie with this name",
        })
    }
}

impl core::error::Error for InvalidCookie {}

/// Whether `name` starts with `prefix` (lowercase), in any case (§5.4).
fn has_prefix(name: &[u8], prefix: &[u8]) -> bool {
    name.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}
