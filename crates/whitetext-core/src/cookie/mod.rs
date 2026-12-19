//! HTTP cookies: the `Set-Cookie` and `Cookie` fields and the user agent's
//! cookie store, after draft-ietf-httpbis-rfc6265bis-22 ("RFC 6265bis"),
//! which obsoletes RFC 6265.
//!
//! Servers build cookies with [`SetCookie`], which checks the grammar
//! and rules that servers must follow (§4.1) when it writes the field,
//! and read the cookies of a request with [`request_cookies`] or
//! [`find_cookie`] (§4.2).
//!
//! User agents parse `Set-Cookie` lines with the lenient algorithm of
//! §5.6 ([`SetCookie::parse`], [`parse_cookie_date`]) and keep the
//! cookies in a [`Jar`], which applies the storage model (§5.7), the
//! lifetime limit (§5.5), eviction, and the retrieval algorithm that
//! builds the `Cookie` field of a request (§5.8). A [`Context`] tells the
//! jar about the request: its host and path, whether its connection is
//! secure, and its same-site status (§5.2).
//!
//! ```
//! use whitetext_core::cookie::{self, Context, Jar, SameSite, SetCookie};
//! use whitetext_core::date::HttpDate;
//! use whitetext_core::{HeaderMap, StatusCode};
//!
//! // The server sets a cookie.
//! let mut response = HeaderMap::new();
//! let sid = SetCookie::new("SID", "31d4d96e407aad42").with_path("/").with_http_only(true);
//! cookie::append_set_cookie(&mut response, &sid.with_same_site(SameSite::Lax))?;
//!
//! // The user agent stores it, and sends it with the next request.
//! let now = HttpDate::from_unix_secs(1_700_000_000).unwrap();
//! let mut jar = Jar::new();
//! let context = Context::new("example.com", "/");
//! jar.store_response(StatusCode::OK, &response, &context, now);
//! let mut request = HeaderMap::new();
//! jar.add_cookie_header(&mut request, &Context::new("example.com", "/account"), now);
//!
//! // The server reads it.
//! assert_eq!(cookie::find_cookie(&request, b"SID"), Some(&b"31d4d96e407aad42"[..]));
//! # Ok::<(), cookie::InvalidCookie>(())
//! ```
//!
//! # Earlier specifications
//!
//! The newest specification wins. RFC 6265bis obsoletes RFC 6265, which
//! obsoleted RFC 2965 and RFC 2109 (RFC 6265 §1), so:
//!
//! - RFC 2965's `Set-Cookie2` and `Cookie2` fields are not supported: a
//!   [`Jar`] never reads `Set-Cookie2`, and nothing sends `Cookie2`.
//! - RFC 2109's attributes (`Comment`, `Version`) are unknown attributes,
//!   ignored by user agents and kept by [`SetCookie::extensions`]. A
//!   comma does not separate cookies in a `Set-Cookie` line, and the
//!   `$Version`, `$Path` and `$Domain` items of an RFC 2109 `Cookie`
//!   field are cookies with those names.
//! - RFC 6265's rules give way to RFC 6265bis's: `SameSite`, the
//!   `__Secure-` and `__Host-` prefixes, the 400-day lifetime limit, the
//!   4096-byte name and value limit, the refusal of control characters,
//!   and the protection of `Secure` cookies from insecure origins.
//!
//! # Limits
//!
//! Host names must already be ASCII (A-labels): the jar refuses U-labels
//! rather than map them, since that needs the IDNA tables. Without a
//! public suffix list it only treats single-label domains as public
//! suffixes ([`SingleLabel`]); give it the Public Suffix List with
//! [`Jar::with_public_suffixes`] where servers are not trusted (§8.9).

mod context;
mod cookie_field;
mod date;
mod host;
mod jar;
mod retrieve;
mod set_cookie;
#[cfg(test)]
mod syntax_tests;
#[cfg(test)]
mod tests;

use core::fmt;

pub use context::{Api, Context, Site};
pub use cookie_field::{CookiePair, find_cookie, parse_cookie_line, request_cookies};
pub use date::parse_cookie_date;
pub use jar::{Cookie, Ignored, Jar, JarConfig, MAX_LIFETIME_SECS};
pub use set_cookie::{SameSite, SetCookie, append_set_cookie};

/// The most bytes a cookie's name and value may have together (§5.6
/// step 5, §5.7 step 4).
pub const MAX_NAME_VALUE: usize = 4096;

/// The most bytes an attribute value may have; longer ones are ignored
/// (§5.6, §5.7 steps 7 and 11).
pub const MAX_ATTRIBUTE_VALUE: usize = 1024;

/// Decides which domains are public suffixes, such as `com` or `co.uk`,
/// for which no cookie may be set (§5.7 step 9, §8.9).
///
/// A closure `Fn(&str) -> bool` is a list. The domain is lowercase ASCII
/// without a leading dot.
pub trait PublicSuffixes: Send + Sync {
    /// Whether `domain` is a public suffix.
    fn is_public_suffix(&self, domain: &str) -> bool;
}

impl<F> PublicSuffixes for F
where
    F: Fn(&str) -> bool + Send + Sync,
{
    fn is_public_suffix(&self, domain: &str) -> bool {
        self(domain)
    }
}

/// The fallback [`PublicSuffixes`] of a [`Jar`]: every domain with a
/// single label (`com`, `example`, `localhost`) and no other. A cookie
/// with `Domain=localhost` set by `localhost` itself is still accepted,
/// as a host-only cookie.
#[derive(Clone, Copy, Debug, Default)]
pub struct SingleLabel;

impl PublicSuffixes for SingleLabel {
    fn is_public_suffix(&self, domain: &str) -> bool {
        !domain.contains('.') && !domain.starts_with('[')
    }
}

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
    /// `Path` holds a control character or `;`, has surrounding
    /// whitespace (which user agents would drop), or is over 1024 bytes.
    Path,
    /// An extension attribute is empty, holds a control character or
    /// `;`, has surrounding whitespace, has the name of a known
    /// attribute, or has the name of another extension attribute.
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
