//! Well-known URIs (RFC 8615): the `/.well-known/` path prefix under which
//! applications register names for site-wide metadata.
//!
//! ```
//! use whitetext_core::Uri;
//! use whitetext_core::uri::{Authority, Scheme};
//! use whitetext_core::well_known::{self, WellKnown};
//!
//! let name = WellKnown::new("security.txt")?;
//! assert_eq!(name.path(), "/.well-known/security.txt");
//! let uri = name.uri(Scheme::HTTPS, Authority::from_bytes(b"example.com")?)?;
//! assert_eq!(uri.to_string(), "https://example.com/.well-known/security.txt");
//!
//! // A server routes requests by the name, and sees what follows it.
//! assert_eq!(well_known::split("/.well-known/masque/udp/192.0.2.6/443/"),
//!            Some(("masque", "/udp/192.0.2.6/443/")));
//! assert_eq!(well_known::split("/foo/.well-known/example"), None);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! Registered names are `segment-nz` (RFC 3986 §3.3): one path segment,
//! with no `/` (§3), and not the dot-segment `.` or `..`. A registration may define more path, a query or a
//! fragment after the name. The prefix is well-known only at the top of
//! the path: `/foo/.well-known/example` is not a well-known URI (§3).
//! Well-known URIs are defined for `http` and `https` (§3) and for `ws`
//! and `wss` (RFC 8307); [`supports_scheme`] says which schemes this
//! module builds URIs for.
//!
//! Paths are compared as they are written: the prefix must appear
//! literally, not percent-encoded, as clients send it.

use alloc::format;
use alloc::string::String;
use core::fmt;

use crate::uri::{Authority, PathAndQuery, Scheme, Uri, percent};

/// The path prefix of every well-known URI (§3).
pub const PREFIX: &str = "/.well-known/";

/// A registered name of the well-known URI registry (§3, §5.1): a
/// `segment-nz`, such as `security.txt` or `masque`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WellKnown {
    name: String,
}

impl WellKnown {
    /// The well-known URI suffix `name`: one or more path characters or
    /// percent-encodings, without `/`.
    pub fn new(name: &str) -> Result<Self, InvalidWellKnown> {
        if !is_segment_nz(name.as_bytes()) {
            return Err(InvalidWellKnown);
        }
        Ok(Self {
            name: String::from(name),
        })
    }

    /// The name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The path: [`PREFIX`] and the name.
    pub fn path(&self) -> String {
        format!("{PREFIX}{}", self.name)
    }

    /// The well-known URI at `authority` for `scheme`, which must be one
    /// that [`supports_scheme`].
    pub fn uri(&self, scheme: Scheme, authority: Authority) -> Result<Uri, InvalidWellKnown> {
        if !supports_scheme(&scheme) {
            return Err(InvalidWellKnown);
        }
        let path =
            PathAndQuery::from_bytes(self.path().as_bytes()).map_err(|_| InvalidWellKnown)?;
        Ok(Uri::from_parts(Some(scheme), Some(authority), path))
    }

    /// Whether `path` is this well-known URI or below it: the name may be
    /// followed by more path (`/` and anything) or by nothing.
    pub fn matches(&self, path: &str) -> bool {
        split(path).is_some_and(|(name, _)| name == self.name)
    }
}

impl fmt::Display for WellKnown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// Splits a well-known path into the registered name and what follows it
/// (empty, or starting with `/`), or `None` if `path` is not under
/// [`PREFIX`] or the name is not a `segment-nz`. A query is not part of
/// the path: pass [`PathAndQuery::path`].
pub fn split(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix(PREFIX)?;
    let end = rest.find('/').unwrap_or(rest.len());
    let (name, after) = rest.split_at(end);
    is_segment_nz(name.as_bytes()).then_some((name, after))
}

/// Whether `path` is a well-known URI path: [`PREFIX`] and a name.
pub fn is_well_known(path: &str) -> bool {
    split(path).is_some()
}

/// Whether well-known URIs are defined for `scheme`: `http` and `https`
/// (§3), `ws` and `wss` (RFC 8307 §2).
pub fn supports_scheme(scheme: &Scheme) -> bool {
    matches!(scheme.as_str(), "http" | "https" | "ws" | "wss")
}

/// `segment-nz = 1*pchar` (RFC 3986 §3.3), other than the dot-segments
/// `.` and `..`, which name no resource of their own: reference
/// resolution removes them (RFC 3986 §5.2.4).
fn is_segment_nz(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && percent::is_valid(name, percent::is_pchar)
}

/// A name that is not a `segment-nz`, or a scheme without well-known
/// URIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidWellKnown;

impl fmt::Display for InvalidWellKnown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid well-known URI")
    }
}

impl core::error::Error for InvalidWellKnown {}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn names() {
        for name in [
            "security.txt",
            "masque",
            "a%20b",
            "x:y@z!$&'()*+,;=",
            "-._~",
        ] {
            assert_eq!(WellKnown::new(name).unwrap().name(), name);
        }
        for name in ["", "a/b", "a b", "%zz", "a?b", "a#b", "\u{e9}", ".", ".."] {
            assert_eq!(WellKnown::new(name), Err(InvalidWellKnown), "{name}");
        }
    }

    #[test]
    fn splitting_paths() {
        assert_eq!(split("/.well-known/example"), Some(("example", "")));
        assert_eq!(split("/.well-known/example/"), Some(("example", "/")));
        assert_eq!(split("/.well-known/a/b/c"), Some(("a", "/b/c")));
        // Not at the top of the path, no name, or not a segment.
        for path in [
            "/foo/.well-known/example",
            "/.well-known/",
            "/.well-known",
            "/.well-known//x",
            "/.well-known/../x",
            "/.well-known/.",
            "/.well-known/a b",
            "/.WELL-KNOWN/example",
            "/%2Ewell-known/example",
            ".well-known/example",
        ] {
            assert_eq!(split(path), None, "{path}");
            assert!(!is_well_known(path));
        }
        let name = WellKnown::new("example").unwrap();
        assert!(name.matches("/.well-known/example/more"));
        assert!(!name.matches("/.well-known/examples"));
    }

    #[test]
    fn uris() {
        let name = WellKnown::new("example").unwrap();
        let host = Authority::from_bytes(b"example.com:8080").unwrap();
        for scheme in ["http", "https", "ws", "wss"] {
            let scheme = Scheme::from_bytes(scheme.as_bytes()).unwrap();
            let uri = name.uri(scheme.clone(), host.clone()).unwrap();
            assert_eq!(
                uri.to_string(),
                format!("{scheme}://example.com:8080/.well-known/example")
            );
        }
        let ftp = Scheme::from_bytes(b"ftp").unwrap();
        assert_eq!(name.uri(ftp, host), Err(InvalidWellKnown));
        assert_eq!(name.to_string(), "example");
    }
}
