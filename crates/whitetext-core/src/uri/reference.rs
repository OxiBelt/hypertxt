//! URI references (RFC 3986 §4.1): parsing, resolution and normalization.

use alloc::string::{String, ToString};
use core::fmt;
use core::str::FromStr;

use super::percent::{self, is_pchar};
use super::{
    Authority, InvalidUri, PathAndQuery, Scheme, Uri, UriError, is_ip_literal, is_sub_delim,
    is_unreserved,
};

/// A URI reference (RFC 3986 §4.1): an absolute URI such as
/// `https://user@example.com:8080/a/b?q#frag`, or a relative reference
/// such as `../c?q`, `//host/p` or `#frag`, to be resolved against a base
/// URI.
///
/// [`parse`](Self::parse) follows the grammar of RFC 3986 exactly:
/// characters it does not allow (spaces, non-ASCII bytes, `"`, `<`, `{`
/// and the like) and malformed percent-encodings are refused, and the
/// components are kept as written, except that the scheme is folded to
/// lowercase. [`resolve`](Self::resolve) implements §5.2, and
/// [`normalize`](Self::normalize) the syntax- and scheme-based
/// normalizations of §6.2.2 and §6.2.3, after which equal references
/// identify the same resource. `==` compares the components as they are.
///
/// Unlike [`Uri`], which holds the target of a request, a reference may
/// carry user information and a fragment. [`to_uri`](Self::to_uri) turns
/// an absolute reference into a [`Uri`].
///
/// ```
/// use whitetext_core::uri::Reference;
///
/// let base = Reference::parse(b"http://a/b/c/d;p?q").unwrap();
/// let target = Reference::parse(b"../g#s").unwrap().resolve(&base).unwrap();
/// assert_eq!(target.to_string(), "http://a/b/g#s");
///
/// let mut uri = Reference::parse(b"HTTP://Example.COM:80/%7Ea/./b").unwrap();
/// uri.normalize();
/// assert_eq!(uri.to_string(), "http://example.com/~a/b");
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    scheme: Option<String>,
    authority: Option<Auth>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Auth {
    userinfo: Option<String>,
    host: String,
    port: Option<String>,
}

fn is_userinfo(b: u8) -> bool {
    is_unreserved(b) || is_sub_delim(b) || b == b':'
}

fn is_reg_name(b: u8) -> bool {
    is_unreserved(b) || is_sub_delim(b)
}

fn is_path(b: u8) -> bool {
    is_pchar(b) || b == b'/'
}

fn is_query(b: u8) -> bool {
    is_pchar(b) || b == b'/' || b == b'?'
}

/// `bytes` as a string, if every byte is allowed (with valid
/// percent-encodings). Allowed bytes are ASCII.
fn component(bytes: &[u8], allowed: fn(u8) -> bool, error: UriError) -> Result<String, InvalidUri> {
    if !percent::is_valid(bytes, allowed) {
        return Err(InvalidUri(error));
    }
    core::str::from_utf8(bytes)
        .map(String::from)
        .map_err(|_| InvalidUri(error))
}

fn parse_authority(bytes: &[u8]) -> Result<Auth, InvalidUri> {
    let err = InvalidUri(UriError::Authority);
    let (userinfo, rest) = match bytes.iter().position(|&b| b == b'@') {
        Some(at) => (
            Some(component(&bytes[..at], is_userinfo, UriError::Authority)?),
            &bytes[at + 1..],
        ),
        None => (None, bytes),
    };
    let host_len = if rest.first() == Some(&b'[') {
        let close = rest.iter().position(|&b| b == b']').ok_or(err)?;
        if !is_ip_literal(&rest[1..close]) {
            return Err(err);
        }
        close + 1
    } else {
        // An IPv4 address is a registered name to the grammar too.
        rest.iter().position(|&b| b == b':').unwrap_or(rest.len())
    };
    let host = &rest[..host_len];
    if !host.starts_with(b"[") && !percent::is_valid(host, is_reg_name) {
        return Err(err);
    }
    let host = core::str::from_utf8(host).map_err(|_| err)?;
    let port = match &rest[host_len..] {
        [] => None,
        [b':', digits @ ..] if digits.iter().all(u8::is_ascii_digit) => {
            Some(core::str::from_utf8(digits).map_err(|_| err)?)
        }
        _ => return Err(err),
    };
    Ok(Auth {
        userinfo,
        host: String::from(host),
        port: port.map(String::from),
    })
}

impl Reference {
    /// Parses a URI reference: an absolute URI or a relative reference
    /// (RFC 3986 §4.1).
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidUri> {
        // Appendix B splits the components; each is then checked against
        // its own rule.
        let (bytes, fragment) = match bytes.iter().position(|&b| b == b'#') {
            Some(hash) => (
                &bytes[..hash],
                Some(component(&bytes[hash + 1..], is_query, UriError::Fragment)?),
            ),
            None => (bytes, None),
        };
        let (bytes, query) = match bytes.iter().position(|&b| b == b'?') {
            Some(q) => (
                &bytes[..q],
                Some(component(&bytes[q + 1..], is_query, UriError::Path)?),
            ),
            None => (bytes, None),
        };
        let first_delim = bytes.iter().position(|&b| matches!(b, b':' | b'/'));
        let (scheme, rest) = match first_delim {
            Some(colon) if bytes[colon] == b':' => {
                // A `:` before any `/` ends a scheme: a relative path's
                // first segment cannot hold one (`path-noscheme`).
                let scheme = Scheme::from_bytes(&bytes[..colon])?;
                (Some(String::from(scheme.as_str())), &bytes[colon + 1..])
            }
            _ => (None, bytes),
        };
        let (authority, path) = match rest.strip_prefix(b"//") {
            Some(rest) => {
                let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
                (Some(parse_authority(&rest[..end])?), &rest[end..])
            }
            None => (None, rest),
        };
        let path = component(path, is_path, UriError::Path)?;
        Ok(Self {
            scheme,
            authority,
            path,
            query,
            fragment,
        })
    }

    /// Parses a URI reference as found in the wild, such as in a
    /// `Location` field: spaces, controls, non-ASCII bytes and the other
    /// bytes that RFC 3986 never allows (`"`, `<`, `>`, `\`, `^`, `` ` ``,
    /// `{`, `|`, `}`) are percent-encoded, as are a `%` that does not start
    /// a valid encoding, every `#` after the first and `[` or `]` outside
    /// the authority (as in `?a[]=1`); the result is then
    /// parsed strictly. A non-ASCII host is percent-encoded too (no IDNA
    /// mapping), and `\` is data, not a path separator.
    pub fn parse_lenient(bytes: &[u8]) -> Result<Self, InvalidUri> {
        // Brackets are kept only in the authority, for an IP literal; it
        // ends at the first `/`, `?` or `#` after `//`.
        let authority = lenient_authority(bytes);
        let mut text = String::with_capacity(bytes.len());
        let mut seen_hash = false;
        for (i, &b) in bytes.iter().enumerate() {
            let keep = match b {
                b'%' => percent::pct_at(bytes, i).is_some(),
                b'#' => !core::mem::replace(&mut seen_hash, true),
                b'[' | b']' => authority.contains(&i),
                _ => !percent::CONTROLS_AND_SPACE.contains(b),
            };
            if keep {
                text.push(char::from(b));
            } else {
                percent::encode_to(&[b], &percent::NON_UNRESERVED, &mut text);
            }
        }
        Self::parse(text.as_bytes())
    }

    /// The reference of a request target. The target's path and query may
    /// hold bytes that RFC 3986 does not allow, which are percent-encoded,
    /// and an origin-form path that starts with `//` gets a `/.` prefix so
    /// that it does not read as an authority.
    pub fn from_uri(uri: &Uri) -> Self {
        let path_and_query = uri.path_and_query().as_str();
        let (path, query) = match path_and_query.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (path_and_query, None),
        };
        let encode = |text: &str, allowed: fn(u8) -> bool| {
            let mut out = String::with_capacity(text.len());
            let bytes = text.as_bytes();
            for (i, &b) in bytes.iter().enumerate() {
                if allowed(b) || (b == b'%' && percent::pct_at(bytes, i).is_some()) {
                    out.push(char::from(b));
                } else {
                    percent::encode_to(&[b], &percent::NON_UNRESERVED, &mut out);
                }
            }
            out
        };
        let mut reference = Self {
            scheme: uri.scheme().map(|s| String::from(s.as_str())),
            authority: uri.authority().map(|a| Auth {
                userinfo: None,
                host: String::from(a.host()),
                port: a.port().map(|p| p.to_string()),
            }),
            path: encode(path, is_path),
            query: query.map(|q| encode(q, is_query)),
            fragment: None,
        };
        // An origin-form target such as `//x` is a path, not an authority.
        reference.fix_path();
        reference
    }

    /// The scheme, in lowercase, if this is not a relative reference.
    pub fn scheme(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    /// Whether the reference has an authority (`//...`), which may be
    /// empty.
    pub fn has_authority(&self) -> bool {
        self.authority.is_some()
    }

    /// The user information before `@` in the authority.
    pub fn userinfo(&self) -> Option<&str> {
        self.authority.as_ref()?.userinfo.as_deref()
    }

    /// The host of the authority, as written (with the brackets of an IP
    /// literal). Parse it with [`Host::parse`](super::Host::parse) for its
    /// kind.
    pub fn host(&self) -> Option<&str> {
        self.authority.as_ref().map(|a| a.host.as_str())
    }

    /// The port of the authority, as written: digits, possibly none (`host:`)
    /// or more than a `u16` holds.
    pub fn port(&self) -> Option<&str> {
        self.authority.as_ref()?.port.as_deref()
    }

    /// The port as a number, if there is one and it fits.
    pub fn port_u16(&self) -> Option<u16> {
        self.port()?.parse().ok()
    }

    /// The path, possibly empty.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The query, after `?`.
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// The fragment, after `#`.
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    /// Sets the fragment, which must be valid for one (`#` excluded).
    pub fn set_fragment(&mut self, fragment: Option<&str>) -> Result<(), InvalidUri> {
        self.fragment = match fragment {
            Some(f) => Some(component(f.as_bytes(), is_query, UriError::Fragment)?),
            None => None,
        };
        Ok(())
    }

    /// Whether this is an absolute URI (`absolute-URI`, §4.3): with a
    /// scheme and without a fragment. A base URI must have a scheme; its
    /// fragment is ignored.
    pub fn is_absolute(&self) -> bool {
        self.scheme.is_some() && self.fragment.is_none()
    }

    /// Whether this is a relative reference (§4.2): without a scheme.
    pub fn is_relative(&self) -> bool {
        self.scheme.is_none()
    }

    /// Resolves the reference against `base` (§5.2.2, strict): the target
    /// URI. `base` must have a scheme; its fragment is not used.
    pub fn resolve(&self, base: &Self) -> Result<Self, InvalidUri> {
        let scheme = base.scheme.clone().ok_or(InvalidUri(UriError::Scheme))?;
        let mut target = if self.scheme.is_some() {
            Self {
                path: remove_dot_segments(&self.path),
                ..self.clone()
            }
        } else if self.authority.is_some() {
            Self {
                scheme: Some(scheme),
                authority: self.authority.clone(),
                path: remove_dot_segments(&self.path),
                query: self.query.clone(),
                fragment: None,
            }
        } else {
            let (path, query) = if self.path.is_empty() {
                (
                    base.path.clone(),
                    self.query.clone().or_else(|| base.query.clone()),
                )
            } else if self.path.starts_with('/') {
                (remove_dot_segments(&self.path), self.query.clone())
            } else {
                (
                    remove_dot_segments(&merge(base, &self.path)),
                    self.query.clone(),
                )
            };
            Self {
                scheme: Some(scheme),
                authority: base.authority.clone(),
                path,
                query,
                fragment: None,
            }
        };
        target.fragment = self.fragment.clone();
        target.fix_path();
        Ok(target)
    }

    /// Normalizes the reference in place (§6.2.2, §6.2.3): the host is
    /// folded to lowercase; percent-encodings of unreserved characters are
    /// decoded and the others get uppercase digits; dot segments are
    /// removed from a path that starts with `/`; an empty port is dropped
    /// (§3.2.3); and for `http` and `https`, an empty path becomes `/` and
    /// the default port (by value, so `:080` too) is dropped. Relative and
    /// rootless paths keep their dot segments.
    pub fn normalize(&mut self) {
        if let Some(auth) = &mut self.authority {
            if let Some(userinfo) = &mut auth.userinfo {
                *userinfo = percent::normalize(userinfo, false);
            }
            auth.host = percent::normalize(&auth.host, true);
        }
        self.path = percent::normalize(&self.path, false);
        // Only a path that starts with `/` loses its dot segments
        // (§6.2.2.3): in a relative path they are meaningful, and removing
        // them from a rootless path (`urn:a/../b`) would make it absolute.
        if self.path.starts_with('/') {
            self.path = remove_dot_segments(&self.path);
        }
        for text in [&mut self.query, &mut self.fragment].into_iter().flatten() {
            *text = percent::normalize(text, false);
        }
        let default = match self.scheme.as_deref() {
            Some("http") => Some(80),
            Some("https") => Some(443),
            _ => None,
        };
        if let Some(auth) = &mut self.authority {
            // An empty port is omitted (§3.2.3), and so is the default one.
            if auth.port.as_deref().is_some_and(|p| {
                p.is_empty() || default.is_some_and(|d| p.parse::<u16>().ok() == Some(d))
            }) {
                auth.port = None;
            }
            if default.is_some() && self.path.is_empty() {
                self.path.push('/');
            }
        }
        self.fix_path();
    }

    /// The normalized reference ([`normalize`](Self::normalize)).
    pub fn normalized(&self) -> Self {
        let mut copy = self.clone();
        copy.normalize();
        copy
    }

    /// The request target for an absolute reference: scheme, authority,
    /// path and query. The fragment is dropped (it is never sent). A
    /// reference without a scheme or an authority, user information, an
    /// empty host, a host with percent-encoded control characters and a
    /// port above 65535 are refused, as [`Authority`] refuses them.
    pub fn to_uri(&self) -> Result<Uri, InvalidUri> {
        let scheme = Scheme::from_bytes(self.scheme.as_deref().unwrap_or("").as_bytes())?;
        let auth = self
            .authority
            .as_ref()
            .filter(|a| a.userinfo.is_none())
            .ok_or(InvalidUri(UriError::Authority))?;
        let mut text = auth.host.clone();
        if let Some(port) = &auth.port {
            text.push(':');
            text.push_str(port);
        }
        let authority = Authority::from_bytes(text.as_bytes())?;
        let mut target = String::with_capacity(self.path.len() + 1);
        if !self.path.starts_with('/') {
            target.push('/');
        }
        target.push_str(&self.path);
        if let Some(query) = &self.query {
            target.push('?');
            target.push_str(query);
        }
        let path = PathAndQuery::from_bytes(target.as_bytes())?;
        Ok(Uri::from_parts(Some(scheme), Some(authority), path))
    }

    /// Keeps the path from reading as an authority when there is none:
    /// `//x` becomes `/.//x`, as a path cannot start with `//` there (§3.3).
    fn fix_path(&mut self) {
        if self.authority.is_none() && self.path.starts_with("//") {
            self.path.insert_str(0, "/.");
        }
    }

    fn write(&self, f: &mut fmt::Formatter<'_>, redact: bool) -> fmt::Result {
        if let Some(scheme) = &self.scheme {
            write!(f, "{scheme}:")?;
        }
        if let Some(auth) = &self.authority {
            f.write_str("//")?;
            match &auth.userinfo {
                Some(_) if redact => f.write_str("<redacted>@")?,
                Some(userinfo) => write!(f, "{userinfo}@")?,
                None => {}
            }
            f.write_str(&auth.host)?;
            if let Some(port) = &auth.port {
                write!(f, ":{port}")?;
            }
        }
        f.write_str(&self.path)?;
        if let Some(query) = &self.query {
            write!(f, "?{query}")?;
        }
        if let Some(fragment) = &self.fragment {
            write!(f, "#{fragment}")?;
        }
        Ok(())
    }
}

/// The byte range of the authority of `bytes` as the Appendix B split
/// finds it (empty if there is none).
fn lenient_authority(bytes: &[u8]) -> core::ops::Range<usize> {
    let end = bytes
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(bytes.len());
    let start = match bytes[..end].iter().position(|&b| b == b':') {
        Some(colon) => colon + 1,
        None if end == 0 => 0,
        None => return 0..0,
    };
    if bytes.get(start..start + 2) != Some(b"//") {
        return 0..0;
    }
    let start = start + 2;
    let len = bytes[start..]
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(bytes.len() - start);
    start..start + len
}

/// Merges a relative path with the path of `base` (§5.2.3).
fn merge(base: &Reference, path: &str) -> String {
    if base.authority.is_some() && base.path.is_empty() {
        let mut merged = String::with_capacity(path.len() + 1);
        merged.push('/');
        merged.push_str(path);
        return merged;
    }
    let keep = base.path.rfind('/').map_or(0, |slash| slash + 1);
    let mut merged = String::with_capacity(keep + path.len());
    merged.push_str(&base.path[..keep]);
    merged.push_str(path);
    merged
}

/// Removes the `.` and `..` segments of `path` (§5.2.4).
pub fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output = String::with_capacity(input.len());
    let pop = |output: &mut String| {
        let at = output.rfind('/').unwrap_or(0);
        output.truncate(at);
    };
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if input.starts_with("/./") {
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = &input[3..];
            pop(&mut output);
        } else if input == "/.." {
            input = "/";
            pop(&mut output);
        } else if input == "." || input == ".." {
            input = "";
        } else {
            // The first segment, with its leading `/`; `/` is ASCII, so the
            // split falls on character boundaries.
            let start = usize::from(input.starts_with('/'));
            let end = input[start..]
                .find('/')
                .map_or(input.len(), |at| at + start);
            output.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    output
}

impl fmt::Display for Reference {
    /// The reference recomposed (§5.3).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, false)
    }
}

impl fmt::Debug for Reference {
    /// The reference in quotes, with the user information redacted: it may
    /// hold a password (`user:password@`, deprecated by §3.2.1) or a token
    /// in place of the user name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        self.write(f, true)?;
        f.write_str("\"")
    }
}

impl FromStr for Reference {
    type Err = InvalidUri;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s.as_bytes())
    }
}

impl TryFrom<&str> for Reference {
    type Error = InvalidUri;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse(s.as_bytes())
    }
}

impl From<&Uri> for Reference {
    fn from(uri: &Uri) -> Self {
        Self::from_uri(uri)
    }
}

#[cfg(test)]
#[path = "reference_tests.rs"]
mod tests;
