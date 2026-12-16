//! Internationalized Resource Identifiers (RFC 3987).
//!
//! An IRI is a URI that may hold non-ASCII characters where a URI holds
//! their percent-encoded UTF-8: `http://example.com/caf\u{e9}` is the IRI
//! of `http://example.com/caf%C3%A9`. [`Iri`] parses IRI references,
//! resolves them against a base IRI, maps them to URIs (§3.1) and converts
//! URIs back to IRIs (§3.2), on top of the URI references of
//! [`uri::Reference`](crate::uri::Reference).
//!
//! ```
//! use whitetext_core::iri::Iri;
//!
//! let iri = Iri::parse("http://example.com/r\u{e9}sum\u{e9}?q=\u{2603}".as_bytes()).unwrap();
//! assert_eq!(iri.to_uri().to_string(), "http://example.com/r%C3%A9sum%C3%A9?q=%E2%98%83");
//!
//! let back = Iri::from_uri(&iri.to_uri());
//! assert_eq!(back, iri);
//! ```
//!
//! Not covered: the IDNA processing of host names (the `ToASCII` mapping
//! that §3.1 permits for DNS names; hosts are percent-encoded instead,
//! which RFC 3986 §3.2.2 allows), Unicode normalization (NFC, §5.3.2.2)
//! and the bidirectional rules of §4.2, which need Unicode tables that this
//! crate does not carry. The bidirectional formatting characters that §4.1
//! forbids are refused.

use alloc::string::{String, ToString};
use core::fmt;
use core::str::FromStr;

use crate::uri::{InvalidUri, Reference, remove_dot_segments};

#[cfg(test)]
#[path = "iri_tests.rs"]
mod tests;

/// An IRI reference (RFC 3987 §2.2): an IRI such as
/// `https://example.com/\u{3c0}#x`, or a relative reference such as
/// `../\u{3c0}`, to be resolved against a base IRI.
///
/// [`parse`](Self::parse) accepts exactly the IRI grammar: the URI grammar
/// of RFC 3986 with the characters of `ucschar` allowed wherever
/// unreserved characters are, and those of `iprivate` in the query too.
/// Other non-ASCII characters (controls, noncharacters, the bidirectional
/// formatting characters that §4.1 forbids) and every byte that a URI does
/// not allow are refused. The components are kept as written, except that
/// the scheme is folded to lowercase.
///
/// `==` compares the components as they are;
/// [`is_equivalent`](Self::is_equivalent) compares the normalized URIs of
/// two IRIs (§5.3.3).
#[derive(Clone)]
pub struct Iri {
    parts: Parts,
    /// The URI that the IRI maps to (§3.1): `parts` with every non-ASCII
    /// character percent-encoded.
    uri: Reference,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Parts {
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

/// The text is not a valid IRI reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIri(IriError);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IriError {
    Utf8,
    Uri(InvalidUri),
    Character,
}

impl fmt::Display for InvalidIri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            IriError::Utf8 => f.write_str("IRI is not UTF-8"),
            IriError::Uri(err) => write!(f, "invalid IRI: {err}"),
            IriError::Character => f.write_str("character not allowed in an IRI"),
        }
    }
}

impl core::error::Error for InvalidIri {}

impl From<InvalidUri> for InvalidIri {
    fn from(err: InvalidUri) -> Self {
        Self(IriError::Uri(err))
    }
}

/// Whether `c` is a `ucschar` (§2.2): a non-ASCII character that an IRI
/// may hold anywhere a URI allows unreserved characters.
fn is_ucschar(c: char) -> bool {
    let c = u32::from(c);
    match c {
        0xA0..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFEF | 0xE1000..=0xEFFFD => true,
        // Planes 1 to 13, without the two noncharacters at the end of
        // each.
        0x1_0000..=0xD_FFFD => c & 0xFFFF < 0xFFFE,
        _ => false,
    }
}

/// Whether `c` is an `iprivate` character (§2.2), allowed in the query.
fn is_iprivate(c: char) -> bool {
    matches!(
        u32::from(c),
        0xE000..=0xF8FF | 0xF_0000..=0xF_FFFD | 0x10_0000..=0x10_FFFD
    )
}

/// Whether `c` is a bidirectional formatting character that an IRI must
/// not hold (§4.1): LRM, RLM, LRE, RLE, PDF, LRO and RLO.
fn is_bidi_format(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}')
}

/// Whether [`Iri::from_uri`] keeps `c` percent-encoded although an IRI
/// may hold it: the bidirectional controls added to Unicode after RFC
/// 3987 (ALM and the isolates LRI, RLI, FSI and PDI), which would reorder
/// the text around them where the IRI is shown (§4.1, §8.1).
fn is_kept_encoded(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{2066}'..='\u{2069}')
}

/// Whether the non-ASCII character `c` may appear in an IRI component;
/// `query` allows the private-use characters too.
fn is_allowed(c: char, query: bool) -> bool {
    !is_bidi_format(c) && (is_ucschar(c) || (query && is_iprivate(c)))
}

/// Appends `text` to `out` with every non-ASCII character replaced by the
/// percent-encoding of its UTF-8 bytes (§3.1, step 2).
fn map_to(text: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        let mut buf = [0; 4];
        for &b in c.encode_utf8(&mut buf).as_bytes() {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        }
    }
}

/// The value of the hexadecimal digit `b`.
fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The byte percent-encoded at `bytes[i..i + 3]`.
fn pct_at(bytes: &[u8], i: usize) -> Option<u8> {
    match bytes.get(i..i + 3)? {
        [b'%', hi, lo] => Some(hex(*hi)? << 4 | hex(*lo)?),
        _ => None,
    }
}

/// Decodes the percent-encoded UTF-8 sequences of the URI component
/// `text` whose characters an IRI may hold (§3.2); every other
/// percent-encoding, ASCII ones included, is kept as written.
fn decode_component(text: &str, query: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some((c, len)) =
            decode_char(bytes, i).filter(|&(c, _)| is_allowed(c, query) && !is_kept_encoded(c))
        {
            out.push(c);
            i += len;
        } else {
            // A URI component is ASCII, so every byte is a character.
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    out
}

/// The non-ASCII character whose UTF-8 bytes are percent-encoded at
/// `bytes[i..]`, and the length of its encoding.
fn decode_char(bytes: &[u8], i: usize) -> Option<(char, usize)> {
    let lead = pct_at(bytes, i)?;
    let len = match lead {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let mut buf = [0; 4];
    buf[0] = lead;
    for (k, slot) in buf.iter_mut().enumerate().take(len).skip(1) {
        *slot = pct_at(bytes, i + 3 * k)?;
    }
    let c = core::str::from_utf8(&buf[..len]).ok()?.chars().next()?;
    Some((c, 3 * len))
}

impl Parts {
    /// Splits an IRI reference whose URI mapping parsed, at the same
    /// delimiters as [`Reference::parse`] (RFC 3986 Appendix B). The
    /// delimiters are ASCII, so the mapping keeps them where they are.
    fn split(text: &str) -> Self {
        let (text, fragment) = match text.split_once('#') {
            Some((rest, fragment)) => (rest, Some(String::from(fragment))),
            None => (text, None),
        };
        let (text, query) = match text.split_once('?') {
            Some((rest, query)) => (rest, Some(String::from(query))),
            None => (text, None),
        };
        let (scheme, rest) = match text.find([':', '/']) {
            Some(colon) if text.as_bytes()[colon] == b':' => {
                (Some(text[..colon].to_ascii_lowercase()), &text[colon + 1..])
            }
            _ => (None, text),
        };
        let (authority, path) = match rest.strip_prefix("//") {
            Some(rest) => {
                let end = rest.find('/').unwrap_or(rest.len());
                (Some(Auth::split(&rest[..end])), &rest[end..])
            }
            None => (None, rest),
        };
        Self {
            scheme,
            authority,
            path: String::from(path),
            query,
            fragment,
        }
    }

    /// Whether every non-ASCII character is allowed where it is.
    fn has_valid_characters(&self) -> bool {
        let valid =
            |text: &str, query: bool| text.chars().all(|c| c.is_ascii() || is_allowed(c, query));
        let auth = self.authority.as_ref().is_none_or(|a| {
            a.userinfo.as_deref().is_none_or(|u| valid(u, false)) && valid(&a.host, false)
        });
        auth && valid(&self.path, false)
            && self.query.as_deref().is_none_or(|q| valid(q, true))
            && self.fragment.as_deref().is_none_or(|f| valid(f, false))
    }

    /// The parts of the IRI of the URI `uri` (§3.2).
    fn from_uri(uri: &Reference) -> Self {
        Self {
            scheme: uri.scheme().map(String::from),
            authority: uri.has_authority().then(|| Auth {
                userinfo: uri.userinfo().map(|u| decode_component(u, false)),
                host: decode_component(uri.host().unwrap_or(""), false),
                port: uri.port().map(String::from),
            }),
            path: decode_component(uri.path(), false),
            query: uri.query().map(|q| decode_component(q, true)),
            fragment: uri.fragment().map(|f| decode_component(f, false)),
        }
    }

    /// Resolves `self` against `base` (RFC 3986 §5.2.2, strict), which
    /// has a scheme.
    fn resolve(&self, base: &Self) -> Self {
        let mut target = if self.scheme.is_some() {
            Self {
                path: remove_dot_segments(&self.path),
                ..self.clone()
            }
        } else if self.authority.is_some() {
            Self {
                scheme: base.scheme.clone(),
                path: remove_dot_segments(&self.path),
                ..self.clone()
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
                    remove_dot_segments(&base.merge(&self.path)),
                    self.query.clone(),
                )
            };
            Self {
                scheme: base.scheme.clone(),
                authority: base.authority.clone(),
                path,
                query,
                fragment: None,
            }
        };
        target.fragment.clone_from(&self.fragment);
        target.fix_path();
        target
    }

    /// Merges the relative path `path` with the path of `self` (RFC 3986
    /// §5.2.3).
    fn merge(&self, path: &str) -> String {
        if self.authority.is_some() && self.path.is_empty() {
            let mut merged = String::with_capacity(path.len() + 1);
            merged.push('/');
            merged.push_str(path);
            return merged;
        }
        let keep = self.path.rfind('/').map_or(0, |slash| slash + 1);
        let mut merged = String::with_capacity(keep + path.len());
        merged.push_str(&self.path[..keep]);
        merged.push_str(path);
        merged
    }

    /// Keeps the path from reading as an authority when there is none, as
    /// [`Reference::resolve`] does: `//x` becomes `/.//x`.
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

impl fmt::Display for Parts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, false)
    }
}

impl Auth {
    /// Splits an authority as [`Reference::parse`] does.
    fn split(text: &str) -> Self {
        let (userinfo, rest) = match text.split_once('@') {
            Some((userinfo, rest)) => (Some(String::from(userinfo)), rest),
            None => (None, text),
        };
        let host_len = if rest.starts_with('[') {
            rest.find(']').map_or(rest.len(), |close| close + 1)
        } else {
            rest.find(':').unwrap_or(rest.len())
        };
        let port = rest[host_len..].strip_prefix(':').map(String::from);
        Self {
            userinfo,
            host: String::from(&rest[..host_len]),
            port,
        }
    }
}

impl Iri {
    /// Parses an IRI reference (§2.2): an IRI or a relative reference.
    /// The bytes must be UTF-8.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidIri> {
        let text = core::str::from_utf8(bytes).map_err(|_| InvalidIri(IriError::Utf8))?;
        let mut mapped = String::with_capacity(text.len());
        map_to(text, &mut mapped);
        // The URI grammar decides the structure: a non-ASCII character in
        // the scheme, the port or an IP literal is a `%` there, which the
        // URI grammar refuses too.
        let uri = Reference::parse(mapped.as_bytes())?;
        let parts = Parts::split(text);
        if !parts.has_valid_characters() {
            return Err(InvalidIri(IriError::Character));
        }
        Ok(Self { parts, uri })
    }

    /// The IRI of the URI reference `uri` (§3.2): the percent-encoded
    /// UTF-8 sequences of characters that an IRI may hold are decoded,
    /// except the bidirectional controls ALM, LRI, RLI, FSI and PDI, which
    /// Unicode added after RFC 3987. Other percent-encodings stay as
    /// written, ASCII ones included (§3.2 would decode encoded unreserved
    /// ASCII characters too), so the IRI maps back to `uri` up to the case
    /// of the hexadecimal digits of the decoded sequences.
    pub fn from_uri(uri: &Reference) -> Self {
        let parts = Parts::from_uri(uri);
        let mut mapped = String::with_capacity(uri.path().len());
        map_to(&parts.to_string(), &mut mapped);
        // The decoded characters map back to the encodings they came
        // from, so the mapping parses like `uri`.
        let uri = Reference::parse(mapped.as_bytes()).unwrap_or_else(|_| {
            debug_assert!(false, "the IRI of a URI maps to a URI");
            uri.clone()
        });
        Self { parts, uri }
    }

    /// The URI reference that the IRI maps to (§3.1): every non-ASCII
    /// character percent-encoded as UTF-8, with uppercase hexadecimal
    /// digits. Equal IRIs map to equal URIs.
    pub fn to_uri(&self) -> Reference {
        self.uri.clone()
    }

    /// The URI reference that the IRI maps to, borrowed.
    pub fn as_uri(&self) -> &Reference {
        &self.uri
    }

    /// The scheme, in lowercase, if this is not a relative reference.
    pub fn scheme(&self) -> Option<&str> {
        self.parts.scheme.as_deref()
    }

    /// Whether the reference has an authority (`//...`), which may be
    /// empty.
    pub fn has_authority(&self) -> bool {
        self.parts.authority.is_some()
    }

    /// The user information before `@` in the authority.
    pub fn userinfo(&self) -> Option<&str> {
        self.parts.authority.as_ref()?.userinfo.as_deref()
    }

    /// The host of the authority, as written (with the brackets of an IP
    /// literal).
    pub fn host(&self) -> Option<&str> {
        self.parts.authority.as_ref().map(|a| a.host.as_str())
    }

    /// The port of the authority, as written: digits, possibly none.
    pub fn port(&self) -> Option<&str> {
        self.parts.authority.as_ref()?.port.as_deref()
    }

    /// The port as a number, if there is one and it fits.
    pub fn port_u16(&self) -> Option<u16> {
        self.port()?.parse().ok()
    }

    /// The path, possibly empty.
    pub fn path(&self) -> &str {
        &self.parts.path
    }

    /// The query, after `?`.
    pub fn query(&self) -> Option<&str> {
        self.parts.query.as_deref()
    }

    /// The fragment, after `#`.
    pub fn fragment(&self) -> Option<&str> {
        self.parts.fragment.as_deref()
    }

    /// Whether this is an absolute IRI (`absolute-IRI`): with a scheme and
    /// without a fragment.
    pub fn is_absolute(&self) -> bool {
        self.parts.scheme.is_some() && self.parts.fragment.is_none()
    }

    /// Whether this is a relative reference: without a scheme.
    pub fn is_relative(&self) -> bool {
        self.parts.scheme.is_none()
    }

    /// Resolves the reference against `base` (§6.5, with the algorithm of
    /// RFC 3986 §5.2.2, strict): the target IRI. `base` must have a
    /// scheme; its fragment is not used.
    pub fn resolve(&self, base: &Self) -> Result<Self, InvalidIri> {
        // The algorithm only looks at ASCII delimiters, so resolving the
        // mapped URIs gives the mapping of the resolved IRI.
        let uri = self.uri.resolve(&base.uri)?;
        Ok(Self {
            parts: self.parts.resolve(&base.parts),
            uri,
        })
    }

    /// Whether the two IRIs identify the same resource by the
    /// comparisons of §5.3 that need no Unicode tables: their URIs (§3.1)
    /// are equal after the syntax- and scheme-based normalization of
    /// [`Reference::normalize`].
    pub fn is_equivalent(&self, other: &Self) -> bool {
        self.uri.normalized() == other.uri.normalized()
    }
}

impl PartialEq for Iri {
    /// Compares the components as written; the URIs that the IRIs map to
    /// follow from them.
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts
    }
}

impl Eq for Iri {}

impl core::hash::Hash for Iri {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.parts.hash(state);
    }
}

impl fmt::Display for Iri {
    /// The IRI reference recomposed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.parts.fmt(f)
    }
}

impl fmt::Debug for Iri {
    /// The IRI reference in quotes, with the user information redacted, as
    /// for [`Reference`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        self.parts.write(f, true)?;
        f.write_str("\"")
    }
}

impl FromStr for Iri {
    type Err = InvalidIri;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s.as_bytes())
    }
}

impl TryFrom<&str> for Iri {
    type Error = InvalidIri;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse(s.as_bytes())
    }
}

impl From<&Reference> for Iri {
    fn from(uri: &Reference) -> Self {
        Self::from_uri(uri)
    }
}
