//! The `CDN-Loop` request field (RFC 8586): loop detection in content
//! delivery networks.
//!
//! A CDN adds its `cdn-info`, an identifier with optional parameters, to
//! every request it generates or forwards (§2). A request that comes back
//! with the CDN's own identifier in the field has been through the CDN
//! before: it may be in a loop that a customer configured, by accident or
//! on purpose (§3).
//!
//! ```
//! use whitetext_core::cdn_loop::{self, CdnInfo, CdnLoop};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! let mut headers = HeaderMap::new();
//! headers.append(
//!     HeaderName::CDN_LOOP,
//!     HeaderValue::from_static(r#"foo123.foocdn.example, barcdn.example; trace="abcdef""#),
//! );
//! headers.append(HeaderName::CDN_LOOP, HeaderValue::from_static(r#"AnotherCDN; abc=123; def="456""#));
//!
//! assert_eq!(cdn_loop::count(&headers, "barcdn.example"), 1);
//! assert_eq!(cdn_loop::count(&headers, "mycdn.example"), 0);
//!
//! // Forwarding the request, the CDN adds its own entry.
//! cdn_loop::append(&mut headers, &CdnInfo::new("mycdn.example")?)?;
//! let field = CdnLoop::from_headers(&headers)?;
//! assert_eq!(field.entries().len(), 4);
//! assert_eq!(field.entries()[1].param("trace"), Some(&b"abcdef"[..]));
//! # Ok::<(), whitetext_core::cdn_loop::InvalidCdnLoop>(())
//! ```
//!
//! Any client can send the field, so its content cannot be trusted (§3).
//! [`count`] reads it leniently, so that garbage elsewhere in the field
//! cannot hide an identifier; [`CdnLoop::parse_lines`] is strict and
//! refuses a field with any malformed entry.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::field::{self, Cursor, write_token_or_quoted};
use crate::uri::Authority;
use crate::{HeaderMap, HeaderName, HeaderValue};

/// A `CDN-Loop` field value: the entries of every CDN that handled the
/// request, in the order they were added.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CdnLoop {
    entries: Vec<CdnInfo>,
}

impl CdnLoop {
    /// Parses the field from its field lines, which make one list. A
    /// malformed entry makes the field invalid; no lines make an empty
    /// field.
    pub fn parse_lines<I>(lines: I) -> Result<Self, InvalidCdnLoop>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut entries = Vec::new();
        for line in lines {
            for element in field::list(line.as_ref()) {
                entries.push(CdnInfo::parse(element)?);
            }
        }
        Ok(Self { entries })
    }

    /// The `CDN-Loop` field of `headers`, or an empty field.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, InvalidCdnLoop> {
        Self::parse_lines(
            headers
                .get_all(HeaderName::CDN_LOOP)
                .map(HeaderValue::as_bytes),
        )
    }

    /// The entries, in order.
    pub fn entries(&self) -> &[CdnInfo] {
        &self.entries
    }

    /// How many entries carry the identifier `id`.
    pub fn count(&self, id: &str) -> usize {
        self.entries.iter().filter(|e| e.is(id)).count()
    }
}

/// How many entries of the `CDN-Loop` field of `headers` carry the
/// identifier `id`, compared without regard to ASCII case.
///
/// The field is read leniently: the lines are split at every comma, quoted
/// strings included, and each piece counts by the identifier it starts
/// with, whatever follows. A client cannot then hide an identifier by
/// breaking the field elsewhere (RFC 8586 §3), not even with an
/// unterminated quoted string that would swallow the entries a later hop
/// appends to the same line. A comma inside a quoted parameter value can
/// only make the count higher, which refuses the request of the client
/// that sent it.
pub fn count(headers: &HeaderMap, id: &str) -> usize {
    headers
        .get_all(HeaderName::CDN_LOOP)
        .flat_map(|line| line.as_bytes().split(|&b| b == b','))
        .filter(|piece| {
            let start = piece
                .iter()
                .position(|&b| !field::is_ows(b))
                .unwrap_or(piece.len());
            let piece = &piece[start..];
            let end = piece
                .iter()
                .position(|&b| b == b';' || field::is_ows(b))
                .unwrap_or(piece.len());
            !piece.is_empty() && piece[..end].eq_ignore_ascii_case(id.as_bytes())
        })
        .count()
}

/// Adds `info` to the `CDN-Loop` field of `headers` as a new field line,
/// which the list rule allows (§2).
pub fn append(headers: &mut HeaderMap, info: &CdnInfo) -> Result<(), InvalidCdnLoop> {
    headers.append(HeaderName::CDN_LOOP, info.to_header_value()?);
    Ok(())
}

/// One CDN's entry of a `CDN-Loop` field (§2, `cdn-info`): its identifier
/// and parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdnInfo {
    id: String,
    params: Vec<(String, Vec<u8>)>,
}

impl CdnInfo {
    /// An entry for `id`: a host name under the CDN's control, with an
    /// optional port, or a pseudonym, a token (§2). Host names are
    /// preferred, as they avoid collisions.
    pub fn new(id: &str) -> Result<Self, InvalidCdnLoop> {
        if !is_cdn_id(id.as_bytes()) {
            return Err(InvalidCdnLoop);
        }
        Ok(Self {
            id: String::from(id),
            params: Vec::new(),
        })
    }

    /// The entry with the parameter `name` (a token, folded to lowercase)
    /// set to `value`, which must fit a quoted string; an earlier value of
    /// the parameter is replaced.
    pub fn with_param(
        mut self,
        name: &str,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, InvalidCdnLoop> {
        let mut cursor = Cursor::new(name.as_bytes());
        if cursor.token().is_none() || !cursor.is_empty() {
            return Err(InvalidCdnLoop);
        }
        let value = value.into();
        write_token_or_quoted(&value, &mut Vec::new()).map_err(|_| InvalidCdnLoop)?;
        let name = name.to_ascii_lowercase();
        self.params.retain(|(n, _)| *n != name);
        self.params.push((name, value));
        Ok(self)
    }

    /// Parses one list element.
    fn parse(element: &[u8]) -> Result<Self, InvalidCdnLoop> {
        let end = element
            .iter()
            .position(|&b| b == b';' || field::is_ows(b))
            .unwrap_or(element.len());
        let id = &element[..end];
        if !is_cdn_id(id) {
            return Err(InvalidCdnLoop);
        }
        let mut cursor = Cursor::new(&element[end..]);
        let params = cursor.parameters().map_err(|_| InvalidCdnLoop)?;
        cursor.skip_ows();
        if !cursor.is_empty() {
            return Err(InvalidCdnLoop);
        }
        // Every accepted identifier byte is ASCII.
        let id = core::str::from_utf8(id).map_err(|_| InvalidCdnLoop)?;
        let params = params
            .iter()
            .map(|(n, v)| (String::from(n), v.as_bytes().to_vec()))
            .collect();
        Ok(Self {
            id: String::from(id),
            params,
        })
    }

    /// The identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether the identifier is `id`, without regard to ASCII case.
    pub fn is(&self, id: &str) -> bool {
        self.id.eq_ignore_ascii_case(id)
    }

    /// The value of the parameter `name`, unquoted.
    pub fn param(&self, name: &str) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// The parameters, names in lowercase, in order.
    pub fn params(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.params.iter().map(|(n, v)| (n.as_str(), v.as_slice()))
    }

    /// The entry as a field value of its own: `id; name=value…`.
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidCdnLoop> {
        let mut out = self.id.as_bytes().to_vec();
        for (name, value) in &self.params {
            out.extend_from_slice(b"; ");
            out.extend_from_slice(name.as_bytes());
            out.push(b'=');
            write_token_or_quoted(value, &mut out).map_err(|_| InvalidCdnLoop)?;
        }
        HeaderValue::from_vec(out).map_err(|_| InvalidCdnLoop)
    }
}

/// `cdn-id = ( uri-host [ ":" port ] ) / pseudonym` (§2).
fn is_cdn_id(id: &[u8]) -> bool {
    if id.is_empty() {
        return false;
    }
    let mut cursor = Cursor::new(id);
    (cursor.token().is_some() && cursor.is_empty()) || Authority::from_bytes(id).is_ok()
}

/// A `CDN-Loop` value, identifier or parameter that breaks the grammar of
/// RFC 8586 §2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCdnLoop;

impl fmt::Display for InvalidCdnLoop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid CDN-Loop field")
    }
}

impl core::error::Error for InvalidCdnLoop {}

#[cfg(test)]
mod tests;
