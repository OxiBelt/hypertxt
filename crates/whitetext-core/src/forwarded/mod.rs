//! The `Forwarded` request field (RFC 7239): what proxies disclose about
//! the requests they forward.
//!
//! Each proxy that uses the field adds one element to its list, so the
//! first element comes from the first proxy and the last from the proxy
//! nearest to the recipient (§4). An element holds parameters: `for`, the
//! node that sent the request to the proxy (§5.2); `by`, the interface
//! where the proxy received it (§5.1); `host`, the `Host` the proxy
//! received (§5.3); `proto`, the protocol of the request, such as `http`
//! (§5.4); and extensions (§5.5).
//!
//! ```
//! use core::net::{Ipv4Addr, SocketAddr};
//! use whitetext_core::forwarded::{self, Element, Forwarded, Node};
//! use whitetext_core::uri::{Authority, Scheme};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! let mut headers = HeaderMap::new();
//! headers.append(
//!     HeaderName::FORWARDED,
//!     HeaderValue::from_static("for=192.0.2.60;proto=http;by=203.0.113.43"),
//! );
//!
//! // A proxy adds its own element when it forwards the request.
//! let peer = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 17), 4711));
//! let element = Element::new()
//!     .with_for(Node::from(peer))
//!     .with_host(Authority::from_bytes(b"example.com")?)
//!     .with_proto(Scheme::HTTP);
//! forwarded::append(&mut headers, &element)?;
//!
//! let field = Forwarded::from_headers(&headers)?;
//! assert_eq!(field.elements().len(), 2);
//! assert_eq!(field.elements()[0].proto(), Some(&Scheme::HTTP));
//! assert_eq!(field.elements()[1].forwarded_for(), Some(&Node::from(peer)));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The field discloses addresses, so RFC 7239 asks that proxies leave it
//! off unless configured, with each parameter configured on its own (§4),
//! and that `by` and `for` default to obfuscated identifiers (§5.1,
//! §5.2, §8.3). Its content is only as trustworthy as the proxies that
//! wrote it (§8.1): a recipient should believe only the elements that its
//! own trusted proxies appended, counted from the end of the list.
//!
//! A value that breaks the grammar, or an element with a parameter twice
//! (§4), makes the whole field invalid: [`Forwarded::parse`] fails rather
//! than guess which elements to keep. Optional whitespace around the `;`
//! between parameters is accepted, as many proxies send it.

mod node;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::field::{Cursor, write_quoted, write_token_or_quoted};
use crate::uri::{Authority, Scheme};
use crate::{HeaderMap, HeaderName, HeaderValue};

pub use node::{Node, NodeName, NodePort};

/// A `Forwarded` field value (RFC 7239 §4): the elements of every proxy
/// that added one, first proxy first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Forwarded {
    elements: Vec<Element>,
}

impl Forwarded {
    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses one field line.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidForwarded> {
        Self::parse_lines([value])
    }

    /// Parses the field from its field lines, which together make one
    /// list (§7.1). No lines make an empty list.
    pub fn parse_lines<I>(lines: I) -> Result<Self, InvalidForwarded>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut elements = Vec::new();
        for line in lines {
            let mut cursor = Cursor::new(line.as_ref());
            // Leading empty elements, as the list rule allows.
            cursor.list_separator();
            cursor.skip_ows();
            while !cursor.is_empty() {
                // An element without pairs (`;` alone) says nothing and
                // could not be written back: it is dropped.
                let element = Element::parse(&mut cursor)?;
                if !element.is_empty() {
                    elements.push(element);
                }
                if !cursor.list_separator() {
                    cursor.skip_ows();
                    if !cursor.is_empty() {
                        return Err(InvalidForwarded);
                    }
                }
                cursor.skip_ows();
            }
        }
        Ok(Self { elements })
    }

    /// The `Forwarded` field of `headers`, or an empty list without one.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, InvalidForwarded> {
        Self::parse_lines(
            headers
                .get_all(HeaderName::FORWARDED)
                .map(HeaderValue::as_bytes),
        )
    }

    /// The elements, in the order the proxies added them.
    pub fn elements(&self) -> &[Element] {
        &self.elements
    }

    /// Whether the list has no element.
    pub fn is_empty(&self) -> bool {
        self.elements.is_empty()
    }

    /// Adds an element at the end, as the next proxy does. An element
    /// without parameters is ignored: it has no field syntax (§4), so a
    /// parsed list never holds one either.
    pub fn push(&mut self, element: Element) {
        if !element.is_empty() {
            self.elements.push(element);
        }
    }

    /// The `for` node of the first element: the client that made the
    /// request, as far as the first proxy knew and if every proxy in
    /// between can be trusted (§5.2, §8.1).
    pub fn first_for(&self) -> Option<&Node> {
        self.elements.first()?.forwarded_for()
    }

    /// The field value, elements separated by `, `, leaving out elements
    /// without parameters. An empty list has no value: send no field
    /// instead.
    pub fn to_header_value(&self) -> Option<HeaderValue> {
        let mut out = Vec::new();
        for element in self.elements.iter().filter(|e| !e.is_empty()) {
            if !out.is_empty() {
                out.extend_from_slice(b", ");
            }
            element.write_to(&mut out);
        }
        if out.is_empty() {
            return None;
        }
        // Element::write_to writes only visible ASCII and spaces.
        HeaderValue::from_vec(out).ok()
    }
}

/// Adds `element` to the `Forwarded` field of `headers` as a new field
/// line at the end of the field section, which §4 allows instead of
/// appending to the last line. An element without parameters is not
/// added, since it would be an empty line.
pub fn append(headers: &mut HeaderMap, element: &Element) -> Result<(), InvalidForwarded> {
    if element.is_empty() {
        return Err(InvalidForwarded);
    }
    headers.append(HeaderName::FORWARDED, element.to_header_value());
    Ok(())
}

/// One proxy's element of a `Forwarded` list (§4): its parameters. Each
/// parameter appears at most once; names are case-insensitive.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Element {
    for_node: Option<Node>,
    by: Option<Node>,
    host: Option<Authority>,
    proto: Option<Scheme>,
    extensions: Vec<(String, Vec<u8>)>,
}

impl Element {
    /// An element without parameters.
    pub fn new() -> Self {
        Self::default()
    }

    /// The element with `for` (§5.2): the node that sent the request to
    /// the proxy.
    pub fn with_for(mut self, node: Node) -> Self {
        self.for_node = Some(node);
        self
    }

    /// The element with `by` (§5.1): the interface where the proxy
    /// received the request.
    pub fn with_by(mut self, node: Node) -> Self {
        self.by = Some(node);
        self
    }

    /// The element with `host` (§5.3): the `Host` the proxy received.
    pub fn with_host(mut self, host: Authority) -> Self {
        self.host = Some(host);
        self
    }

    /// The element with `proto` (§5.4): the URI scheme of the protocol
    /// the request used, such as `http` or `https`.
    pub fn with_proto(mut self, proto: Scheme) -> Self {
        self.proto = Some(proto);
        self
    }

    /// The element with the extension parameter `name` (§5.5), replacing
    /// an earlier value. `name` must be a token other than `by`, `for`,
    /// `host` and `proto`, and is folded to lowercase; `value` must fit a
    /// quoted string (no control characters other than tab).
    pub fn with_extension(
        mut self,
        name: &str,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, InvalidForwarded> {
        let mut cursor = Cursor::new(name.as_bytes());
        if cursor.token().is_none() || !cursor.is_empty() {
            return Err(InvalidForwarded);
        }
        let name = name.to_ascii_lowercase();
        if is_standard(&name) {
            return Err(InvalidForwarded);
        }
        let value = value.into();
        write_token_or_quoted(&value, &mut Vec::new()).map_err(|_| InvalidForwarded)?;
        self.extensions.retain(|(n, _)| *n != name);
        self.extensions.push((name, value));
        Ok(self)
    }

    /// `for`: the node that sent the request to the proxy (§5.2).
    pub fn forwarded_for(&self) -> Option<&Node> {
        self.for_node.as_ref()
    }

    /// `by`: the interface where the proxy received the request (§5.1).
    pub fn by(&self) -> Option<&Node> {
        self.by.as_ref()
    }

    /// `host`: the `Host` the proxy received (§5.3).
    pub fn host(&self) -> Option<&Authority> {
        self.host.as_ref()
    }

    /// `proto`: the URI scheme of the request's protocol (§5.4).
    pub fn proto(&self) -> Option<&Scheme> {
        self.proto.as_ref()
    }

    /// The value of the extension parameter `name`, unquoted (§5.5).
    pub fn extension(&self, name: &str) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// The extension parameters, names in lowercase, in their order.
    pub fn extensions(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.extensions
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
    }

    /// Whether the element has no parameter.
    pub fn is_empty(&self) -> bool {
        self.for_node.is_none()
            && self.by.is_none()
            && self.host.is_none()
            && self.proto.is_none()
            && self.extensions.is_empty()
    }

    /// The element as a field value of its own: its parameters joined by
    /// `;`, each value a token or a quoted string.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut out = Vec::new();
        self.write_to(&mut out);
        // Every part is a token, a quoted string or a separator.
        HeaderValue::from_vec(out).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        let mut first = true;
        let mut pair = |out: &mut Vec<u8>, name: &str, value: &[u8], token: bool| {
            if !first {
                out.push(b';');
            }
            first = false;
            out.extend_from_slice(name.as_bytes());
            out.push(b'=');
            if token {
                out.extend_from_slice(value);
            } else {
                // Values were checked to fit a quoted string.
                let _ = write_quoted(value, out);
            }
        };
        if let Some(node) = &self.for_node {
            pair(out, "for", node.to_string().as_bytes(), node.is_token());
        }
        if let Some(node) = &self.by {
            pair(out, "by", node.to_string().as_bytes(), node.is_token());
        }
        if let Some(host) = &self.host {
            let host = host.as_str().as_bytes();
            pair(out, "host", host, is_token(host));
        }
        if let Some(proto) = &self.proto {
            // A scheme is always a token.
            pair(out, "proto", proto.as_str().as_bytes(), true);
        }
        for (name, value) in &self.extensions {
            pair(out, name, value, is_token(value));
        }
    }

    /// Parses one element at `cursor`, up to the `,` or the end.
    fn parse(cursor: &mut Cursor<'_>) -> Result<Self, InvalidForwarded> {
        let mut element = Self::new();
        loop {
            if let Some(name) = cursor.token() {
                if !cursor.eat(b'=') {
                    return Err(InvalidForwarded);
                }
                let value = cursor
                    .token_or_quoted()
                    .map_err(|_| InvalidForwarded)?
                    .ok_or(InvalidForwarded)?;
                element.set(name, &value)?;
            }
            let before = cursor.clone();
            cursor.skip_ows();
            if !cursor.eat(b';') {
                // The whitespace belongs to the list separator.
                *cursor = before;
                return Ok(element);
            }
            cursor.skip_ows();
        }
    }

    /// Sets the parameter `name` from its unquoted `value`; a parameter
    /// that is already set is an error (§4).
    fn set(&mut self, name: &str, value: &[u8]) -> Result<(), InvalidForwarded> {
        let name = name.to_ascii_lowercase();
        let duplicate = match name.as_str() {
            "for" => self.for_node.replace(Node::parse(value)?).is_some(),
            "by" => self.by.replace(Node::parse(value)?).is_some(),
            "host" => {
                let host = Authority::from_bytes(value).map_err(|_| InvalidForwarded)?;
                self.host.replace(host).is_some()
            }
            "proto" => {
                let proto = Scheme::from_bytes(value).map_err(|_| InvalidForwarded)?;
                self.proto.replace(proto).is_some()
            }
            _ => {
                let duplicate = self.extensions.iter().any(|(n, _)| *n == name);
                self.extensions.push((name, value.to_vec()));
                duplicate
            }
        };
        if duplicate {
            return Err(InvalidForwarded);
        }
        Ok(())
    }
}

/// The parameters that RFC 7239 defines (§5).
fn is_standard(name: &str) -> bool {
    matches!(name, "for" | "by" | "host" | "proto")
}

/// Whether `value` is a non-empty token.
fn is_token(value: &[u8]) -> bool {
    let mut cursor = Cursor::new(value);
    cursor.token().is_some() && cursor.is_empty()
}

/// A `Forwarded` value, node identifier or parameter that breaks the
/// grammar of RFC 7239, or a parameter given twice in one element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidForwarded;

impl fmt::Display for InvalidForwarded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Forwarded field")
    }
}

impl core::error::Error for InvalidForwarded {}

#[cfg(test)]
mod tests;
