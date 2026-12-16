//! Binary Representation of HTTP Messages (RFC 9292), the
//! `message/bhttp` media type, without I/O.
//!
//! A binary message holds one request or response: its control data
//! (method and target, or status), header fields, content and trailer
//! fields, with lengths as QUIC variable-length integers (§3). A response
//! starts with its interim responses. Messages are encoded with known
//! lengths or with indeterminate lengths, which a sender can produce
//! without buffering (§3.1, §3.2).
//!
//! ```
//! use whitetext_core::bhttp::{self, BinaryMessage, BinaryRequest, Framing};
//! use whitetext_core::{HeaderName, HeaderValue, Method, RequestHead, Uri};
//!
//! let uri = Uri::from_bytes(b"https://www.example.com/hello.txt")?;
//! let mut head = RequestHead::from_uri(Method::GET, uri);
//! head.headers.append(HeaderName::ACCEPT_LANGUAGE, HeaderValue::from_static("en, mi"));
//! let request = BinaryRequest::new(head);
//! let mut bytes = Vec::new();
//! request.encode(Framing::KnownLength, &mut bytes)?;
//! assert_eq!(&bytes[..4], b"\x00\x03GE");
//!
//! let BinaryMessage::Request(decoded) = bhttp::decode(&bytes)? else { unreachable!() };
//! assert_eq!(decoded.head.method, Method::GET);
//! assert_eq!(decoded.head.path.unwrap().as_str(), "/hello.txt");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`decode`] is strict: anything §3 and §4 call invalid fails, including
//! field names with uppercase letters and field values with leading or
//! trailing whitespace (which make HTTP/2 messages malformed), non-zero
//! padding, and truncation other than of empty trailing sections (§3.8).
//! The pseudo-fields of §3.6 are refused, except `:protocol` in a request
//! (RFC 8441), which becomes [`RequestHead::protocol`]. Connection-specific
//! fields are kept when decoding, since they do not make a message invalid,
//! and left out when encoding (§3.6). Each field line stays a line of its
//! own, `cookie` lines included: a recipient that forwards them over
//! HTTP/1.1 joins `cookie` lines with `; `.
//!
//! A gateway that forwards a decoded message removes those fields and
//! checks its framing with [`BinaryRequest::prepare_forwarding`] or
//! [`BinaryResponse::prepare_forwarding`].
//!
//! The whole message is in memory: bound its size before decoding.

mod decode;
mod encode;
mod forward;
#[cfg(test)]
mod tests;
// The capsule module's varint code, shared without the capsule feature.
#[cfg(not(feature = "capsule"))]
#[allow(dead_code, unreachable_pub)]
#[path = "../capsule/varint.rs"]
mod varint;
#[cfg(feature = "capsule")]
use crate::capsule::varint;

use alloc::vec::Vec;
use core::fmt;

use crate::header::HeaderMap;
use crate::message::{RequestHead, ResponseHead};

pub use decode::decode;
pub use encode::remove_connection_fields;

/// The media type of binary HTTP messages (§7).
pub const MEDIA_TYPE: &str = "message/bhttp";

/// How the sections of a message are delimited (§3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Framing {
    /// Each section has a length prefix (§3.1).
    KnownLength,
    /// Field sections end with a zero and content comes in chunks (§3.2).
    IndeterminateLength,
}

/// A request in binary form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryRequest {
    /// The method, the target (scheme, authority and path; any may be
    /// absent, as in a request whose authority is in `Host`) and the
    /// header fields. The version is not carried: decoded requests say
    /// HTTP/1.1.
    pub head: RequestHead,
    /// The content.
    pub content: Vec<u8>,
    /// The trailer fields.
    pub trailers: HeaderMap,
}

impl BinaryRequest {
    /// A request of `head` without content or trailers.
    pub fn new(head: RequestHead) -> Self {
        Self {
            head,
            content: Vec::new(),
            trailers: HeaderMap::new(),
        }
    }
}

/// A response in binary form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryResponse {
    /// The interim (1xx) responses that came first (§3.5.1).
    pub informational: Vec<ResponseHead>,
    /// The final response: a status from 200 to 599 and the header fields.
    /// The version is not carried: decoded responses say HTTP/1.1.
    pub head: ResponseHead,
    /// The content.
    pub content: Vec<u8>,
    /// The trailer fields.
    pub trailers: HeaderMap,
}

impl BinaryResponse {
    /// A response of `head` without interim responses, content or
    /// trailers.
    pub fn new(head: ResponseHead) -> Self {
        Self {
            informational: Vec::new(),
            head,
            content: Vec::new(),
            trailers: HeaderMap::new(),
        }
    }
}

/// A decoded binary message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BinaryMessage {
    /// A request.
    Request(BinaryRequest),
    /// A response.
    Response(BinaryResponse),
}

/// Why bytes are not a valid binary message (§4), or why a message cannot
/// be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMessage(&'static str);

impl InvalidMessage {
    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for InvalidMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid binary HTTP message: {}", self.0)
    }
}

impl core::error::Error for InvalidMessage {}
