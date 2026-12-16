//! Decoding binary messages (§3, §4).

use alloc::vec::Vec;

use super::varint;
use super::{BinaryMessage, BinaryRequest, BinaryResponse, InvalidMessage};
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::message::{RequestHead, ResponseHead};
use crate::method::Method;
use crate::protocol::Protocol;
use crate::status::StatusCode;
use crate::uri::{Authority, PathAndQuery, Scheme};
use crate::version::Version;

const TRUNCATED: InvalidMessage = InvalidMessage("truncated");

/// Decodes a whole binary message (§3), refusing what §3 and §4 call
/// invalid.
pub fn decode(bytes: &[u8]) -> Result<BinaryMessage, InvalidMessage> {
    let mut input = Input { rest: bytes };
    let framing = input.varint()?;
    let known = match framing {
        0 | 1 => true,
        2 | 3 => false,
        _ => return Err(InvalidMessage("unknown framing indicator")),
    };
    let message = if framing % 2 == 0 {
        BinaryMessage::Request(request(&mut input, known)?)
    } else {
        BinaryMessage::Response(response(&mut input, known)?)
    };
    // Padding (§3.8).
    if input.rest.iter().any(|&b| b != 0) {
        return Err(InvalidMessage("non-zero padding"));
    }
    Ok(message)
}

struct Input<'a> {
    rest: &'a [u8],
}

impl<'a> Input<'a> {
    fn varint(&mut self) -> Result<u64, InvalidMessage> {
        let (value, len) = varint::decode(self.rest).ok_or(TRUNCATED)?;
        self.rest = &self.rest[len..];
        Ok(value)
    }

    /// A length, or 0 at the end of the message, where empty trailing
    /// sections may be truncated (§3.8).
    fn length_or_end(&mut self) -> Result<u64, InvalidMessage> {
        if self.rest.is_empty() {
            return Ok(0);
        }
        self.varint()
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], InvalidMessage> {
        let len = usize::try_from(len).map_err(|_| TRUNCATED)?;
        if len > self.rest.len() {
            return Err(TRUNCATED);
        }
        let (taken, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(taken)
    }

    fn prefixed(&mut self) -> Result<&'a [u8], InvalidMessage> {
        let len = self.varint()?;
        self.take(len)
    }
}

fn request(input: &mut Input<'_>, known: bool) -> Result<BinaryRequest, InvalidMessage> {
    let method = input.prefixed()?;
    let scheme = input.prefixed()?;
    let authority = input.prefixed()?;
    let path = input.prefixed()?;
    let method = Method::from_bytes(method).map_err(|_| InvalidMessage("invalid method"))?;
    let mut head = RequestHead {
        method,
        scheme: optional(scheme, Scheme::from_bytes, "invalid scheme")?,
        authority: optional(authority, Authority::from_bytes, "invalid authority")?,
        path: optional(path, PathAndQuery::from_bytes, "invalid path")?,
        protocol: None,
        // Not carried (§6).
        version: Version::Http11,
        headers: HeaderMap::new(),
    };
    let (headers, protocol) = section(input, known, Pseudo::Request, false)?;
    head.headers = headers;
    head.protocol = protocol;
    if !valid_control_data(&head) {
        return Err(InvalidMessage("invalid request control data"));
    }
    let content = content(input, known)?;
    let (trailers, _) = section(input, known, Pseudo::None, true)?;
    Ok(BinaryRequest {
        head,
        content,
        trailers,
    })
}

/// Whether the control data follow the rules of the HTTP/2 pseudo-header
/// fields (§3.4, RFC 9113 §8.3.1): a `CONNECT` request (without a
/// protocol) has only an authority; an extended `CONNECT` (with a
/// protocol, RFC 8441 §4) has a scheme, an authority and a path; other
/// methods have a scheme and a path, and no protocol.
pub(super) fn valid_control_data(head: &RequestHead) -> bool {
    match (head.method == Method::CONNECT, head.protocol.is_some()) {
        (true, false) => head.scheme.is_none() && head.path.is_none() && head.authority.is_some(),
        (true, true) => head.scheme.is_some() && head.path.is_some() && head.authority.is_some(),
        (false, false) => head.scheme.is_some() && head.path.is_some(),
        (false, true) => false,
    }
}

fn optional<T, E>(
    bytes: &[u8],
    parse: fn(&[u8]) -> Result<T, E>,
    error: &'static str,
) -> Result<Option<T>, InvalidMessage> {
    if bytes.is_empty() {
        return Ok(None);
    }
    parse(bytes).map(Some).map_err(|_| InvalidMessage(error))
}

fn response(input: &mut Input<'_>, known: bool) -> Result<BinaryResponse, InvalidMessage> {
    let mut informational = Vec::new();
    let head = loop {
        let status = input.varint()?;
        let status = u16::try_from(status)
            .ok()
            .filter(|s| (100..=599).contains(s))
            .and_then(|s| StatusCode::from_u16(s).ok())
            .ok_or(InvalidMessage("invalid status code"))?;
        let mut head = ResponseHead::new(status);
        head.headers = section(input, known, Pseudo::None, false)?.0;
        if !status.is_informational() {
            break head;
        }
        informational.push(head);
    };
    let content = content(input, known)?;
    let (trailers, _) = section(input, known, Pseudo::None, true)?;
    Ok(BinaryResponse {
        informational,
        head,
        content,
        trailers,
    })
}

/// Which pseudo-fields a section may hold.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pseudo {
    /// `:protocol`, in a request's header section.
    Request,
    None,
}

/// A field section (§3.6), and the `:protocol` of a request. Only the
/// trailer section, when `trailing`, may be truncated (§3.8).
fn section(
    input: &mut Input<'_>,
    known: bool,
    pseudo: Pseudo,
    trailing: bool,
) -> Result<(HeaderMap, Option<Protocol>), InvalidMessage> {
    let first_length = |input: &mut Input<'_>| {
        if trailing {
            input.length_or_end()
        } else {
            input.varint()
        }
    };
    let mut fields = HeaderMap::new();
    let mut protocol = None;
    let mut regular = false;
    let mut add = |name: &[u8], value: &[u8]| -> Result<(), InvalidMessage> {
        if name.first() == Some(&b':') {
            if pseudo != Pseudo::Request || name != b":protocol" || regular || protocol.is_some() {
                return Err(InvalidMessage("pseudo-field"));
            }
            let value =
                Protocol::from_bytes(value).map_err(|_| InvalidMessage("invalid :protocol"))?;
            protocol = Some(value);
            return Ok(());
        }
        regular = true;
        let name =
            HeaderName::from_lowercase(name).map_err(|_| InvalidMessage("invalid field name"))?;
        fields.append(name, field_value(value)?);
        Ok(())
    };
    if known {
        let len = first_length(input)?;
        let mut lines = Input {
            rest: input.take(len)?,
        };
        while !lines.rest.is_empty() {
            let name = lines.prefixed()?;
            if name.is_empty() {
                return Err(InvalidMessage("empty field name"));
            }
            let value = lines.prefixed()?;
            add(name, value)?;
        }
    } else {
        // Only an empty trailer section may be truncated (§3.8).
        let mut len = first_length(input)?;
        while len != 0 {
            let name = input.take(len)?;
            let value = input.prefixed()?;
            add(name, value)?;
            len = input.varint()?;
        }
    }
    Ok((fields, protocol))
}

/// A field value that would not make an HTTP/2 message malformed (RFC 9113
/// §8.2.1): no NUL, CR or LF, and no leading or trailing space or tab.
fn field_value(value: &[u8]) -> Result<HeaderValue, InvalidMessage> {
    if has_surrounding_whitespace(value) {
        return Err(InvalidMessage("field value with surrounding whitespace"));
    }
    HeaderValue::from_bytes(value).map_err(|_| InvalidMessage("invalid field value"))
}

/// Whether `value` starts or ends with a space or a tab.
pub(super) fn has_surrounding_whitespace(value: &[u8]) -> bool {
    let ws = |b: &u8| *b == b' ' || *b == b'\t';
    value.first().is_some_and(ws) || value.last().is_some_and(ws)
}

/// The content (§3.1, §3.2), which may be truncated when empty (§3.8);
/// the trailer section that follows must then be truncated too.
fn content(input: &mut Input<'_>, known: bool) -> Result<Vec<u8>, InvalidMessage> {
    if known {
        let len = input.length_or_end()?;
        return Ok(input.take(len)?.to_vec());
    }
    // Only empty content may be truncated (§3.8).
    let mut content = Vec::new();
    let mut len = input.length_or_end()?;
    while len != 0 {
        content.extend_from_slice(input.take(len)?);
        len = input.varint()?;
    }
    Ok(content)
}
