//! Turning decoded messages into messages to forward.

use super::{BinaryRequest, BinaryResponse, InvalidMessage, remove_connection_fields};
use crate::field;
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::method::Method;
use crate::status::StatusCode;
use crate::uri::Authority;

impl BinaryRequest {
    /// Readies a decoded request for forwarding over HTTP/1.1 or HTTP/2:
    /// removes the connection-specific fields of the header and trailer
    /// sections ([`remove_connection_fields`]), takes the authority from
    /// the `Host` field when the control data has none (§3.5), and checks
    /// that `Content-Length`, if present, is the length of the content,
    /// leaving a single value. Several `Host` fields, or one that differs
    /// from the authority (RFC 9113 §8.3.1), fail. With trailer fields,
    /// `Content-Length` is removed, so that HTTP/1.1 sends the content
    /// chunked, with the trailers.
    pub fn prepare_forwarding(&mut self) -> Result<(), InvalidMessage> {
        remove_connection_fields(&mut self.head.headers);
        remove_connection_fields(&mut self.trailers);
        let host = {
            let mut hosts = self.head.headers.get_all(HeaderName::HOST);
            match (hosts.next(), hosts.next()) {
                (_, Some(_)) => return Err(InvalidMessage("several Host fields")),
                (host, None) => host
                    .map(|host| Authority::from_bytes(host.as_bytes()))
                    .transpose()
                    .map_err(|_| InvalidMessage("invalid Host"))?,
            }
        };
        match host {
            None => {}
            Some(host) => match &self.head.authority {
                None => self.head.authority = Some(host),
                Some(authority) if authority.as_str().eq_ignore_ascii_case(host.as_str()) => {}
                Some(_) => return Err(InvalidMessage("Host differs from the authority")),
            },
        }
        frame(&mut self.head.headers, &self.content, &self.trailers, false)
    }
}

impl BinaryResponse {
    /// Readies a decoded response to a `method` request for forwarding
    /// over HTTP/1.1 or HTTP/2: removes the connection-specific fields of
    /// every section ([`remove_connection_fields`]) and checks that
    /// `Content-Length`, if present, is the length of the content, leaving
    /// a single value, except in a response to `HEAD` or a 304 (Not
    /// Modified), which has no content (RFC 9110 §8.6) and must have
    /// neither content nor trailer fields here. A 204 (No Content) must
    /// have no content, trailer fields or `Content-Length` (RFC 9110
    /// §15.3.5, §8.6). With trailer fields, `Content-Length` is removed,
    /// so that HTTP/1.1 sends the content chunked, with the trailers.
    pub fn prepare_forwarding(&mut self, method: &Method) -> Result<(), InvalidMessage> {
        for interim in &mut self.informational {
            remove_connection_fields(&mut interim.headers);
        }
        remove_connection_fields(&mut self.head.headers);
        remove_connection_fields(&mut self.trailers);
        let no_content = *method == Method::HEAD || self.head.status == StatusCode::NOT_MODIFIED;
        let no_content_at_all = self.head.status == StatusCode::NO_CONTENT;
        if (no_content || no_content_at_all)
            && (!self.content.is_empty() || !self.trailers.is_empty())
        {
            return Err(InvalidMessage("content in a response without content"));
        }
        if no_content_at_all && self.head.headers.contains(HeaderName::CONTENT_LENGTH) {
            return Err(InvalidMessage("Content-Length in a 204 response"));
        }
        frame(
            &mut self.head.headers,
            &self.content,
            &self.trailers,
            no_content,
        )
    }
}

/// Checks `Content-Length` against `content` and leaves it as a single
/// value, or removes it when trailer fields follow.
fn frame(
    fields: &mut HeaderMap,
    content: &[u8],
    trailers: &HeaderMap,
    no_content: bool,
) -> Result<(), InvalidMessage> {
    let Some(length) = content_length(fields)? else {
        return Ok(());
    };
    if !no_content && length != content.len() as u64 {
        return Err(InvalidMessage("Content-Length does not match the content"));
    }
    if no_content || trailers.is_empty() {
        fields.insert(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
    } else {
        fields.remove(HeaderName::CONTENT_LENGTH);
    }
    Ok(())
}

/// The `Content-Length` of `fields`: all its elements must be the same
/// length (RFC 9110 §8.6).
fn content_length(fields: &HeaderMap) -> Result<Option<u64>, InvalidMessage> {
    const INVALID: InvalidMessage = InvalidMessage("invalid Content-Length");
    let mut length = None;
    for value in fields.get_all(HeaderName::CONTENT_LENGTH) {
        let mut elements = field::list(value.as_bytes()).peekable();
        if elements.peek().is_none() {
            return Err(INVALID);
        }
        for element in elements {
            if element.is_empty() || !element.iter().all(u8::is_ascii_digit) {
                return Err(INVALID);
            }
            let n = element.iter().try_fold(0u64, |n, &d| {
                n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
            });
            let n = n.ok_or(INVALID)?;
            if length.is_some_and(|l| l != n) {
                return Err(INVALID);
            }
            length = Some(n);
        }
    }
    Ok(length)
}
