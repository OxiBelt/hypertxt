//! Encoding binary messages (§3).

use alloc::vec::Vec;

use super::varint;
use super::{BinaryRequest, BinaryResponse, Framing, InvalidMessage};
use crate::field;
use crate::header::{HeaderMap, HeaderName};
use crate::message::ResponseHead;

/// Fields that relate to the connection, which are left out (§3.6, RFC
/// 9110 §7.6.1).
const CONNECTION_SPECIFIC: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
];

impl BinaryRequest {
    /// Appends the message with `framing` (§3): framing indicator 0 or 2,
    /// the control data, the header fields (a `:protocol` pseudo-field
    /// first when [`RequestHead::protocol`] is set), the content and the
    /// trailer fields, without padding or truncation. Connection-specific
    /// fields and those that `Connection` names are left out (§3.6).
    ///
    /// The control data must follow the HTTP/2 rules (§3.4): a `CONNECT`
    /// request without a protocol has only an authority, one with a
    /// protocol a scheme, an authority and a path, and other methods a
    /// scheme and a path and no protocol. Field values must not start or
    /// end with a space or a tab, which would make the message invalid
    /// (§4, RFC 9113 §8.2.1).
    ///
    /// [`RequestHead::protocol`]: crate::RequestHead::protocol
    pub fn encode(&self, framing: Framing, out: &mut Vec<u8>) -> Result<(), InvalidMessage> {
        if !super::decode::valid_control_data(&self.head) {
            return Err(InvalidMessage("invalid request control data"));
        }
        let known = framing == Framing::KnownLength;
        push_varint(if known { 0 } else { 2 }, out)?;
        let head = &self.head;
        prefixed(head.method.as_str().as_bytes(), out)?;
        prefixed(
            head.scheme.as_ref().map_or("", |s| s.as_str()).as_bytes(),
            out,
        )?;
        prefixed(
            head.authority
                .as_ref()
                .map_or("", |a| a.as_str())
                .as_bytes(),
            out,
        )?;
        prefixed(
            head.path.as_ref().map_or("", |p| p.as_str()).as_bytes(),
            out,
        )?;
        let protocol = head.protocol.as_ref().map(|p| p.as_str().as_bytes());
        section(&head.headers, protocol, known, out)?;
        content(&self.content, known, out)?;
        section(&self.trailers, None, known, out)
    }
}

impl BinaryResponse {
    /// Appends the message with `framing` (§3): framing indicator 1 or 3,
    /// the interim responses, the final status and header fields, the
    /// content and the trailer fields, without padding or truncation.
    /// Interim responses must have 1xx statuses and the final one a status
    /// from 200 to 599, and field values must not start or end with a
    /// space or a tab. Connection-specific fields and those that
    /// `Connection` names are left out (§3.6).
    pub fn encode(&self, framing: Framing, out: &mut Vec<u8>) -> Result<(), InvalidMessage> {
        let known = framing == Framing::KnownLength;
        push_varint(if known { 1 } else { 3 }, out)?;
        for interim in &self.informational {
            if !interim.status.is_informational() {
                return Err(InvalidMessage("interim response without a 1xx status"));
            }
            control(interim, known, out)?;
        }
        if !(200..=599).contains(&self.head.status.as_u16()) {
            return Err(InvalidMessage("invalid final status"));
        }
        control(&self.head, known, out)?;
        content(&self.content, known, out)?;
        section(&self.trailers, None, known, out)
    }
}

fn control(head: &ResponseHead, known: bool, out: &mut Vec<u8>) -> Result<(), InvalidMessage> {
    push_varint(u64::from(head.status.as_u16()), out)?;
    section(&head.headers, None, known, out)
}

fn push_varint(value: u64, out: &mut Vec<u8>) -> Result<(), InvalidMessage> {
    if !varint::encode(value, out) {
        return Err(InvalidMessage("length too large"));
    }
    Ok(())
}

fn prefixed(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), InvalidMessage> {
    push_varint(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// Removes the fields that relate to the connection (§3.6, RFC 9110
/// §7.6.1): `Connection`, the fields it names, `Keep-Alive`,
/// `Proxy-Connection`, `TE`, `Transfer-Encoding` and `Upgrade`. A decoded
/// message keeps them; a recipient that forwards it removes them.
pub fn remove_connection_fields(fields: &mut HeaderMap) {
    let named: Vec<HeaderName> = fields
        .iter()
        .map(|(name, _)| name)
        .filter(|name| is_connection_specific(fields, name))
        .cloned()
        .collect();
    fields.retain(|name, _| !named.contains(name));
}

/// Whether `name` relates to the connection of `fields`.
fn is_connection_specific(fields: &HeaderMap, name: &HeaderName) -> bool {
    CONNECTION_SPECIFIC.contains(&name.as_str())
        || fields.get_all(HeaderName::CONNECTION).any(|value| {
            field::list(value.as_bytes()).any(|o| o.eq_ignore_ascii_case(name.as_str().as_bytes()))
        })
}

fn section(
    fields: &HeaderMap,
    protocol: Option<&[u8]>,
    known: bool,
    out: &mut Vec<u8>,
) -> Result<(), InvalidMessage> {
    let mut lines = Vec::new();
    if let Some(protocol) = protocol {
        prefixed(b":protocol", &mut lines)?;
        prefixed(protocol, &mut lines)?;
    }
    for (name, value) in fields.iter() {
        if is_connection_specific(fields, name) {
            continue;
        }
        if super::decode::has_surrounding_whitespace(value.as_bytes()) {
            return Err(InvalidMessage("field value with surrounding whitespace"));
        }
        prefixed(name.as_str().as_bytes(), &mut lines)?;
        prefixed(value.as_bytes(), &mut lines)?;
    }
    if known {
        prefixed(&lines, out)
    } else {
        out.extend_from_slice(&lines);
        out.push(0);
        Ok(())
    }
}

fn content(content: &[u8], known: bool, out: &mut Vec<u8>) -> Result<(), InvalidMessage> {
    if known || content.is_empty() {
        return prefixed(content, out);
    }
    prefixed(content, out)?;
    out.push(0);
    Ok(())
}
