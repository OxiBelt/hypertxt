//! `bhttp_message`: binary HTTP messages (RFC 9292).
//!
//! The input is a program: a selector byte, then a binary message. A
//! message that decodes encodes, with known and with indeterminate
//! lengths, to bytes that decode to the same message without its
//! connection-specific fields; encoding is deterministic. A decoded
//! message readied for forwarding has no connection-specific fields left,
//! and a `Content-Length` it keeps matches its content.

use whitetext_core::bhttp::{
    BinaryMessage, BinaryResponse, Framing, decode, remove_connection_fields,
};
use whitetext_core::{HeaderMap, HeaderName, Method};

use crate::input::Input;

const METHODS: [Method; 4] = [Method::GET, Method::HEAD, Method::POST, Method::CONNECT];

/// The `bhttp_message` fuzz target.
pub fn bhttp_message(data: &[u8]) {
    let mut input = Input::new(data);
    let selector = input.byte();
    let Ok(message) = decode(input.rest()) else {
        return;
    };
    let mut expected = message.clone();
    match &mut expected {
        BinaryMessage::Request(request) => {
            remove_connection_fields(&mut request.head.headers);
            remove_connection_fields(&mut request.trailers);
        }
        BinaryMessage::Response(response) => {
            for interim in &mut response.informational {
                remove_connection_fields(&mut interim.headers);
            }
            remove_connection_fields(&mut response.head.headers);
            remove_connection_fields(&mut response.trailers);
        }
    }
    for framing in [Framing::KnownLength, Framing::IndeterminateLength] {
        let bytes = encode(&message, framing);
        assert_eq!(decode(&bytes).as_ref(), Ok(&expected));
        assert_eq!(encode(&expected, framing), bytes);
    }
    match message {
        BinaryMessage::Request(mut request) => {
            if request.prepare_forwarding().is_ok() {
                forwarded(&request.head.headers, &request.content, &request.trailers);
            }
        }
        BinaryMessage::Response(mut response) => {
            let method = &METHODS[usize::from(selector) % METHODS.len()];
            if response.prepare_forwarding(method).is_ok() {
                for interim in &response.informational {
                    assert!(no_connection_fields(&interim.headers));
                }
                let content = if *method == Method::HEAD || response.head.status.as_u16() == 304 {
                    None
                } else {
                    Some(response.content.as_slice())
                };
                forwarded_response(&response, content);
            }
        }
    }
}

fn encode(message: &BinaryMessage, framing: Framing) -> Vec<u8> {
    let mut bytes = Vec::new();
    match message {
        BinaryMessage::Request(request) => request.encode(framing, &mut bytes).unwrap(),
        BinaryMessage::Response(response) => response.encode(framing, &mut bytes).unwrap(),
    }
    bytes
}

fn no_connection_fields(fields: &HeaderMap) -> bool {
    let mut copy = fields.clone();
    remove_connection_fields(&mut copy);
    copy == *fields
}

fn forwarded(fields: &HeaderMap, content: &[u8], trailers: &HeaderMap) {
    assert!(no_connection_fields(fields));
    assert!(no_connection_fields(trailers));
    check_length(fields, Some(content), trailers);
}

fn forwarded_response(response: &BinaryResponse, content: Option<&[u8]>) {
    assert!(no_connection_fields(&response.head.headers));
    assert!(no_connection_fields(&response.trailers));
    check_length(&response.head.headers, content, &response.trailers);
}

/// A kept `Content-Length` is the length of the content, and is gone when
/// trailer fields follow content.
fn check_length(fields: &HeaderMap, content: Option<&[u8]>, trailers: &HeaderMap) {
    let Some(content) = content else {
        return;
    };
    for value in fields.get_all(HeaderName::CONTENT_LENGTH) {
        assert!(trailers.is_empty());
        for element in value.as_bytes().split(|&b| b == b',') {
            let digits = core::str::from_utf8(element.trim_ascii()).unwrap();
            assert_eq!(digits.parse::<u64>(), Ok(content.len() as u64));
        }
    }
}
