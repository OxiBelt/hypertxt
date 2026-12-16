//! `ws_handshake`: the WebSocket opening handshake of `whitetext-ws`
//! (RFC 6455 §4), on heads parsed by `whitetext-h1`.
//!
//! Input: a mode byte, then an HTTP/1.1 request (even mode) or response
//! (odd mode).
//!
//! A request that a server accepts gets a response for every subprotocol
//! offered and for none, which a client offering the same subprotocols with
//! the same key accepts, choosing the same subprotocol; the server refuses
//! a subprotocol not offered. A refused request maps to a 400 or 426
//! response. A response is checked by a client with a fixed key: accepted
//! only with 101 and the matching accept value, naming a subprotocol
//! offered.

use whitetext_core::StatusCode;
use whitetext_core::encoding::BASE64;
use whitetext_h1::Limits;
use whitetext_h1::parse::{parse_request, parse_response};
use whitetext_ws::handshake::{ClientHandshake, HandshakeError, ServerHandshake, accept_key};

/// The `ws_handshake` fuzz target.
pub fn ws_handshake(data: &[u8]) {
    let Some((&mode, buf)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        request(buf);
    } else {
        response(buf);
    }
}

fn request(buf: &[u8]) {
    let Ok(Some((head, _))) = parse_request(buf, &Limits::DEFAULT) else {
        return;
    };
    let is_websocket = ServerHandshake::is_websocket(&head);
    let server = match ServerHandshake::read(&head) {
        Ok(server) => server,
        Err(error) => {
            let status = error.response().status;
            assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::UPGRADE_REQUIRED);
            return;
        }
    };
    assert!(is_websocket && !server.is_extended_connect());
    let key = head
        .headers
        .get("sec-websocket-key")
        .expect("an accepted handshake has a key");
    let nonce = BASE64
        .decode(whitetext_core::field::trim_ows(key.as_bytes()))
        .expect("an accepted key decodes");
    let nonce: [u8; 16] = nonce.try_into().expect("an accepted key has 16 octets");
    let offered: Vec<String> = server.protocols().map(String::from).collect();
    let client = ClientHandshake::http1(nonce)
        .with_protocols(offered.iter().map(String::as_str))
        .expect("accepted subprotocols are tokens");
    for chosen in offered.iter().map(Some).chain([None]) {
        let response = server
            .response(chosen.map(String::as_str))
            .expect("an offered subprotocol is accepted");
        assert_eq!(client.check(&response), Ok(chosen.cloned()));
    }
    if !offered.iter().any(|p| p == "fuzz-not-offered") {
        assert_eq!(
            server.response(Some("fuzz-not-offered")),
            Err(HandshakeError::InvalidProtocol)
        );
    }
}

fn response(buf: &[u8]) {
    let Ok(Some((head, _))) = parse_response(buf, &Limits::DEFAULT) else {
        return;
    };
    let client = ClientHandshake::http1(*b"the sample nonce")
        .with_protocols(["chat", "superchat"])
        .unwrap();
    let Ok(chosen) = client.check(&head) else {
        return;
    };
    assert_eq!(head.status, StatusCode::SWITCHING_PROTOCOLS);
    let accept = head
        .headers
        .get("sec-websocket-accept")
        .expect("an accepted response has Sec-WebSocket-Accept");
    let expected = accept_key(client.key().unwrap().as_bytes());
    assert_eq!(
        whitetext_core::field::trim_ows(accept.as_bytes()),
        expected.as_bytes()
    );
    assert!(chosen.is_none_or(|p| p == "chat" || p == "superchat"));
}
