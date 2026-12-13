//! Seeds for `h2_server_conn` and `h2_client_conn`: programs whose peer
//! bytes are valid frames, so that fuzzing starts from exchanges that
//! reach requests, responses, data and flow control.

use whitetext_h2::frame::{self, ErrorCode, StreamId};
use whitetext_h2::hpack::{Encoder, FieldRef};

use super::op;
use crate::input::{put_field, put_short_field};

const PING: [u8; 8] = *b"fuzzping";

fn sid(n: u32) -> StreamId {
    StreamId::new(n).unwrap()
}

/// A `HEADERS` frame with `fields`, encoded by the peer's `encoder`.
fn headers(
    out: &mut Vec<u8>,
    encoder: &mut Encoder,
    id: u32,
    fields: &[(&str, &str)],
    end_stream: bool,
) {
    let mut block = Vec::new();
    encoder.encode(
        fields
            .iter()
            .map(|(n, v)| FieldRef::new(n.as_bytes(), v.as_bytes())),
        &mut block,
    );
    frame::encode_headers(out, sid(id), &block, end_stream, 16_384).unwrap();
}

fn request(out: &mut Vec<u8>, encoder: &mut Encoder, id: u32, method: &str, end: bool) {
    let fields = [
        (":method", method),
        (":scheme", "https"),
        (":path", "/index"),
        (":authority", "example.com"),
        ("user-agent", "fuzz"),
    ];
    headers(out, encoder, id, &fields, end);
}

/// Peer frames for a server: two requests, one with a body, control
/// frames and a reset.
fn client_frames(first: u32) -> Vec<u8> {
    let mut encoder = Encoder::default();
    let mut out = Vec::new();
    frame::encode_settings_ack(&mut out);
    request(&mut out, &mut encoder, first, "GET", true);
    request(&mut out, &mut encoder, first + 2, "POST", false);
    frame::encode_data(&mut out, sid(first + 2), b"body", false).unwrap();
    frame::encode_window_update(&mut out, StreamId::ZERO, 1000).unwrap();
    frame::encode_ping(&mut out, *b"peerping", false);
    frame::encode_data(&mut out, sid(first + 2), b"more", true).unwrap();
    frame::encode_rst_stream(&mut out, sid(first + 2), ErrorCode::CANCEL).unwrap();
    out
}

/// Answers every request: a response with data, then a ping and its
/// acknowledgement, a reset, and a graceful shutdown.
fn server_program(seed: &mut Vec<u8>) {
    for pick in [0, 1] {
        seed.extend_from_slice(&[op::SEND_HEAD, 0, pick, 0, 1]);
        seed.extend_from_slice(&[op::SEND_DATA, pick]);
        put_short_field(seed, b"body");
        seed.push(1);
        seed.extend_from_slice(&[op::RELEASE, pick]);
    }
    seed.push(op::TRANSMIT);
    seed.push(op::PING);
    seed.extend_from_slice(&PING);
    seed.push(op::RECV_SHORT);
    let mut ack = Vec::new();
    frame::encode_ping(&mut ack, PING, true);
    put_short_field(seed, &ack);
    seed.extend_from_slice(&[
        op::POLL,
        op::RESET,
        1,
        8,
        op::GO_AWAY,
        op::TRANSMIT_PART,
        0,
        20,
    ]);
    seed.extend_from_slice(&[op::POLL, op::TRANSMIT]);
}

pub(crate) fn server_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // Prior knowledge, with the default and with small limits.
    for config in [
        &[0u8][..],
        &[1, 0, 16, 3, 1, 1, 1, 2, 3, 0, 64, 4, 4, 2, 4, 1],
    ] {
        let mut seed = config.to_vec();
        seed.push(0);
        seed.push(op::RECV);
        put_field(&mut seed, &client_frames(1));
        seed.push(op::POLL);
        server_program(&mut seed);
        seeds.push(seed);

        // The same frames in pieces of 7 bytes.
        let mut seed = config.to_vec();
        seed.push(0);
        for piece in client_frames(1).chunks(7) {
            seed.push(op::RECV_SHORT);
            put_short_field(&mut seed, piece);
            seed.push(op::POLL);
        }
        server_program(&mut seed);
        seeds.push(seed);
    }
    // An upgrade from HTTP/1.1 with generated settings (stream 1 is the
    // upgraded request), and with a fuzzed field.
    let mut seed = vec![0, 1];
    seed.extend_from_slice(&[0; 16]);
    seed.push(op::RECV);
    put_field(&mut seed, &client_frames(3));
    seed.push(op::POLL);
    server_program(&mut seed);
    seeds.push(seed);
    let mut seed = vec![0, 3];
    put_short_field(&mut seed, b"AAMAAABkAARAAAAAAAIAAAAA");
    seed.extend_from_slice(&[op::POLL, op::SEND_HEAD, 1, 0, 0, 0, op::TRANSMIT]);
    seeds.push(seed);
    seeds
}

/// Server frames answering stream 1: alternative services, origins, an
/// interim response, the final response with data and trailers.
fn server_frames() -> Vec<u8> {
    let mut encoder = Encoder::default();
    let mut out = Vec::new();
    frame::encode_settings_ack(&mut out);
    frame::encode_altsvc(
        &mut out,
        StreamId::ZERO,
        b"https://example.com",
        b"h3=\":443\"",
    )
    .unwrap();
    frame::encode_altsvc(&mut out, sid(1), b"", b"h2=\"alt.example:8443\"; ma=60").unwrap();
    frame::encode_origin(&mut out, &[b"https://a.example", b"https://b.example:8443"]).unwrap();
    headers(&mut out, &mut encoder, 1, &[(":status", "103")], false);
    let fields = [(":status", "200"), ("content-type", "text/plain")];
    headers(&mut out, &mut encoder, 1, &fields, false);
    frame::encode_data(&mut out, sid(1), b"hello", false).unwrap();
    frame::encode_window_update(&mut out, sid(1), 100).unwrap();
    headers(&mut out, &mut encoder, 1, &[("x-checksum", "1")], true);
    headers(&mut out, &mut encoder, 3, &[(":status", "404")], true);
    frame::encode_goaway(&mut out, sid(3), ErrorCode::NO_ERROR, b"bye").unwrap();
    out
}

pub(crate) fn client_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let small = [1, 0, 16, 3, 1, 1, 1, 2, 3, 0, 64, 4, 4, 2, 4, 1];
    for config in [&[0u8][..], &[2], &small] {
        for pieces in [None, Some(5)] {
            let mut seed = config.to_vec();
            seed.push(0);
            // GET on stream 1, POST on stream 3 with a body.
            seed.extend_from_slice(&[op::SEND_HEAD, 1, 0, op::SEND_HEAD, 0, 2]);
            seed.extend_from_slice(&[op::SEND_DATA, 1]);
            put_short_field(&mut seed, b"body");
            seed.extend_from_slice(&[1, op::TRANSMIT]);
            let frames = server_frames();
            match pieces {
                None => {
                    seed.push(op::RECV);
                    put_field(&mut seed, &frames);
                }
                Some(n) => {
                    for piece in frames.chunks(n) {
                        seed.push(op::RECV_SHORT);
                        put_short_field(&mut seed, piece);
                    }
                }
            }
            seed.extend_from_slice(&[op::POLL, op::RELEASE, 0, op::PING]);
            seed.extend_from_slice(&PING);
            seed.extend_from_slice(&[op::SEND_TRAILERS, 1, 1, op::TRANSMIT]);
            seeds.push(seed);
        }
    }
    seeds
}
