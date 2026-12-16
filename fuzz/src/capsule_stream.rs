//! `capsule_stream`: the Capsule Protocol decoder (RFC 9297) and the HTTP
//! Datagrams of UDP and IP proxying (RFC 9298, RFC 9484).
//!
//! The input is a program: a maximum value length (16 bits), a split
//! point, then the data stream. Decoding the stream in two pushes finds
//! the same capsules and skipped capsules as decoding it in one, with the
//! same verdict at its end; the decoder buffers at most one capsule
//! beyond what it returned. Every capsule encodes to bytes that decode to
//! it. The value of each `DATAGRAM` capsule is read as a UDP proxying and
//! as an IP proxying datagram, and what those read encodes back.

use whitetext_core::capsule::{Capsule, DATAGRAM, Decoder, Event};
use whitetext_core::{connect_ip, connect_udp};

use crate::input::Input;

/// The `capsule_stream` fuzz target.
pub fn capsule_stream(data: &[u8]) {
    let mut input = Input::new(data);
    let max = usize::from(input.u16());
    let split = usize::from(input.u16());
    let stream = input.rest();
    let split = split.min(stream.len());

    let (whole, whole_end) = decode(max, &[stream]);
    let (parts, parts_end) = decode(max, &[&stream[..split], &stream[split..]]);
    assert_eq!(whole, parts);
    assert_eq!(whole_end, parts_end);

    for event in &whole {
        let Event::Capsule(capsule) = event else {
            continue;
        };
        assert!(capsule.value.len() <= max);
        round_trip(capsule);
        if capsule.capsule_type == DATAGRAM {
            datagram(&capsule.value);
        }
    }
}

fn decode(max: usize, pushes: &[&[u8]]) -> (Vec<Event>, bool) {
    let mut decoder = Decoder::new(max);
    let mut events = Vec::new();
    for push in pushes {
        decoder.push(push);
        while let Some(event) = decoder.next() {
            events.push(event);
        }
    }
    (events, decoder.finish().is_ok())
}

fn round_trip(capsule: &Capsule) {
    let mut bytes = Vec::new();
    capsule.encode(&mut bytes).unwrap();
    assert_eq!(capsule.encoded_len(), Some(bytes.len()));
    let mut decoder = Decoder::new(capsule.value.len());
    decoder.push(&bytes);
    assert_eq!(decoder.next(), Some(Event::Capsule(capsule.clone())));
    assert_eq!(decoder.next(), None);
    assert!(decoder.finish().is_ok());
}

fn datagram(value: &[u8]) {
    match connect_udp::decode_datagram(value) {
        Ok(connect_udp::Datagram::Udp(payload)) => {
            let mut out = Vec::new();
            connect_udp::encode_udp_payload(payload, &mut out).unwrap();
            assert_eq!(
                connect_udp::decode_datagram(&out),
                Ok(connect_udp::Datagram::Udp(payload))
            );
        }
        Ok(connect_udp::Datagram::Other { .. }) | Err(_) => {}
    }
    if let Some(connect_ip::Datagram::Ip(packet)) = connect_ip::decode_datagram(value) {
        let mut out = Vec::new();
        connect_ip::encode_ip_packet(packet, &mut out);
        assert_eq!(
            connect_ip::decode_datagram(&out),
            Some(connect_ip::Datagram::Ip(packet))
        );
    }
}
