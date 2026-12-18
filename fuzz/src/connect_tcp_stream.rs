//! `connect_tcp_stream`: the CONNECT-TCP data stream
//! (draft-ietf-httpbis-connect-tcp-18 §3.1, §3.5): TCP payload in `DATA`
//! and `FINAL_DATA` capsules, among capsules of other types.
//!
//! The input is a program: a maximum value length for other capsules (16
//! bits), two split points, then the data stream. Decoding the stream in
//! one piece and in three, the caller keeping what was not consumed,
//! finds the same payload, the same other events and the same verdict at
//! the end; payload pieces are never empty and other capsules never
//! exceed the maximum. A stream that ends cleanly holds exactly one
//! `FINAL_DATA`, and its payload re-encoded decodes to the same payload
//! and a clean end. The encoder refuses payload after `FINAL_DATA`.
//!
//! A reference parser, which reads the whole stream at once with its own
//! variable-length integers and the rules of §3.5.1, must find the same
//! as the decoder.

use whitetext_core::capsule::Capsule;
use whitetext_core::connect_tcp::{Decoder, Encoder, Event, StreamError};

use crate::input::Input;

/// What decoding a data stream found.
#[derive(Debug, PartialEq, Eq)]
struct Decoded {
    payload: Vec<u8>,
    /// Everything but payload, in order.
    events: Vec<Other>,
    end: Result<(), StreamError>,
}

#[derive(Debug, PartialEq, Eq)]
enum Other {
    Fin,
    Capsule(Capsule),
    Skipped(u64, u64),
}

/// The `connect_tcp_stream` fuzz target.
pub fn connect_tcp_stream(data: &[u8]) {
    let mut input = Input::new(data);
    let max = usize::from(input.u16() % 4096);
    let a = usize::from(input.u16());
    let b = usize::from(input.u16());
    let stream = input.rest();
    let a = a.min(stream.len());
    let b = b.clamp(a, stream.len());

    let whole = decode(max, &[stream]);
    let parts = decode(max, &[&stream[..a], &stream[a..b], &stream[b..]]);
    assert_eq!(whole, parts);
    assert_eq!(whole, reference(max, stream));

    let fins = whole.events.iter().filter(|e| **e == Other::Fin).count();
    assert!(fins <= 1);
    for event in &whole.events {
        if let Other::Capsule(capsule) = event {
            assert!(capsule.value.len() <= max);
            assert!(capsule.capsule_type != 0x08 && capsule.capsule_type != 0x09);
        }
    }
    if whole.end.is_ok() {
        assert_eq!(fins, 1);
        re_encode(&whole.payload);
    }
}

/// Decodes the stream handed over in `pieces`.
fn decode(max: usize, pieces: &[&[u8]]) -> Decoded {
    let mut decoder = Decoder::new(max);
    let mut payload = Vec::new();
    let mut events = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    for piece in pieces {
        pending.extend_from_slice(piece);
        loop {
            let (n, event) = match decoder.decode(&pending) {
                Ok(decoded) => decoded,
                Err(error) => {
                    // Errors stick.
                    assert_eq!(decoder.decode(b""), Err(error));
                    return Decoded {
                        payload,
                        events,
                        end: Err(error),
                    };
                }
            };
            let found = event.is_some();
            match event {
                Some(Event::Data(bytes)) => {
                    assert!(!bytes.is_empty());
                    assert_eq!(bytes.len(), n);
                    payload.extend_from_slice(bytes);
                }
                Some(Event::Fin) => events.push(Other::Fin),
                Some(Event::Capsule(capsule)) => events.push(Other::Capsule(capsule)),
                Some(Event::Skipped {
                    capsule_type,
                    length,
                }) => {
                    assert!(length > max as u64);
                    events.push(Other::Skipped(capsule_type, length));
                }
                None => {}
            }
            assert!(n <= pending.len());
            pending.drain(..n);
            if n == 0 && !found {
                break;
            }
        }
    }
    let end = decoder.finish(pending.len());
    if end.is_ok() {
        assert!(decoder.is_finished());
    }
    Decoded {
        payload,
        events,
        end,
    }
}

/// Encodes `payload` in `DATA` capsules of varied sizes and an empty
/// `FINAL_DATA`, and checks that it decodes back.
fn re_encode(payload: &[u8]) {
    let mut encoder = Encoder::new();
    let mut stream = Vec::new();
    let size = payload.len() % 7 + 1;
    for chunk in payload.chunks(size) {
        encoder.encode_data(chunk, &mut stream).unwrap();
    }
    encoder.encode_final_data(b"", &mut stream).unwrap();
    assert!(encoder.is_finished());
    let length = stream.len();
    assert_eq!(
        encoder.encode_data(b"x", &mut stream),
        Err(StreamError::DataAfterFin)
    );
    assert_eq!(stream.len(), length);
    let decoded = decode(0, &[&stream]);
    assert_eq!(decoded.payload, payload);
    assert_eq!(decoded.events, vec![Other::Fin]);
    assert_eq!(decoded.end, Ok(()));
}

/// A variable-length integer (RFC 9000 §16) at the front of `input`, and
/// its length.
fn varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1usize << (first >> 6);
    let bytes = input.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

/// What the decoder must find in `stream`, read whole: payload of `DATA`
/// and `FINAL_DATA` capsules, a `Fin` for the one `FINAL_DATA`, capsules
/// of other types up to `max` bytes and the others skipped; `DATA` or
/// `FINAL_DATA` after `FINAL_DATA` is invalid, an end inside a capsule
/// truncated and an end without `FINAL_DATA` unfinished.
fn reference(max: usize, stream: &[u8]) -> Decoded {
    let mut payload = Vec::new();
    let mut events = Vec::new();
    let mut finished = false;
    let mut rest = stream;
    let end = loop {
        if rest.is_empty() {
            break if finished {
                Ok(())
            } else {
                Err(StreamError::Unfinished)
            };
        }
        let Some((capsule_type, a)) = varint(rest) else {
            break Err(StreamError::Truncated);
        };
        let Some((length, b)) = varint(&rest[a..]) else {
            break Err(StreamError::Truncated);
        };
        rest = &rest[a + b..];
        let available = rest.len() as u64;
        // What of the value arrived.
        let value = &rest[..usize::try_from(length.min(available)).unwrap()];
        if capsule_type == 0x08 || capsule_type == 0x09 {
            if finished {
                break Err(StreamError::DataAfterFin);
            }
            payload.extend_from_slice(value);
            if length > available {
                break Err(StreamError::Truncated);
            }
            if capsule_type == 0x09 {
                finished = true;
                events.push(Other::Fin);
            }
        } else if length > max as u64 {
            events.push(Other::Skipped(capsule_type, length));
            if length > available {
                break Err(StreamError::Truncated);
            }
        } else {
            if length > available {
                break Err(StreamError::Truncated);
            }
            events.push(Other::Capsule(Capsule::new(capsule_type, value.to_vec())));
        }
        rest = &rest[value.len()..];
    };
    Decoded {
        payload,
        events,
        end,
    }
}
