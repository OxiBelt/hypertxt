use alloc::vec;
use alloc::vec::Vec;

use super::*;

const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

fn client() -> Connection {
    Connection::client(Config::default(), || KEY)
}

fn server() -> Connection {
    Connection::server(Config::default())
}

/// A frame as a peer of `role` writes it: masked from a client.
fn frame(from: Role, fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = (from == Role::Client).then_some(KEY);
    let header = FrameHeader {
        fin,
        rsv: 0,
        opcode: OpCode::new(opcode).unwrap(),
        mask,
        payload_len: payload.len() as u64,
    };
    let mut out = Vec::new();
    header.encode(&mut out).unwrap();
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(key) = mask {
        apply_mask(&mut out[start..], key, 0);
    }
    out
}

fn events(c: &mut Connection) -> Vec<Event> {
    core::iter::from_fn(|| c.poll_event()).collect()
}

fn output(c: &mut Connection) -> Vec<u8> {
    let out = c.pending_transmit().to_vec();
    c.consume_transmit(out.len());
    out
}

/// Moves everything `from` sent to `to`.
fn pump(from: &mut Connection, to: &mut Connection) -> Result<(), Error> {
    let bytes = output(from);
    to.recv(&bytes)
}

fn text(s: &str) -> Event {
    Event::Message(Message::Text(s.into()))
}

#[test]
fn messages_both_ways() {
    let (mut c, mut s) = (client(), server());
    c.send_text("Hello").unwrap();
    c.send_binary(&[0, 1, 2]).unwrap();
    // §5.7: the masked "Hello".
    let sent = c.pending_transmit().to_vec();
    assert_eq!(
        &sent[..11],
        [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
        ]
    );
    pump(&mut c, &mut s).unwrap();
    assert_eq!(
        events(&mut s),
        [
            text("Hello"),
            Event::Message(Message::Binary(vec![0, 1, 2]))
        ]
    );
    s.send_text("hi").unwrap();
    // Unmasked from a server.
    assert_eq!(s.pending_transmit(), b"\x81\x02hi");
    pump(&mut s, &mut c).unwrap();
    assert_eq!(events(&mut c), [text("hi")]);
}

#[test]
fn input_in_any_pieces() {
    let mut bytes = frame(Role::Client, false, 0x1, "Hé".as_bytes());
    bytes.extend(frame(Role::Client, true, 0x9, b"p"));
    bytes.extend(frame(Role::Client, true, 0x0, "llo, wörld".as_bytes()));
    bytes.extend(frame(Role::Client, true, 0x2, &[7; 300]));
    let expected = [
        Event::Ping(b"p".to_vec()),
        text("Héllo, wörld"),
        Event::Message(Message::Binary(vec![7; 300])),
    ];
    for size in [1, 2, 3, 7, bytes.len()] {
        let mut s = server();
        for piece in bytes.chunks(size) {
            s.recv(piece).unwrap();
        }
        assert_eq!(events(&mut s), expected, "pieces of {size}");
        // The pong answers the ping, unmasked.
        assert_eq!(output(&mut s), b"\x8a\x01p");
    }
}

#[test]
fn pongs_answer_the_latest_ping() {
    let mut c = client();
    for data in [&b"1"[..], b"2", b"3"] {
        c.recv(&frame(Role::Server, true, 0x9, data)).unwrap();
    }
    let out = output(&mut c);
    // One masked pong, for "3".
    assert_eq!(out.len(), 2 + 4 + 1);
    assert_eq!(&out[..2], [0x8a, 0x81]);
    assert_eq!(out[6] ^ KEY[0], b'3');
    assert_eq!(events(&mut c).len(), 3);
    // A pending pong goes out before later frames.
    c.recv(&frame(Role::Server, true, 0x9, b"x")).unwrap();
    c.send_binary(b"").unwrap();
    let out = output(&mut c);
    assert_eq!(out[0], 0x8a);
    assert_eq!(out[7], 0x82);
}

#[test]
fn the_closing_handshake() {
    let (mut c, mut s) = (client(), server());
    c.close(Some((CloseCode::GOING_AWAY, "bye"))).unwrap();
    assert!(c.close_sent() && !c.is_closed());
    assert_eq!(c.send_text("late"), Err(SendError::Closed));
    // The server may still send before it answers.
    s.send_text("last").unwrap();
    pump(&mut c, &mut s).unwrap();
    assert_eq!(
        events(&mut s),
        [Event::Close {
            code: CloseCode::GOING_AWAY,
            reason: "bye".into()
        }]
    );
    assert!(s.is_closed());
    assert_eq!(s.close(None), Err(SendError::Closed));
    pump(&mut s, &mut c).unwrap();
    assert_eq!(
        events(&mut c),
        [
            text("last"),
            Event::Close {
                code: CloseCode::GOING_AWAY,
                reason: String::new()
            }
        ]
    );
    assert!(c.is_closed() && c.error().is_none());
    // Anything after the close frame is ignored.
    c.recv(&frame(Role::Server, true, 0x1, b"x")).unwrap();
    c.recv(b"\xff\xff").unwrap();
    assert!(events(&mut c).is_empty());
}

#[test]
fn closing_without_a_status() {
    let (mut c, mut s) = (client(), server());
    s.close(None).unwrap();
    assert_eq!(s.pending_transmit(), b"\x88\x00");
    pump(&mut s, &mut c).unwrap();
    assert_eq!(
        events(&mut c),
        [Event::Close {
            code: CloseCode::NO_STATUS,
            reason: String::new()
        }]
    );
    // Echoed without a status too, masked.
    assert_eq!(&c.pending_transmit()[..2], [0x88, 0x80]);
    pump(&mut c, &mut s).unwrap();
    assert!(s.is_closed() && c.is_closed());
}

#[test]
fn invalid_sends() {
    let mut s = server();
    assert_eq!(s.send_ping(&[0; 126]), Err(SendError::ControlTooLong));
    assert_eq!(s.send_pong(&[0; 126]), Err(SendError::ControlTooLong));
    s.send_ping(&[0; 125]).unwrap();
    s.send_pong(b"").unwrap();
    for status in [
        (CloseCode::NO_STATUS, ""),
        (CloseCode::ABNORMAL, ""),
        (CloseCode::new(2000), ""),
        (CloseCode::NORMAL, &"x".repeat(124)),
    ] {
        assert_eq!(s.close(Some(status)), Err(SendError::InvalidClose));
    }
    assert!(!s.close_sent());
    s.close(Some((CloseCode::new(4000), "app"))).unwrap();
}

/// The server's error and the close frame it queued for `input`.
fn failure(input: &[u8], config: Config) -> (Error, Vec<u8>) {
    let mut s = Connection::server(config);
    let error = s.recv(input).unwrap_err();
    assert_eq!(s.error(), Some(&error));
    assert!(s.is_closed());
    // It keeps failing, and sends nothing more.
    assert_eq!(s.recv(b"").unwrap_err(), error);
    assert_eq!(s.send_text("x"), Err(SendError::Closed));
    (error, output(&mut s))
}

fn fails_with(input: &[u8], code: CloseCode) {
    let (error, out) = failure(input, Config::default());
    assert_eq!(error.code, code, "{}", error.reason);
    let mut expected = vec![0x88, 0x02];
    expected.extend_from_slice(&code.value().to_be_bytes());
    assert_eq!(out, expected);
}

#[test]
fn protocol_errors() {
    use CloseCode as C;
    let ping = frame(Role::Client, true, 0x9, b"");
    let mut rsv = ping.clone();
    rsv[0] |= 0x40;
    fails_with(&rsv, C::PROTOCOL_ERROR);
    for opcode in [0x3, 0x7, 0xb, 0xf] {
        fails_with(&frame(Role::Client, true, opcode, b""), C::PROTOCOL_ERROR);
    }
    // Unmasked from a client.
    fails_with(&frame(Role::Server, true, 0x1, b"x"), C::PROTOCOL_ERROR);
    fails_with(&frame(Role::Client, false, 0x9, b""), C::PROTOCOL_ERROR);
    fails_with(
        &frame(Role::Client, true, 0x9, &[0; 126]),
        C::PROTOCOL_ERROR,
    );
    fails_with(&frame(Role::Client, true, 0x0, b"x"), C::PROTOCOL_ERROR);
    let mut two = frame(Role::Client, false, 0x1, b"a");
    two.extend(frame(Role::Client, true, 0x2, b"b"));
    fails_with(&two, C::PROTOCOL_ERROR);
    fails_with(
        b"\x82\xff\x80\x00\x00\x00\x00\x00\x00\x00",
        C::PROTOCOL_ERROR,
    );
    // Close frames: one octet, a code that may not be sent, a reason that
    // is not UTF-8.
    fails_with(&frame(Role::Client, true, 0x8, b"\x03"), C::PROTOCOL_ERROR);
    fails_with(
        &frame(Role::Client, true, 0x8, b"\x03\xed"),
        C::PROTOCOL_ERROR,
    );
    fails_with(
        &frame(Role::Client, true, 0x8, b"\x03\xe8\xff"),
        C::INVALID_DATA,
    );
    // A client fails on a masked frame from a server.
    let mut c = client();
    let error = c.recv(&frame(Role::Client, true, 0x1, b"x")).unwrap_err();
    assert_eq!(error.code, C::PROTOCOL_ERROR);
    assert_eq!(&output(&mut c)[..2], [0x88, 0x82]);
}

#[test]
fn invalid_text_fails_fast() {
    // Invalid in the first fragment, before the message ends.
    let input = frame(Role::Client, false, 0x1, b"ok\xc0\xaf");
    fails_with(&input, CloseCode::INVALID_DATA);
    // Invalid in the first octets of a frame whose payload is still
    // arriving.
    let input = frame(Role::Client, true, 0x1, b"\xff then a long tail");
    let mut s = server();
    assert!(s.recv(&input[..7]).is_err());
    // A character split between fragments is fine; one cut short at the
    // end of the message is not.
    let mut split = frame(Role::Client, false, 0x1, b"\xc3");
    split.extend(frame(Role::Client, true, 0x0, b"\xa9"));
    let mut s = server();
    s.recv(&split).unwrap();
    assert_eq!(events(&mut s), [text("é")]);
    fails_with(
        &frame(Role::Client, true, 0x1, b"\xc3"),
        CloseCode::INVALID_DATA,
    );
    // Binary messages are not checked.
    let mut s = server();
    s.recv(&frame(Role::Client, true, 0x2, b"\xff")).unwrap();
}

#[test]
fn messages_are_bounded() {
    let config = Config {
        max_message_size: 10,
    };
    let mut s = Connection::server(config.clone());
    s.recv(&frame(Role::Client, true, 0x2, &[1; 10])).unwrap();
    // Refused at the header, before any payload.
    let header = &frame(Role::Client, true, 0x2, &[1; 11])[..6];
    let (error, _) = failure(header, config.clone());
    assert_eq!(error.code, CloseCode::MESSAGE_TOO_BIG);
    // All fragments together.
    let mut fragments = frame(Role::Client, false, 0x2, &[1; 6]);
    fragments.extend(frame(Role::Client, true, 0x0, &[1; 5]));
    let (error, _) = failure(&fragments, config.clone());
    assert_eq!(error.code, CloseCode::MESSAGE_TOO_BIG);
    // Control frames do not count.
    let mut s = Connection::server(config);
    let mut input = frame(Role::Client, false, 0x2, &[1; 6]);
    input.extend(frame(Role::Client, true, 0x9, &[2; 100]));
    input.extend(frame(Role::Client, true, 0x0, &[1; 4]));
    s.recv(&input).unwrap();
    assert_eq!(events(&mut s).len(), 2);
}

#[test]
fn a_close_frame_ends_a_fragmented_message() {
    let mut input = frame(Role::Client, false, 0x1, b"part");
    input.extend(frame(Role::Client, true, 0x8, b"\x03\xe8"));
    let mut s = server();
    s.recv(&input).unwrap();
    assert_eq!(
        events(&mut s),
        [Event::Close {
            code: CloseCode::NORMAL,
            reason: String::new()
        }]
    );
    assert_eq!(output(&mut s), b"\x88\x02\x03\xe8");
    assert_eq!(s.error(), None);
}

#[test]
fn a_peer_that_never_reads_cannot_grow_the_output() {
    let mut s = server();
    for i in 0..1000u32 {
        s.recv(&frame(Role::Client, true, 0x9, &[i as u8; 125]))
            .unwrap();
        // An event loop looks at the output each time, and cannot write.
        assert_eq!(s.pending_transmit().len(), 127);
    }
    // The first pong stays as shown; the latest ping's waits for it to
    // be written.
    let first = s.pending_transmit().to_vec();
    assert_eq!(first[2], 0);
    s.consume_transmit(127);
    let latest = s.pending_transmit().to_vec();
    assert_eq!((latest.len(), latest[2]), (127, 999u32 as u8));
    // A pong partly written stays; the latest waits for it.
    s.consume_transmit(10);
    s.recv(&frame(Role::Client, true, 0x9, b"next")).unwrap();
    assert_eq!(s.pending_transmit().len(), 117);
    s.consume_transmit(117);
    assert_eq!(s.pending_transmit(), b"\x8a\x04next");
    // So does one followed by other frames.
    s.send_text("a").unwrap();
    s.recv(&frame(Role::Client, true, 0x9, b"last")).unwrap();
    assert_eq!(s.pending_transmit(), b"\x8a\x04next\x81\x01a");
    s.consume_transmit(9);
    assert_eq!(s.pending_transmit(), b"\x8a\x04last");
}

#[test]
fn pongs_and_pings_around_the_close() {
    let mut s = server();
    // An unsolicited pong is reported.
    s.recv(&frame(Role::Client, true, 0xa, b"beat")).unwrap();
    assert_eq!(events(&mut s), [Event::Pong(b"beat".to_vec())]);
    // A waiting pong goes out before the close frame.
    s.recv(&frame(Role::Client, true, 0x9, b"1")).unwrap();
    s.close(None).unwrap();
    assert_eq!(output(&mut s), b"\x8a\x011\x88\x00");
    // Pings are answered until the peer's close frame.
    s.recv(&frame(Role::Client, true, 0x9, b"2")).unwrap();
    assert_eq!(output(&mut s), b"\x8a\x012");
    // A failure after the close frame sends no second one.
    let error = s.recv(&frame(Role::Client, true, 0x3, b"")).unwrap_err();
    assert_eq!(error.code, CloseCode::PROTOCOL_ERROR);
    assert!(output(&mut s).is_empty());
}

#[test]
fn long_lengths_in_pieces() {
    for len in [126, 65_535, 65_536] {
        let input = frame(Role::Client, true, 0x2, &vec![9; len]);
        let mut s = server();
        for piece in input.chunks(5) {
            s.recv(piece).unwrap();
        }
        assert_eq!(
            events(&mut s),
            [Event::Message(Message::Binary(vec![9; len]))]
        );
    }
}

#[test]
fn empty_messages_fit_any_limit() {
    let mut s = Connection::server(Config {
        max_message_size: 0,
    });
    s.recv(&frame(Role::Client, true, 0x1, b"")).unwrap();
    assert_eq!(events(&mut s), [text("")]);
    assert_eq!(
        s.recv(&frame(Role::Client, true, 0x2, b"x"))
            .unwrap_err()
            .code,
        CloseCode::MESSAGE_TOO_BIG
    );
}

#[test]
fn the_output_only_grows_until_written() {
    for mut c in [server(), client()] {
        let (from, mut peer) = match c.role() {
            Role::Server => (Role::Client, client()),
            Role::Client => (Role::Server, server()),
        };
        c.recv(&frame(from, true, 0x9, b"a")).unwrap();
        let shown = c.pending_transmit().to_vec();
        c.recv(&frame(from, true, 0x9, b"longer")).unwrap();
        c.send_text("x").unwrap();
        assert!(c.pending_transmit().starts_with(&shown));
        // The pong for "longer" follows once the first one is written.
        let mut wire = output(&mut c);
        wire.extend(output(&mut c));
        peer.recv(&wire).unwrap();
        assert_eq!(
            events(&mut peer),
            [
                Event::Pong(b"a".to_vec()),
                text("x"),
                Event::Pong(b"longer".to_vec())
            ]
        );
    }
}
