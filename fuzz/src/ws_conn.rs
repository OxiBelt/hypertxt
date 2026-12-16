//! `ws_conn`: the WebSocket connection state machine of `whitetext-ws`
//! (RFC 6455 §5 to §7).
//!
//! Input: a role byte (low bit: client), a limit selector, then
//! operations: receive a piece of peer octets, send a message, a ping, a
//! pong or a close frame, take part of the output.
//!
//! Two connections run the program: one receives each piece as given, the
//! other byte by byte; they report the same events and errors and send the
//! same octets. Everything sent decodes as frames that this role may send
//! (masked exactly by a client, control frames final and short, one close
//! frame, only pongs after it), and looking at the output twice adds
//! nothing. Messages stay within the limit, and a failed connection keeps
//! failing.

use whitetext_ws::conn::{Config, Connection, Event, Message, Role};
use whitetext_ws::frame::{CloseCode, ClosePayload, FrameHeader, MAX_CONTROL_PAYLOAD, OpCode};

use crate::input::Input;

const MAX_OPS: usize = 64;

/// The `ws_conn` fuzz target.
pub fn ws_conn(data: &[u8]) {
    let mut input = Input::new(data);
    let client = input.bool();
    let mut config = Config::default();
    config.max_message_size = *input.pick(&[16 << 20, 0, 1, 10, 200]);
    let new = || {
        if client {
            let mut key = 0u32;
            Connection::client(config.clone(), move || {
                key = key.wrapping_add(0x0101_0101);
                key.to_be_bytes()
            })
        } else {
            Connection::server(config.clone())
        }
    };
    let (mut whole, mut bytewise) = (new(), new());
    let mut sent = Sent::new(if client { Role::Client } else { Role::Server });
    let mut shown: Vec<u8> = Vec::new();
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.byte() % 7 {
            0 => {
                let piece = input.field();
                let a = whole.recv(piece);
                let mut b = Ok(());
                for byte in piece {
                    b = bytewise.recv(core::slice::from_ref(byte));
                    if b.is_err() {
                        break;
                    }
                }
                if piece.is_empty() {
                    b = bytewise.recv(piece);
                }
                assert_eq!(a, b);
                if a.is_err() {
                    assert!(whole.is_closed());
                    assert_eq!(whole.recv(b""), a);
                }
            }
            1 => {
                let text = String::from_utf8_lossy(input.short_field()).into_owned();
                assert_eq!(whole.send_text(&text), bytewise.send_text(&text));
            }
            2 => {
                let data = input.field();
                assert_eq!(whole.send_binary(data), bytewise.send_binary(data));
            }
            3 => {
                let data = input.short_field();
                assert_eq!(whole.send_ping(data), bytewise.send_ping(data));
            }
            4 => {
                let data = input.short_field();
                assert_eq!(whole.send_pong(data), bytewise.send_pong(data));
            }
            5 => {
                let code = CloseCode::new(input.u16());
                let reason = String::from_utf8_lossy(input.short_field()).into_owned();
                let status = input.bool().then_some((code, reason.as_str()));
                assert_eq!(whole.close(status), bytewise.close(status));
            }
            _ => {
                let n = usize::from(input.u16());
                // Looking at the output again adds nothing.
                let before = whole.pending_transmit().to_vec();
                assert_eq!(whole.pending_transmit(), before);
                let out = whole.pending_transmit();
                let n = n.min(out.len());
                sent.add(&out[..n]);
                assert_eq!(&bytewise.pending_transmit()[..n], &out[..n]);
                whole.consume_transmit(n);
                bytewise.consume_transmit(n);
                shown.drain(..n);
            }
        }
        // Octets of the output never change once shown, and both
        // connections show the same.
        let out = whole.pending_transmit().to_vec();
        assert_eq!(bytewise.pending_transmit(), out);
        assert!(out.starts_with(&shown), "the output changed");
        shown = out;
        let (a, b) = (events(&mut whole), events(&mut bytewise));
        assert_eq!(a, b);
        for event in a {
            if let Event::Message(Message::Text(m)) = &event {
                assert!(m.len() <= config.max_message_size);
            }
            if let Event::Message(Message::Binary(m)) = &event {
                assert!(m.len() <= config.max_message_size);
            }
        }
    }
    let out = whole.pending_transmit().to_vec();
    assert_eq!(bytewise.pending_transmit(), out);
    sent.add(&out);
    sent.finish();
}

fn events(c: &mut Connection) -> Vec<Event> {
    core::iter::from_fn(|| c.poll_event()).collect()
}

/// What a connection sent, checked frame by frame.
struct Sent {
    role: Role,
    buf: Vec<u8>,
    closed: bool,
}

impl Sent {
    fn new(role: Role) -> Self {
        Self {
            role,
            buf: Vec::new(),
            closed: false,
        }
    }

    fn add(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        loop {
            let Some((header, len)) = FrameHeader::decode(&self.buf).expect("a valid header")
            else {
                return;
            };
            let Ok(payload_len) = usize::try_from(header.payload_len) else {
                panic!("an oversized frame");
            };
            if self.buf.len() < len + payload_len {
                return;
            }
            assert!(
                !self.closed || header.opcode == OpCode::PONG,
                "a frame other than a pong after the close frame"
            );
            assert_eq!(header.mask.is_some(), self.role == Role::Client);
            assert_eq!(header.rsv, 0);
            assert!(header.fin);
            assert!(!header.opcode.is_reserved() && header.opcode != OpCode::CONTINUATION);
            let mut payload = self.buf[len..len + payload_len].to_vec();
            if let Some(key) = header.mask {
                whitetext_ws::frame::apply_mask(&mut payload, key, 0);
            }
            if header.opcode.is_control() {
                assert!(payload.len() <= MAX_CONTROL_PAYLOAD);
            }
            if header.opcode == OpCode::CLOSE {
                ClosePayload::decode(&payload).expect("a valid close payload");
                self.closed = true;
            }
            if header.opcode == OpCode::TEXT {
                assert!(core::str::from_utf8(&payload).is_ok());
            }
            self.buf.drain(..len + payload_len);
        }
    }

    /// Checks that the output ended with a whole frame.
    fn finish(&self) {
        assert!(self.buf.is_empty(), "a partial frame in the output");
    }
}
