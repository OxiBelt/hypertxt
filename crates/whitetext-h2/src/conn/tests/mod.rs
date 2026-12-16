//! Tests of the connection state machine: a client and a server talking
//! to each other, and a scripted peer sending raw frames.

#[cfg(feature = "alt-svc")]
mod altsvc;
mod conformance;
mod exchange;
#[cfg(feature = "extended-connect")]
mod extended_connect;
#[cfg(feature = "origin-frame")]
mod origin;
#[cfg(feature = "priority")]
mod priority;
mod upgrade;
mod violations;

use whitetext_core::{
    Authority, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, Scheme,
};

use super::{Config, Connection, Event};
use crate::frame::{self, ErrorCode, Frame, StreamId};
use crate::hpack::{Encoder, FieldRef};

fn sid(n: u32) -> StreamId {
    StreamId::new(n).unwrap()
}

/// Moves pending bytes both ways until neither side has any.
fn pump(client: &mut Connection, server: &mut Connection) {
    fn transfer(from: &mut Connection, to: &mut Connection) -> bool {
        let bytes = from.pending_transmit().to_vec();
        from.consume_transmit(bytes.len());
        let _ = to.recv(&bytes);
        !bytes.is_empty()
    }
    while transfer(client, server) | transfer(server, client) {}
}

fn events(c: &mut Connection) -> Vec<Event> {
    core::iter::from_fn(|| c.poll_event()).collect()
}

/// A connected client and server with the given configurations, settings
/// exchanged and events drained.
fn connected(client: Config, server: Config) -> (Connection, Connection) {
    let mut c = Connection::client(client);
    let mut s = Connection::server(server);
    pump(&mut c, &mut s);
    assert_eq!(events(&mut c), [Event::SettingsChanged]);
    assert_eq!(events(&mut s), [Event::SettingsChanged]);
    (c, s)
}

fn get(path: &str) -> RequestHead {
    let mut head = RequestHead::new(
        Method::GET,
        PathAndQuery::from_bytes(path.as_bytes()).unwrap(),
    );
    head.scheme = Some(Scheme::HTTP);
    head.authority = Some(Authority::from_bytes(b"example.com").unwrap());
    head
}

fn field(headers: &mut HeaderMap, name: &str, value: &str) {
    headers.append(
        HeaderName::from_bytes(name.as_bytes()).unwrap(),
        HeaderValue::from_bytes(value.as_bytes()).unwrap(),
    );
}

/// The frames of a byte string, which must hold whole frames.
fn frames(bytes: &[u8]) -> Vec<Frame<'_>> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some((n, f)) = frame::decode_frame(rest, frame::MAX_MAX_FRAME_SIZE) {
        out.push(f.unwrap());
        rest = &rest[n..];
    }
    assert!(rest.is_empty(), "partial frame left");
    out
}

/// A scripted peer that writes raw frames to a connection under test and
/// reads what it answers.
struct Peer {
    conn: Connection,
    encoder: Encoder,
    out: Vec<u8>,
}

impl Peer {
    /// A server under test, after a client preface and empty SETTINGS.
    fn server(config: Config) -> Self {
        let mut p = Self {
            conn: Connection::server(config),
            encoder: Encoder::default(),
            out: frame::PREFACE.to_vec(),
        };
        frame::encode_settings(&mut p.out, &[]).unwrap();
        p.flush().unwrap();
        p.answer();
        events(&mut p.conn);
        p
    }

    /// A client under test, after its request on stream 1 and the server's
    /// empty SETTINGS.
    fn client(config: Config) -> Self {
        let mut p = Self {
            conn: Connection::client(config),
            encoder: Encoder::default(),
            out: Vec::new(),
        };
        p.conn.send_request(&get("/"), true).unwrap();
        frame::encode_settings(&mut p.out, &[]).unwrap();
        p.flush().unwrap();
        p.answer();
        events(&mut p.conn);
        p
    }

    /// Sends what was written and returns the connection's result.
    fn flush(&mut self) -> Result<(), super::ConnectionError> {
        let out = core::mem::take(&mut self.out);
        self.conn.recv(&out)
    }

    /// Takes what the connection under test sent.
    fn answer(&mut self) -> Vec<u8> {
        let bytes = self.conn.pending_transmit().to_vec();
        self.conn.consume_transmit(bytes.len());
        bytes
    }

    fn block(&mut self, fields: &[(&str, &str)]) -> Vec<u8> {
        let mut block = Vec::new();
        self.encoder.encode(
            fields
                .iter()
                .map(|(n, v)| FieldRef::new(n.as_bytes(), v.as_bytes())),
            &mut block,
        );
        block
    }

    fn headers(&mut self, id: u32, fields: &[(&str, &str)], end_stream: bool) {
        let block = self.block(fields);
        frame::encode_headers(&mut self.out, sid(id), &block, end_stream, 16_384).unwrap();
    }

    fn request(&mut self, id: u32, end_stream: bool) {
        self.headers(id, &REQUEST, end_stream);
    }

    fn data(&mut self, id: u32, data: &[u8], end_stream: bool) {
        frame::encode_data(&mut self.out, sid(id), data, end_stream).unwrap();
    }

    /// Flushes and expects `GOAWAY` with `code`.
    fn expect_goaway(&mut self, code: ErrorCode) {
        let err = self.flush().expect_err("connection error");
        assert_eq!(err.code, code, "{err}");
        let answer = self.answer();
        let goaway = frames(&answer).into_iter().find_map(|f| match f {
            Frame::GoAway(g) => Some(g.error_code),
            _ => None,
        });
        assert_eq!(goaway, Some(code));
    }

    /// Flushes and expects `RST_STREAM` with `code` on `id`, and no
    /// connection error.
    fn expect_reset(&mut self, id: u32, code: ErrorCode) {
        self.flush().expect("no connection error");
        let answer = self.answer();
        let reset = frames(&answer).into_iter().find_map(|f| match f {
            Frame::RstStream(r) if r.stream_id == sid(id) => Some(r.error_code),
            _ => None,
        });
        assert_eq!(reset, Some(code));
    }
}

const REQUEST: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "http"),
    (":authority", "example.com"),
    (":path", "/"),
];
