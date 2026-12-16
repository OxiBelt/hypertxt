//! A scripted peer that breaks the protocol, and the error RFC 9113 calls
//! for in each case.

use super::*;
use whitetext_core::Method;

use crate::frame::{FrameHeader, FrameType, Setting, SettingId, flags};

#[test]
fn invalid_preface() {
    let mut s = Connection::server(Config::default());
    s.recv(b"PRI * HTTP/2").unwrap();
    let err = s.recv(b".1\r\n").unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
    // Every later call fails the same way.
    assert_eq!(s.recv(b"").unwrap_err(), err);
    let mut s = Connection::server(Config::default());
    assert!(s.recv(b"GET / HTTP/1.1\r\n").is_err());
}

#[test]
fn first_frame_must_be_settings() {
    let mut s = Connection::server(Config::default());
    let mut out = frame::PREFACE.to_vec();
    frame::encode_ping(&mut out, [0; 8], false);
    assert_eq!(s.recv(&out).unwrap_err().code, ErrorCode::PROTOCOL_ERROR);
    let mut c = Connection::client(Config::default());
    let mut out = Vec::new();
    frame::encode_settings_ack(&mut out);
    assert_eq!(c.recv(&out).unwrap_err().code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn byte_by_byte_input() {
    let mut p = Peer::server(Config::default());
    p.request(1, true);
    let bytes = core::mem::take(&mut p.out);
    for b in bytes {
        p.conn.recv(&[b]).unwrap();
    }
    let ev = events(&mut p.conn);
    assert!(matches!(ev.last(), Some(Event::Request { .. })), "{ev:?}");
}

#[test]
fn frames_on_idle_streams() {
    let mut p = Peer::server(Config::default());
    p.data(1, b"x", false);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    let mut p = Peer::server(Config::default());
    frame::encode_rst_stream(&mut p.out, sid(5), ErrorCode::CANCEL).unwrap();
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    let mut p = Peer::server(Config::default());
    frame::encode_window_update(&mut p.out, sid(3), 1).unwrap();
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    // A client stream id that goes backwards is unexpected (RFC 9113
    // §5.1.1).
    let mut p = Peer::server(Config::default());
    p.request(5, true);
    p.request(3, true);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    // An even stream from a client.
    let mut p = Peer::server(Config::default());
    p.request(2, true);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn malformed_requests_reset_the_stream() {
    let cases: &[&[(&str, &str)]] = &[
        // Uppercase name, pseudo-header after a regular field, unknown
        // pseudo-header, connection-specific fields, missing or repeated
        // pseudo-headers, empty path, whitespace around a value, te.
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("X-Up", "1"),
        ],
        &[
            (":method", "GET"),
            ("a", "1"),
            (":scheme", "http"),
            (":path", "/"),
        ],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":foo", "1"),
        ],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("connection", "close"),
        ],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("upgrade", "h2c"),
        ],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("te", "gzip"),
        ],
        &[(":method", "GET"), (":scheme", "http")],
        &[(":method", "GET"), (":path", "/")],
        &[(":scheme", "http"), (":path", "/")],
        &[
            (":method", "GET"),
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
        ],
        &[(":method", "GET"), (":scheme", "http"), (":path", "")],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("a", " x"),
        ],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":status", "200"),
        ],
        &[
            (":method", "CONNECT"),
            (":scheme", "http"),
            (":authority", "a:1"),
        ],
        &[(":method", "CONNECT")],
        &[(":method", "CONNECT"), (":authority", "example.com")],
        &[(":method", "GET"), (":scheme", "http"), (":path", "*")],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("host", "b"),
        ],
    ];
    for (i, case) in cases.iter().enumerate() {
        let mut p = Peer::server(Config::default());
        p.headers(1, case, true);
        p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
        assert!(events(&mut p.conn).is_empty(), "case {i}");
        // The connection goes on.
        p.request(3, true);
        p.flush().unwrap();
        assert!(
            matches!(events(&mut p.conn)[0], Event::Request { .. }),
            "case {i}"
        );
    }
    // te: trailers is allowed.
    let mut p = Peer::server(Config::default());
    let mut fields = REQUEST.to_vec();
    fields.push(("te", "trailers"));
    p.headers(1, &fields, true);
    p.flush().unwrap();
    assert!(matches!(events(&mut p.conn)[0], Event::Request { .. }));
}

#[test]
fn content_length_must_match() {
    let mut with_length = REQUEST.to_vec();
    with_length.push(("content-length", "3"));
    for (data, end, ok) in [
        (&b"abc"[..], true, true),
        (b"ab", true, false),
        (b"abcd", false, false),
    ] {
        let mut p = Peer::server(Config::default());
        p.headers(1, &with_length, false);
        p.data(1, data, end);
        if ok {
            p.flush().unwrap();
        } else {
            p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
        }
    }
    let mut p = Peer::server(Config::default());
    p.headers(1, &with_length, true);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    let mut conflicting = REQUEST.to_vec();
    conflicting.push(("content-length", "3, 4"));
    let mut p = Peer::server(Config::default());
    p.headers(1, &conflicting, false);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn frames_after_end_stream() {
    let mut p = Peer::server(Config::default());
    p.request(1, true);
    p.data(1, b"x", false);
    p.expect_reset(1, ErrorCode::STREAM_CLOSED);

    // Trailers must end the stream.
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    p.headers(1, &[("x", "1")], false);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    p.headers(1, &[(":path", "/")], true);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn field_block_continuation_rules() {
    // A block split over CONTINUATION frames is decoded once complete.
    let mut p = Peer::server(Config::default());
    let block = p.block(&REQUEST);
    let (a, b) = block.split_at(3);
    let header = FrameHeader {
        length: a.len() as u32,
        frame_type: FrameType::HEADERS,
        flags: flags::END_STREAM,
        stream_id: sid(1),
    };
    p.out.extend_from_slice(&header.encode());
    p.out.extend_from_slice(a);
    frame::encode_continuation(&mut p.out, sid(1), b"", false).unwrap();
    frame::encode_continuation(&mut p.out, sid(1), b, true).unwrap();
    p.flush().unwrap();
    assert!(matches!(
        events(&mut p.conn)[0],
        Event::Request {
            end_stream: true,
            ..
        }
    ));

    // Any other frame in between is a connection error.
    let mut p = Peer::server(Config::default());
    let header = FrameHeader {
        length: 1,
        frame_type: FrameType::HEADERS,
        flags: 0,
        stream_id: sid(1),
    };
    p.out.extend_from_slice(&header.encode());
    p.out.push(0x82);
    frame::encode_ping(&mut p.out, [0; 8], false);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    // CONTINUATION without a block, or on another stream.
    let mut p = Peer::server(Config::default());
    frame::encode_continuation(&mut p.out, sid(1), b"", true).unwrap();
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn continuation_flood() {
    // An endless block, in small frames, ends the connection.
    let config = Config {
        max_field_block_size: 1_000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    let header = FrameHeader {
        length: 100,
        frame_type: FrameType::HEADERS,
        flags: 0,
        stream_id: sid(1),
    };
    p.out.extend_from_slice(&header.encode());
    p.out.extend_from_slice(&[0x40; 100]);
    for _ in 0..10 {
        frame::encode_continuation(&mut p.out, sid(1), &[0; 100], false).unwrap();
    }
    p.expect_goaway(ErrorCode::ENHANCE_YOUR_CALM);

    // Empty CONTINUATION frames.
    let mut p = Peer::server(Config::default());
    p.out.extend_from_slice(
        &FrameHeader {
            length: 0,
            frame_type: FrameType::HEADERS,
            flags: 0,
            stream_id: sid(1),
        }
        .encode(),
    );
    for _ in 0..200 {
        frame::encode_continuation(&mut p.out, sid(1), b"", false).unwrap();
    }
    p.expect_goaway(ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn hpack_errors_end_the_connection() {
    let mut p = Peer::server(Config::default());
    // Index 70 does not exist.
    frame::encode_headers(&mut p.out, sid(1), &[0xc6], true, 16_384).unwrap();
    p.expect_goaway(ErrorCode::COMPRESSION_ERROR);
}

#[test]
fn oversized_field_section_gets_431() {
    let config = Config {
        max_header_list_size: 200,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    let big = "v".repeat(300);
    let mut fields = REQUEST.to_vec();
    fields.push(("x-big", &big));
    p.headers(1, &fields, true);
    p.flush().unwrap();
    let answer = p.answer();
    let f = frames(&answer);
    assert!(matches!(f[0], Frame::Headers(h) if h.end_stream && h.stream_id == sid(1)));
    assert!(events(&mut p.conn).is_empty());
    // The HPACK context survived: the next request decodes.
    p.request(3, true);
    p.flush().unwrap();
    assert!(matches!(events(&mut p.conn)[0], Event::Request { .. }));
}

#[test]
fn flow_control_violations() {
    // More than the stream window (65,535).
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    for _ in 0..4 {
        p.data(1, &[0; 16_384], false);
    }
    p.expect_reset(1, ErrorCode::FLOW_CONTROL_ERROR);

    // More than the connection window.
    let config = Config {
        initial_window_size: 1 << 20,
        connection_window_size: 65_535,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    p.request(1, false);
    p.request(3, false);
    for id in [1, 3, 1, 3] {
        p.data(id, &[0; 16_384], false);
    }
    p.expect_goaway(ErrorCode::FLOW_CONTROL_ERROR);

    // Window increments past 2^31 - 1.
    let mut p = Peer::server(Config::default());
    frame::encode_window_update(&mut p.out, StreamId::ZERO, frame::MAX_WINDOW_SIZE).unwrap();
    p.expect_goaway(ErrorCode::FLOW_CONTROL_ERROR);
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    frame::encode_window_update(&mut p.out, sid(1), frame::MAX_WINDOW_SIZE).unwrap();
    p.expect_reset(1, ErrorCode::FLOW_CONTROL_ERROR);
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    let big = Setting::new(SettingId::INITIAL_WINDOW_SIZE, frame::MAX_WINDOW_SIZE);
    frame::encode_window_update(&mut p.out, sid(1), 10).unwrap();
    frame::encode_settings(&mut p.out, &[big]).unwrap();
    p.expect_goaway(ErrorCode::FLOW_CONTROL_ERROR);
}

#[test]
fn concurrency_limit_refuses_streams() {
    let config = Config {
        max_concurrent_streams: 2,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    for id in [1, 3, 5] {
        p.request(id, false);
    }
    p.expect_reset(5, ErrorCode::REFUSED_STREAM);
    assert_eq!(events(&mut p.conn).len(), 2);
}

#[test]
fn rapid_reset_is_stopped() {
    let mut p = Peer::server(Config::default());
    let mut id = 1;
    for _ in 0..100 {
        p.request(id, false);
        frame::encode_rst_stream(&mut p.out, sid(id), ErrorCode::CANCEL).unwrap();
        id += 2;
    }
    p.flush().unwrap();
    // The cancelled requests never reach the application.
    assert!(
        events(&mut p.conn)
            .iter()
            .all(|e| matches!(e, Event::Reset { remote: true, .. }))
    );
    p.answer();
    p.request(id, false);
    frame::encode_rst_stream(&mut p.out, sid(id), ErrorCode::CANCEL).unwrap();
    p.expect_goaway(ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn made_you_reset_is_stopped() {
    // Streams that the peer makes this endpoint reset (here with a
    // `WINDOW_UPDATE` of 0) count like its own cancellations
    // (CVE-2025-8671).
    let zero_window_update = |p: &mut Peer, id: u32| {
        let header = FrameHeader {
            length: 4,
            frame_type: FrameType::WINDOW_UPDATE,
            flags: 0,
            stream_id: sid(id),
        };
        p.out.extend_from_slice(&header.encode());
        p.out.extend_from_slice(&[0, 0, 0, 0]);
    };
    let mut p = Peer::server(Config::default());
    let mut id = 1;
    for _ in 0..100 {
        p.request(id, false);
        zero_window_update(&mut p, id);
        id += 2;
    }
    p.flush().unwrap();
    p.answer();
    p.request(id, false);
    zero_window_update(&mut p, id);
    p.expect_goaway(ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn errors_on_answered_streams_are_not_cancellations() {
    let mut p = Peer::server(Config::default());
    let mut id = 1;
    for _ in 0..300 {
        p.request(id, false);
        p.flush().unwrap();
        p.conn
            .send_response(
                sid(id),
                &whitetext_core::ResponseHead::new(whitetext_core::StatusCode::OK),
                true,
            )
            .unwrap();
        let header = FrameHeader {
            length: 4,
            frame_type: FrameType::WINDOW_UPDATE,
            flags: 0,
            stream_id: sid(id),
        };
        p.out.extend_from_slice(&header.encode());
        p.out.extend_from_slice(&[0, 0, 0, 0]);
        p.flush().unwrap();
        p.answer();
        id += 2;
    }
}

#[test]
fn completed_streams_earn_cancellations() {
    let mut p = Peer::server(Config::default());
    let mut id = 1;
    for _ in 0..150 {
        p.request(id, true);
        p.flush().unwrap();
        p.conn
            .send_response(
                sid(id),
                &whitetext_core::ResponseHead::new(whitetext_core::StatusCode::OK),
                true,
            )
            .unwrap();
        p.request(id + 2, false);
        frame::encode_rst_stream(&mut p.out, sid(id + 2), ErrorCode::CANCEL).unwrap();
        p.flush().unwrap();
        p.answer();
        id += 4;
    }
}

#[test]
fn ping_and_settings_floods() {
    let config = Config {
        max_control_backlog: 1_000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    for _ in 0..100 {
        frame::encode_ping(&mut p.out, [1; 8], false);
    }
    p.expect_goaway(ErrorCode::ENHANCE_YOUR_CALM);

    // Reading the answers keeps the connection alive.
    let config = Config {
        max_control_backlog: 1_000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    for _ in 0..1_000 {
        frame::encode_ping(&mut p.out, [1; 8], false);
        frame::encode_settings(&mut p.out, &[]).unwrap();
        p.flush().unwrap();
        p.answer();
    }
}

#[test]
fn empty_data_flood() {
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    for _ in 0..101 {
        p.data(1, b"", false);
    }
    p.expect_goaway(ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn push_is_refused_by_clients() {
    let mut p = Peer::client(Config::default());
    let block = p.block(&REQUEST);
    let mut out = Vec::new();
    frame::encode_push_promise(&mut out, sid(1), sid(2), &block, 16_384).unwrap();
    p.out = out;
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    let mut p = Peer::client(Config::default());
    frame::encode_settings(&mut p.out, &[Setting::new(SettingId::ENABLE_PUSH, 1)]).unwrap();
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    // A server receiving PUSH_PROMISE.
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    let block = p.block(&REQUEST);
    frame::encode_push_promise(&mut p.out, sid(1), sid(2), &block, 16_384).unwrap();
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn malformed_responses() {
    let cases: &[(&[(&str, &str)], bool)] = &[
        (&[(":status", "20")], true),
        (&[(":status", "101")], true),
        (&[(":status", "100")], true),
        (&[(":status", "200"), (":path", "/")], true),
        (&[("x", "1")], true),
    ];
    for (fields, end) in cases {
        let mut p = Peer::client(Config::default());
        p.headers(1, fields, *end);
        p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    }
    // DATA before the response head.
    let mut p = Peer::client(Config::default());
    p.data(1, b"x", true);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    // A server opening a stream.
    let mut p = Peer::client(Config::default());
    p.headers(2, &[(":status", "200")], true);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn late_frames_on_reset_streams_are_ignored() {
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    p.flush().unwrap();
    p.conn.reset_stream(sid(1), ErrorCode::CANCEL).unwrap();
    p.answer();
    p.data(1, b"late", true);
    p.headers(1, &[("x", "1")], true);
    frame::encode_window_update(&mut p.out, sid(1), 5).unwrap();
    p.flush().unwrap();
    let answer = p.answer();
    // Only a connection window update for the discarded data, if any.
    assert!(
        frames(&answer)
            .iter()
            .all(|f| matches!(f, Frame::WindowUpdate(w) if w.stream_id.is_zero()))
    );
}

#[test]
fn frames_after_the_peer_reset_are_errors() {
    // RFC 9113 §5.1: after receiving RST_STREAM, anything but PRIORITY
    // is a STREAM_CLOSED error.
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    frame::encode_rst_stream(&mut p.out, sid(1), ErrorCode::CANCEL).unwrap();
    p.flush().unwrap();
    frame::encode_window_update(&mut p.out, sid(1), 5).unwrap();
    p.data(1, b"late", true);
    p.expect_reset(1, ErrorCode::STREAM_CLOSED);
    p.headers(1, &[("x", "1")], true);
    p.expect_goaway(ErrorCode::STREAM_CLOSED);
}

#[test]
fn frames_after_end_stream_both_ways_are_errors() {
    let mut p = Peer::server(Config::default());
    p.request(1, true);
    p.flush().unwrap();
    let ok = whitetext_core::ResponseHead::new(whitetext_core::StatusCode::OK);
    p.conn.send_response(sid(1), &ok, true).unwrap();
    p.answer();
    // Allowed for a while after END_STREAM.
    frame::encode_window_update(&mut p.out, sid(1), 5).unwrap();
    frame::encode_rst_stream(&mut p.out, sid(1), ErrorCode::NO_ERROR).unwrap();
    p.flush().unwrap();
    assert!(p.answer().is_empty());
    p.data(1, b"late", true);
    p.expect_reset(1, ErrorCode::STREAM_CLOSED);
    p.request(1, true);
    p.expect_goaway(ErrorCode::STREAM_CLOSED);
}

#[test]
fn invalid_frames_on_idle_streams() {
    // A PRIORITY frame that depends on its own idle stream resets it.
    let mut p = Peer::server(Config::default());
    let header = FrameHeader {
        length: 5,
        frame_type: FrameType::PRIORITY,
        flags: 0,
        stream_id: sid(3),
    };
    p.out.extend_from_slice(&header.encode());
    p.out.extend_from_slice(&[0, 0, 0, 3, 16]);
    p.expect_reset(3, ErrorCode::PROTOCOL_ERROR);
    // A WINDOW_UPDATE of 0 on an idle stream is a connection error.
    let header = FrameHeader {
        length: 4,
        frame_type: FrameType::WINDOW_UPDATE,
        flags: 0,
        stream_id: sid(5),
    };
    p.out.extend_from_slice(&header.encode());
    p.out.extend_from_slice(&[0, 0, 0, 0]);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn self_dependency_resets_the_stream() {
    let mut p = Peer::server(Config::default());
    let block = p.block(&REQUEST);
    let mut payload = vec![0, 0, 0, 1, 16];
    payload.extend_from_slice(&block);
    let header = FrameHeader {
        length: payload.len() as u32,
        frame_type: FrameType::HEADERS,
        flags: flags::PRIORITY | flags::END_HEADERS | flags::END_STREAM,
        stream_id: sid(1),
    };
    p.out.extend_from_slice(&header.encode());
    p.out.extend_from_slice(&payload);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn random_input_never_panics() {
    let mut state: u64 = 0x1234_5678_9abc_def1;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2_000 {
        let mut p = Peer::server(Config::default());
        for _ in 0..20 {
            let r = next();
            let id = (r % 7) as u32;
            match r >> 60 {
                0..=3 => p.request(id | 1, r & 1 == 0),
                4..=6 => p.data(id.max(1), &vec![0; (r >> 8) as usize % 100], r & 2 == 0),
                7 => {
                    let _ = frame::encode_rst_stream(
                        &mut p.out,
                        sid(id.max(1)),
                        ErrorCode(r as u32 % 16),
                    );
                }
                8 => {
                    let _ = frame::encode_window_update(
                        &mut p.out,
                        sid(id),
                        (r >> 8) as u32 % 100_000 + 1,
                    );
                }
                9 => frame::encode_ping(&mut p.out, [0; 8], r & 1 == 0),
                10 => {
                    let len = (r >> 8) as usize % 30;
                    let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                    let _ = frame::encode_headers(
                        &mut p.out,
                        sid(id.max(1)),
                        &bytes,
                        r & 1 == 0,
                        16_384,
                    );
                }
                _ => {
                    let len = (r >> 8) as usize % 40;
                    p.out.extend((0..len).map(|_| next() as u8));
                }
            }
            if p.flush().is_err() {
                break;
            }
            for e in events(&mut p.conn) {
                if let Event::Data {
                    stream_id, data, ..
                } = e
                {
                    p.conn.release_capacity(stream_id, data.len());
                }
            }
            p.answer();
        }
    }
}

#[test]
fn frames_in_flight_after_goaway_are_ignored() {
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    p.flush().unwrap();
    events(&mut p.conn);
    p.conn.go_away().unwrap();
    p.answer();
    // Sent before the peer saw GOAWAY: a new stream with a body, a reset,
    // a window update.
    p.request(3, false);
    p.data(3, &[0; 1000], false);
    frame::encode_window_update(&mut p.out, sid(3), 10).unwrap();
    frame::encode_rst_stream(&mut p.out, sid(3), ErrorCode::CANCEL).unwrap();
    p.data(1, b"body", true);
    p.flush().unwrap();
    let ev = events(&mut p.conn);
    assert!(
        ev.iter().all(|e| !matches!(e, Event::Request { .. })),
        "{ev:?}"
    );
    assert!(matches!(
        ev.last(),
        Some(Event::Data {
            end_stream: true,
            ..
        })
    ));
    // Stream 1 still completes.
    let ok = whitetext_core::ResponseHead::new(whitetext_core::StatusCode::OK);
    p.conn.send_response(sid(1), &ok, true).unwrap();
    p.conn.release_capacity(sid(1), 4);
    assert!(p.conn.is_closed());
}

#[test]
fn complete_response_survives_a_reset() {
    let mut p = Peer::client(Config::default());
    p.headers(1, &[(":status", "413")], false);
    p.data(1, b"too big", true);
    frame::encode_rst_stream(&mut p.out, sid(1), ErrorCode::NO_ERROR).unwrap();
    p.flush().unwrap();
    let ev = events(&mut p.conn);
    assert!(matches!(&ev[0], Event::Response { head, .. } if head.status.as_u16() == 413));
    assert!(matches!(&ev[1], Event::Data { data, end_stream: true, .. } if data == b"too big"));
    assert!(matches!(
        ev[2],
        Event::Reset {
            error_code: ErrorCode::NO_ERROR,
            remote: true,
            ..
        }
    ));
}

#[test]
fn incomplete_response_is_dropped_on_reset() {
    let mut p = Peer::client(Config::default());
    p.headers(1, &[(":status", "200")], false);
    p.data(1, b"partial", false);
    frame::encode_rst_stream(&mut p.out, sid(1), ErrorCode::INTERNAL_ERROR).unwrap();
    p.flush().unwrap();
    let ev = events(&mut p.conn);
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert!(matches!(
        ev[0],
        Event::Reset {
            error_code: ErrorCode::INTERNAL_ERROR,
            ..
        }
    ));
}

#[test]
fn oversized_requests_count_as_control_answers() {
    let config = Config {
        max_header_list_size: 100,
        max_control_backlog: 2_000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    let big = "v".repeat(200);
    let mut fields = REQUEST.to_vec();
    fields.push(("x-big", &big));
    let mut id = 1;
    let mut result = Ok(());
    for _ in 0..1_000 {
        p.headers(id, &fields, true);
        id += 2;
        result = p.flush();
        if result.is_err() {
            break;
        }
    }
    assert_eq!(result.unwrap_err().code, ErrorCode::ENHANCE_YOUR_CALM);
    // Refused streams earn no cancellation budget.
    assert_eq!(p.conn.completed_streams, 0);
}

#[test]
fn no_content_responses_have_no_data() {
    for status in ["204", "304"] {
        let mut p = Peer::client(Config::default());
        p.headers(1, &[(":status", status)], false);
        p.data(1, b"smuggled", true);
        p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    }
    // A response to HEAD.
    let mut p = Peer::client(Config::default());
    let mut head = get("/");
    head.method = Method::HEAD;
    p.conn.send_request(&head, true).unwrap();
    p.answer();
    p.headers(3, &[(":status", "200"), ("content-length", "8")], false);
    p.data(3, b"smuggled", true);
    p.expect_reset(3, ErrorCode::PROTOCOL_ERROR);
    // An empty DATA frame that ends it is fine, whatever content-length
    // says.
    for status in ["204", "304"] {
        let mut p = Peer::client(Config::default());
        p.headers(1, &[(":status", status), ("content-length", "5")], false);
        p.data(1, b"", true);
        p.flush().unwrap();
        let ev = events(&mut p.conn);
        assert!(
            matches!(
                ev.last(),
                Some(Event::Data {
                    end_stream: true,
                    ..
                })
            ),
            "{ev:?}"
        );
    }
    let mut p = Peer::client(Config::default());
    p.conn.send_request(&head, true).unwrap();
    p.answer();
    p.headers(3, &[(":status", "200"), ("content-length", "8")], false);
    p.data(3, b"", true);
    p.flush().unwrap();
    assert!(
        events(&mut p.conn)
            .iter()
            .all(|e| !matches!(e, Event::Reset { .. }))
    );
}

#[test]
fn no_reset_event_for_requests_never_taken() {
    let mut with_length = REQUEST.to_vec();
    with_length.push(("content-length", "3"));
    let mut p = Peer::server(Config::default());
    p.headers(1, &with_length, false);
    p.data(1, b"abcd", true);
    p.expect_reset(1, ErrorCode::PROTOCOL_ERROR);
    assert!(events(&mut p.conn).is_empty());
    // Once taken, the application hears of the reset.
    p.headers(3, &with_length, false);
    p.flush().unwrap();
    assert!(matches!(events(&mut p.conn)[0], Event::Request { .. }));
    p.data(3, b"abcd", true);
    p.expect_reset(3, ErrorCode::PROTOCOL_ERROR);
    assert!(matches!(
        events(&mut p.conn)[..],
        [Event::Reset { remote: false, .. }]
    ));
}

#[test]
fn control_backlog_counts_only_unsent_answers() {
    let config = Config {
        max_control_backlog: 1_000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    // The application always leaves one octet unsent.
    for _ in 0..1_000 {
        frame::encode_ping(&mut p.out, [1; 8], false);
        p.flush().unwrap();
        let n = p.conn.pending_transmit().len();
        p.conn.consume_transmit(n - 1);
    }
}

#[test]
fn padding_is_announced() {
    let config = Config {
        initial_window_size: 1_000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    let mut ack = Vec::new();
    frame::encode_settings_ack(&mut ack);
    p.out.extend_from_slice(&ack);
    p.request(1, false);
    p.flush().unwrap();
    p.answer();
    // 600 octets of padding only, in three frames.
    for _ in 0..3 {
        let header = FrameHeader {
            length: 200,
            frame_type: FrameType::DATA,
            flags: flags::PADDED,
            stream_id: sid(1),
        };
        p.out.extend_from_slice(&header.encode());
        p.out.push(199);
        p.out.extend_from_slice(&[0; 199]);
    }
    p.flush().unwrap();
    let answer = p.answer();
    assert!(
        frames(&answer)
            .iter()
            .any(|f| matches!(f, Frame::WindowUpdate(w) if w.stream_id == sid(1)))
    );
}

#[test]
fn larger_settings_apply_before_the_acknowledgement() {
    let config = Config {
        initial_window_size: 200_000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    p.request(1, false);
    // 100,000 octets before acknowledging our settings: within the new
    // window, beyond the old one.
    for _ in 0..6 {
        p.data(1, &[0; 16_384], false);
    }
    p.flush().unwrap();
}
