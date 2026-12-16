//! Extensible priorities (RFC 9218): the setting, `PRIORITY_UPDATE` and
//! the priority of each stream.

use whitetext_core::priority::Priority;
use whitetext_core::{ResponseHead, StatusCode};

use super::*;
use crate::conn::SendError;
use crate::frame::{FrameHeader, FrameType, Setting, SettingId};

fn p(u: u8, i: bool) -> Priority {
    Priority::new(u, i).unwrap()
}

/// Writes a `PRIORITY_UPDATE` frame on `stream` for `prioritized`.
fn raw_update(out: &mut Vec<u8>, stream: u32, prioritized: u32, value: &[u8]) {
    let header = FrameHeader {
        length: u32::try_from(value.len() + 4).unwrap(),
        frame_type: FrameType::PRIORITY_UPDATE,
        flags: 0,
        stream_id: sid(stream),
    };
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&prioritized.to_be_bytes());
    out.extend_from_slice(value);
}

#[test]
fn both_ends_say_they_ignore_rfc7540_priorities() {
    let (c, s) = connected(Config::default(), Config::default());
    assert!(c.peer_ignores_rfc7540_priorities());
    assert!(s.peer_ignores_rfc7540_priorities());
    let p = Peer::server(Config::default());
    // The scripted client sent empty settings: the setting counts as 0.
    assert!(!p.conn.peer_ignores_rfc7540_priorities());
}

#[test]
fn the_priority_field_then_updates() {
    let (mut c, mut s) = connected(Config::default(), Config::default());
    let mut req = get("/");
    field(&mut req.headers, "priority", "u=5, i");
    let id = c.send_request(&req, true).unwrap();
    let plain = c.send_request(&get("/plain"), true).unwrap();
    pump(&mut c, &mut s);
    events(&mut s);
    assert_eq!(s.stream_priority(id), Some(p(5, true)));
    assert_eq!(s.stream_priority(plain), Some(Priority::DEFAULT));
    assert_eq!(c.stream_priority(id), None);

    c.send_priority_update(id, p(0, false)).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        events(&mut s),
        [Event::PriorityUpdate {
            stream_id: id,
            priority: p(0, false),
        }]
    );
    assert_eq!(s.stream_priority(id), Some(p(0, false)));

    // Once the response is sent, updates are ignored.
    s.send_response(id, &ResponseHead::new(StatusCode::OK), true)
        .unwrap();
    pump(&mut c, &mut s);
    events(&mut c);
    assert_eq!(s.stream_priority(id), None);
    assert_eq!(
        c.send_priority_update(id, p(1, false)),
        Err(SendError::InvalidStream)
    );
    assert_eq!(
        s.send_priority_update(plain, p(1, false)),
        Err(SendError::WrongRole)
    );
}

#[test]
fn an_update_before_its_request_wins_over_the_field() {
    let mut p = Peer::server(Config::default());
    raw_update(&mut p.out, 0, 1, b"u=1");
    p.headers(
        1,
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "example.com"),
            (":path", "/"),
            ("priority", "u=6"),
        ],
        true,
    );
    p.flush().unwrap();
    let ev = events(&mut p.conn);
    assert!(matches!(ev[0], Event::Request { .. }), "{ev:?}");
    assert_eq!(
        ev[1],
        Event::PriorityUpdate {
            stream_id: sid(1),
            priority: Priority::new(1, false).unwrap(),
        }
    );
    assert_eq!(p.conn.stream_priority(sid(1)), Priority::new(1, false));
}

#[test]
fn buffered_updates_are_bounded_by_the_stream_limit() {
    let config = Config {
        max_concurrent_streams: 2,
        ..Config::default()
    };
    let mut p = Peer::server(config.clone());
    raw_update(&mut p.out, 0, 3, b"u=1");
    // Stream 5 opens: stream 3 can no longer open, so its update goes.
    p.request(5, false);
    raw_update(&mut p.out, 0, 7, b"u=1");
    p.flush().unwrap();
    raw_update(&mut p.out, 0, 9, b"u=1");
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    // The latest update of a stream replaces the earlier one.
    let mut p = Peer::server(config);
    for _ in 0..5 {
        raw_update(&mut p.out, 0, 1, b"i");
    }
    p.flush().unwrap();
}

#[test]
fn invalid_updates_end_the_connection() {
    for (stream, prioritized) in [(1, 1), (0, 0), (0, 2)] {
        let mut p = Peer::server(Config::default());
        raw_update(&mut p.out, stream, prioritized, b"u=1");
        p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
    }
    // A server must not send it (§7.1).
    let mut p = Peer::client(Config::default());
    raw_update(&mut p.out, 0, 1, b"u=1");
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn unparsable_values_and_closed_streams_are_ignored() {
    let mut p = Peer::server(Config::default());
    p.request(1, true);
    p.flush().unwrap();
    events(&mut p.conn);
    raw_update(&mut p.out, 0, 1, b"u=(");
    p.flush().unwrap();
    assert!(events(&mut p.conn).is_empty());
    assert_eq!(p.conn.stream_priority(sid(1)), Some(Priority::DEFAULT));
    // Unknown parameters and bad values are defaults.
    raw_update(&mut p.out, 0, 1, b"u=9, x=1");
    p.flush().unwrap();
    assert!(
        matches!(&events(&mut p.conn)[..], [Event::PriorityUpdate { priority, .. }]
        if *priority == Priority::DEFAULT)
    );
    p.conn
        .send_response(sid(1), &ResponseHead::new(StatusCode::OK), true)
        .unwrap();
    raw_update(&mut p.out, 0, 1, b"u=0");
    p.request(3, true);
    p.flush().unwrap();
    // Stream 1 is closed: only the request on 3 is reported.
    assert!(matches!(&events(&mut p.conn)[..], [Event::Request { .. }]));
}

#[test]
fn the_setting_cannot_change() {
    let no = |v| Setting::new(SettingId::NO_RFC7540_PRIORITIES, v);
    // Absent from the first SETTINGS, then 1.
    let mut p = Peer::client(Config::default());
    frame::encode_settings(&mut p.out, &[no(1)]).unwrap();
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
    // 1, 1 again, then 0.
    let mut c = Connection::client(Config::default());
    let mut out = Vec::new();
    frame::encode_settings(&mut out, &[no(1)]).unwrap();
    frame::encode_settings(&mut out, &[no(1)]).unwrap();
    c.recv(&out).unwrap();
    assert!(c.peer_ignores_rfc7540_priorities());
    out.clear();
    frame::encode_settings(&mut out, &[no(0)]).unwrap();
    assert!(c.recv(&out).is_err());
}

#[test]
fn a_flood_of_updates_queues_one_event_per_stream() {
    let mut p = Peer::server(Config::default());
    p.request(1, false);
    p.flush().unwrap();
    events(&mut p.conn);
    for i in 0..10_000u32 {
        let value = format!("u={}", i % 8);
        raw_update(&mut p.out, 0, 1, value.as_bytes());
    }
    p.flush().unwrap();
    // The one event reports the latest priority: 9,999 % 8 = 7.
    assert_eq!(
        events(&mut p.conn),
        [Event::PriorityUpdate {
            stream_id: sid(1),
            priority: Priority::new(7, false).unwrap(),
        }]
    );
    raw_update(&mut p.out, 0, 1, b"u=2");
    p.flush().unwrap();
    assert_eq!(events(&mut p.conn).len(), 1);
}

#[test]
fn updates_for_streams_not_open_are_kept_up_to_a_bound() {
    let config = Config {
        max_concurrent_streams: 1000,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    for id in (1..=401).step_by(2) {
        raw_update(&mut p.out, 0, id, b"u=0");
    }
    p.flush().unwrap();
    // Stream 255 is the 128th: kept. Stream 257 is beyond the bound.
    p.request(255, true);
    p.flush().unwrap();
    assert_eq!(p.conn.stream_priority(sid(255)), Priority::new(0, false));
    p.request(257, true);
    p.flush().unwrap();
    assert_eq!(p.conn.stream_priority(sid(257)), Some(Priority::DEFAULT));
}

#[test]
fn the_stream_limit_holds_beyond_the_local_bound() {
    let config = Config {
        max_concurrent_streams: 200,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    for id in (1001..=1255).step_by(2) {
        raw_update(&mut p.out, 0, id, b"u=0");
    }
    for id in (1..=143).step_by(2) {
        p.request(id, false);
    }
    p.flush().unwrap();
    // 128 buffered and 72 open: one more stream is over the limit, even
    // though its update would not be kept.
    raw_update(&mut p.out, 0, 1301, b"u=0");
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn an_update_queued_for_a_finished_stream_is_dropped() {
    let mut p = Peer::server(Config::default());
    p.request(1, true);
    p.flush().unwrap();
    events(&mut p.conn);
    raw_update(&mut p.out, 0, 1, b"u=1");
    raw_update(&mut p.out, 0, 1, b"u=6");
    p.flush().unwrap();
    p.conn
        .send_response(sid(1), &ResponseHead::new(StatusCode::OK), true)
        .unwrap();
    assert!(events(&mut p.conn).is_empty());
}

#[test]
fn updates_beyond_the_local_bound_still_count() {
    let config = Config {
        max_concurrent_streams: 200,
        ..Config::default()
    };
    let mut p = Peer::server(config);
    for id in (1..=399).step_by(2) {
        raw_update(&mut p.out, 0, id, b"u=0");
    }
    // 200 streams prioritized while idle: at the limit.
    p.flush().unwrap();
    raw_update(&mut p.out, 0, 401, b"u=0");
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}
