use super::*;

fn raw(len: u32, ty: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = FrameHeader {
        length: len,
        frame_type: FrameType(ty),
        flags,
        stream_id: StreamId::from_masked(id),
    }
    .encode()
    .to_vec();
    // Keep the reserved bit as given, to test that it is ignored.
    v[5..9].copy_from_slice(&id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn decode(buf: &[u8]) -> Result<Frame<'_>, FrameError> {
    let (len, frame) = decode_frame(buf, DEFAULT_MAX_FRAME_SIZE).expect("complete frame");
    assert_eq!(len, buf.len());
    frame
}

fn conn_code(buf: &[u8]) -> ErrorCode {
    match decode(buf) {
        Err(FrameError::Connection { code, .. }) => code,
        other => panic!("expected a connection error, got {other:?}"),
    }
}

fn stream_code(buf: &[u8]) -> (StreamId, ErrorCode) {
    match decode(buf) {
        Err(FrameError::Stream {
            stream_id, code, ..
        }) => (stream_id, code),
        other => panic!("expected a stream error, got {other:?}"),
    }
}

fn sid(n: u32) -> StreamId {
    StreamId::new(n).expect("31-bit id")
}

#[test]
fn stream_id_ranges() {
    assert_eq!(StreamId::new(0x8000_0000), None);
    assert_eq!(StreamId::from_masked(0x8000_0003), sid(3));
    assert!(sid(1).is_client_initiated());
    assert!(sid(2).is_server_initiated());
    assert!(!StreamId::ZERO.is_server_initiated());
    assert!(!StreamId::ZERO.is_client_initiated());
}

#[test]
fn header_round_trip() {
    let h = FrameHeader {
        length: 0x00ab_cdef,
        frame_type: FrameType::HEADERS,
        flags: 0x25,
        stream_id: sid(0x7fff_fffe),
    };
    assert_eq!(FrameHeader::parse(&h.encode()), h);
}

#[test]
fn incomplete_input() {
    let frame = raw(8, 6, 0, 0, &[0; 8]);
    for cut in 0..frame.len() {
        assert!(decode_frame(&frame[..cut], DEFAULT_MAX_FRAME_SIZE).is_none());
    }
}

#[test]
fn oversized_frame_is_rejected_from_its_header() {
    let header = raw(DEFAULT_MAX_FRAME_SIZE + 1, 0, 0, 1, &[]);
    let (len, res) = decode_frame(&header, DEFAULT_MAX_FRAME_SIZE).expect("header");
    assert_eq!(len, FRAME_HEADER_LEN);
    assert_eq!(res.unwrap_err().code(), ErrorCode::FRAME_SIZE_ERROR);
    let header = raw(20_000, 0, 0, 1, &[0; 20_000]);
    assert!(matches!(decode_frame(&header, 20_000), Some((_, Ok(_)))));
}

#[test]
fn data_round_trip_and_padding() {
    let mut out = Vec::new();
    encode_data(&mut out, sid(1), b"hello", true).unwrap();
    assert_eq!(
        decode(&out).unwrap(),
        Frame::Data(Data {
            stream_id: sid(1),
            data: b"hello",
            end_stream: true,
            flow_controlled_len: 5,
        })
    );
    // Pad Length 2, "ab", two octets of padding.
    let padded = raw(5, 0, flags::PADDED, 3, &[2, b'a', b'b', 0, 0]);
    match decode(&padded).unwrap() {
        Frame::Data(d) => {
            assert_eq!(d.data, b"ab");
            assert!(!d.end_stream);
            assert_eq!(d.flow_controlled_len, 5);
        }
        other => panic!("{other:?}"),
    }
    // Padding that fills the payload exactly leaves empty data.
    let full = raw(3, 0, flags::PADDED, 3, &[2, 0, 0]);
    assert!(matches!(decode(&full), Ok(Frame::Data(d)) if d.data.is_empty()));
    // Padding longer than the rest, or no Pad Length at all.
    let bad = raw(3, 0, flags::PADDED, 3, &[3, 0, 0]);
    assert_eq!(conn_code(&bad), ErrorCode::PROTOCOL_ERROR);
    let empty = raw(0, 0, flags::PADDED, 3, &[]);
    assert_eq!(conn_code(&empty), ErrorCode::FRAME_SIZE_ERROR);
    assert_eq!(conn_code(&raw(0, 0, 0, 0, &[])), ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn headers_with_priority_and_padding() {
    let payload = [1, 0x80, 0, 0, 5, 15, 0x82, 0];
    let f = raw(
        8,
        1,
        flags::PADDED | flags::PRIORITY | flags::END_HEADERS,
        7,
        &payload,
    );
    match decode(&f).unwrap() {
        Frame::Headers(h) => {
            assert_eq!(h.stream_id, sid(7));
            assert_eq!(
                h.priority,
                Some(Priority {
                    exclusive: true,
                    dependency: sid(5),
                    weight: 15,
                })
            );
            assert_eq!(h.fragment, &[0x82]);
            assert!(h.end_headers);
            assert!(!h.end_stream);
        }
        other => panic!("{other:?}"),
    }
    // Too short for the priority fields.
    let short = raw(3, 1, flags::PRIORITY, 7, &[0, 0, 0]);
    assert_eq!(conn_code(&short), ErrorCode::FRAME_SIZE_ERROR);
    assert_eq!(conn_code(&raw(0, 1, 0, 0, &[])), ErrorCode::PROTOCOL_ERROR);
    // A self-dependency is left to the connection layer.
    let own = raw(5, 1, flags::PRIORITY, 7, &[0, 0, 0, 7, 0]);
    assert!(matches!(decode(&own), Ok(Frame::Headers(_))));
}

#[test]
fn headers_split_into_continuations() {
    let block: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
    let mut out = Vec::new();
    encode_headers(&mut out, sid(1), &block, true, 0).unwrap();
    let mut rest = &out[..];
    let mut joined = Vec::new();
    let mut count = 0;
    while let Some((len, frame)) = decode_frame(rest, DEFAULT_MAX_FRAME_SIZE) {
        match frame.unwrap() {
            Frame::Headers(h) => {
                assert_eq!(count, 0);
                assert!(h.end_stream);
                assert!(!h.end_headers);
                joined.extend_from_slice(h.fragment);
            }
            Frame::Continuation(c) => {
                assert_eq!(c.end_headers, len < FRAME_HEADER_LEN + 16_384);
                joined.extend_from_slice(c.fragment);
            }
            other => panic!("{other:?}"),
        }
        count += 1;
        rest = &rest[len..];
    }
    assert!(rest.is_empty());
    assert_eq!(count, 3);
    assert_eq!(joined, block);

    let mut out = Vec::new();
    encode_headers(&mut out, sid(3), b"", false, 16_384).unwrap();
    assert!(matches!(
        decode(&out),
        Ok(Frame::Headers(h)) if h.end_headers && !h.end_stream && h.fragment.is_empty()
    ));
}

#[test]
fn push_promise_round_trip() {
    let mut out = Vec::new();
    encode_push_promise(&mut out, sid(1), sid(2), b"\x82", 16_384).unwrap();
    assert_eq!(
        decode(&out).unwrap(),
        Frame::PushPromise(PushPromise {
            stream_id: sid(1),
            promised_stream_id: sid(2),
            fragment: b"\x82",
            end_headers: true,
        })
    );
    let block = vec![0u8; 16_384];
    let mut out = Vec::new();
    encode_push_promise(&mut out, sid(1), sid(2), &block, 16_384).unwrap();
    let (len, first) = decode_frame(&out, 16_384).unwrap();
    assert!(matches!(first, Ok(Frame::PushPromise(p)) if !p.end_headers));
    assert!(matches!(decode(&out[len..]), Ok(Frame::Continuation(c)) if c.end_headers));
    assert_eq!(
        conn_code(&raw(3, 5, 0, 1, &[0, 0, 0])),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        conn_code(&raw(4, 5, 0, 0, &[0; 4])),
        ErrorCode::PROTOCOL_ERROR
    );
}

#[test]
fn priority_frame() {
    let ok = raw(5, 2, 0, 3, &[0, 0, 0, 1, 255]);
    assert!(matches!(decode(&ok), Ok(Frame::Priority(p)) if p.priority.weight == 255));
    assert_eq!(
        stream_code(&raw(4, 2, 0, 3, &[0; 4])),
        (sid(3), ErrorCode::FRAME_SIZE_ERROR)
    );
    let own = raw(5, 2, 0, 3, &[0, 0, 0, 3, 0]);
    assert_eq!(stream_code(&own), (sid(3), ErrorCode::PROTOCOL_ERROR));
    assert_eq!(
        conn_code(&raw(5, 2, 0, 0, &[0; 5])),
        ErrorCode::PROTOCOL_ERROR
    );
}

#[test]
fn rst_stream() {
    let mut out = Vec::new();
    encode_rst_stream(&mut out, sid(5), ErrorCode::CANCEL).unwrap();
    assert_eq!(
        decode(&out).unwrap(),
        Frame::RstStream(RstStream {
            stream_id: sid(5),
            error_code: ErrorCode::CANCEL,
        })
    );
    assert_eq!(
        conn_code(&raw(3, 3, 0, 5, &[0; 3])),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        conn_code(&raw(4, 3, 0, 0, &[0; 4])),
        ErrorCode::PROTOCOL_ERROR
    );
}

#[test]
fn settings() {
    let params = [
        Setting::new(SettingId::HEADER_TABLE_SIZE, 0),
        Setting::new(SettingId::ENABLE_PUSH, 0),
        Setting::new(SettingId(0xabcd), 0xffff_ffff),
        Setting::new(SettingId::MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE),
    ];
    let mut out = Vec::new();
    encode_settings(&mut out, &params).unwrap();
    match decode(&out).unwrap() {
        Frame::Settings(s) => {
            assert!(!s.is_ack());
            assert_eq!(s.iter().collect::<Vec<_>>(), params);
            assert_eq!(s.iter().len(), 4);
        }
        other => panic!("{other:?}"),
    }
    let mut ack = Vec::new();
    encode_settings_ack(&mut ack);
    assert!(matches!(decode(&ack), Ok(Frame::Settings(s)) if s.is_ack() && s.iter().len() == 0));

    let bad = |id: SettingId, value: u32| {
        let mut out = Vec::new();
        assert_eq!(
            encode_settings(&mut out, &[Setting::new(id, value)]),
            Err(EncodeError::InvalidSetting(id))
        );
        assert!(out.is_empty());
        conn_code(&raw(6, 4, 0, 0, &Setting::new(id, value).encode()))
    };
    assert_eq!(bad(SettingId::ENABLE_PUSH, 2), ErrorCode::PROTOCOL_ERROR);
    assert_eq!(
        bad(SettingId::ENABLE_CONNECT_PROTOCOL, 2),
        ErrorCode::PROTOCOL_ERROR
    );
    assert_eq!(
        bad(SettingId::NO_RFC7540_PRIORITIES, 7),
        ErrorCode::PROTOCOL_ERROR
    );
    assert_eq!(
        bad(SettingId::INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE + 1),
        ErrorCode::FLOW_CONTROL_ERROR
    );
    assert_eq!(
        bad(SettingId::MAX_FRAME_SIZE, 16_383),
        ErrorCode::PROTOCOL_ERROR
    );
    assert_eq!(
        bad(SettingId::MAX_FRAME_SIZE, 1 << 24),
        ErrorCode::PROTOCOL_ERROR
    );
    assert_eq!(
        conn_code(&raw(5, 4, 0, 0, &[0; 5])),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        conn_code(&raw(6, 4, flags::ACK, 0, &[0, 3, 0, 0, 0, 1])),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(conn_code(&raw(0, 4, 0, 1, &[])), ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn ping() {
    let mut out = Vec::new();
    encode_ping(&mut out, *b"12345678", true);
    assert_eq!(
        decode(&out).unwrap(),
        Frame::Ping(Ping {
            ack: true,
            payload: *b"12345678",
        })
    );
    assert_eq!(
        conn_code(&raw(7, 6, 0, 0, &[0; 7])),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        conn_code(&raw(8, 6, 0, 1, &[0; 8])),
        ErrorCode::PROTOCOL_ERROR
    );
}

#[test]
fn goaway() {
    let mut out = Vec::new();
    encode_goaway(&mut out, sid(9), ErrorCode::ENHANCE_YOUR_CALM, b"slow down").unwrap();
    assert_eq!(
        decode(&out).unwrap(),
        Frame::GoAway(GoAway {
            last_stream_id: sid(9),
            error_code: ErrorCode::ENHANCE_YOUR_CALM,
            debug_data: b"slow down",
        })
    );
    // The reserved bit of the last stream identifier is ignored.
    let reserved = raw(8, 7, 0, 0, &[0x80, 0, 0, 1, 0, 0, 0, 0]);
    assert!(matches!(decode(&reserved), Ok(Frame::GoAway(g)) if g.last_stream_id == sid(1)));
    assert_eq!(
        conn_code(&raw(7, 7, 0, 0, &[0; 7])),
        ErrorCode::FRAME_SIZE_ERROR
    );
    assert_eq!(
        conn_code(&raw(8, 7, 0, 1, &[0; 8])),
        ErrorCode::PROTOCOL_ERROR
    );
}

#[test]
fn window_update() {
    let mut out = Vec::new();
    encode_window_update(&mut out, StreamId::ZERO, MAX_WINDOW_SIZE).unwrap();
    assert_eq!(
        decode(&out).unwrap(),
        Frame::WindowUpdate(WindowUpdate {
            stream_id: StreamId::ZERO,
            increment: MAX_WINDOW_SIZE,
        })
    );
    // The reserved bit is ignored, so this is an increment of 0.
    let zero_conn = raw(4, 8, 0, 0, &[0x80, 0, 0, 0]);
    assert_eq!(conn_code(&zero_conn), ErrorCode::PROTOCOL_ERROR);
    let zero_stream = raw(4, 8, 0, 3, &[0, 0, 0, 0]);
    assert_eq!(
        stream_code(&zero_stream),
        (sid(3), ErrorCode::PROTOCOL_ERROR)
    );
    assert_eq!(
        conn_code(&raw(5, 8, 0, 3, &[0; 5])),
        ErrorCode::FRAME_SIZE_ERROR
    );
}

#[test]
fn continuation_and_unknown() {
    let mut out = Vec::new();
    encode_continuation(&mut out, sid(1), b"abc", true).unwrap();
    assert_eq!(
        decode(&out).unwrap(),
        Frame::Continuation(Continuation {
            stream_id: sid(1),
            fragment: b"abc",
            end_headers: true,
        })
    );
    assert_eq!(conn_code(&raw(0, 9, 0, 0, &[])), ErrorCode::PROTOCOL_ERROR);
    let unknown = raw(2, 0xfa, 0xff, 0x8000_0001, b"xy");
    match decode(&unknown).unwrap() {
        Frame::Unknown(u) => {
            assert_eq!(u.header.frame_type, FrameType(0xfa));
            assert_eq!(u.header.stream_id, sid(1));
            assert_eq!(u.payload, b"xy");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn reserved_stream_bit_is_ignored() {
    let f = raw(1, 0, flags::END_STREAM, 0x8000_0001, b"x");
    assert!(matches!(decode(&f), Ok(Frame::Data(d)) if d.stream_id == sid(1)));
}

#[test]
fn names() {
    assert_eq!(format!("{:?}", FrameType::GOAWAY), "GOAWAY");
    assert_eq!(format!("{:?}", FrameType(0x42)), "FrameType(0x42)");
    assert_eq!(
        ErrorCode::HTTP_1_1_REQUIRED.to_string(),
        "HTTP_1_1_REQUIRED"
    );
    assert_eq!(format!("{:?}", ErrorCode(0x99)), "ErrorCode(0x99)");
    assert_eq!(
        format!("{:?}", SettingId::MAX_HEADER_LIST_SIZE),
        "MAX_HEADER_LIST_SIZE"
    );
    let e = FrameError::Stream {
        stream_id: sid(3),
        code: ErrorCode::CANCEL,
        reason: "x",
    };
    assert_eq!(e.to_string(), "HTTP/2 stream 3 error CANCEL: x");
}

#[test]
fn payload_limits() {
    let mut out = Vec::new();
    let big = vec![0u8; MAX_MAX_FRAME_SIZE as usize + 1];
    assert_eq!(
        encode_data(&mut out, sid(1), &big, false),
        Err(EncodeError::PayloadTooLarge)
    );
    assert_eq!(
        encode_goaway(&mut out, sid(1), ErrorCode::NO_ERROR, &big),
        Err(EncodeError::PayloadTooLarge)
    );
    assert!(out.is_empty());
}

#[test]
fn encoders_refuse_invalid_frames() {
    let mut out = Vec::new();
    let z = StreamId::ZERO;
    assert_eq!(
        encode_data(&mut out, z, b"", true),
        Err(EncodeError::StreamZero)
    );
    assert_eq!(
        encode_headers(&mut out, z, b"", true, 0),
        Err(EncodeError::StreamZero)
    );
    assert_eq!(
        encode_continuation(&mut out, z, b"", true),
        Err(EncodeError::StreamZero)
    );
    assert_eq!(
        encode_rst_stream(&mut out, z, ErrorCode::CANCEL),
        Err(EncodeError::StreamZero)
    );
    assert_eq!(
        encode_push_promise(&mut out, z, sid(2), b"", 0),
        Err(EncodeError::StreamZero)
    );
    assert_eq!(
        encode_push_promise(&mut out, sid(2), sid(4), b"", 0),
        Err(EncodeError::InvalidAssociatedStream)
    );
    for promised in [0, 3] {
        assert_eq!(
            encode_push_promise(&mut out, sid(1), sid(promised), b"", 0),
            Err(EncodeError::InvalidPromisedStream)
        );
    }
    for inc in [0, MAX_WINDOW_SIZE + 1] {
        assert_eq!(
            encode_window_update(&mut out, sid(1), inc),
            Err(EncodeError::InvalidIncrement)
        );
    }
    let many = vec![Setting::new(SettingId(0xff), 0); 2_796_203];
    assert_eq!(
        encode_settings(&mut out, &many),
        Err(EncodeError::PayloadTooLarge)
    );
    assert!(out.is_empty());
}

#[test]
fn padding_overlapping_mandatory_fields() {
    // PADDED and PRIORITY with padding that eats the priority fields.
    let f = raw(
        6,
        1,
        flags::PADDED | flags::PRIORITY,
        1,
        &[5, 0, 0, 0, 0, 0],
    );
    assert_eq!(conn_code(&f), ErrorCode::FRAME_SIZE_ERROR);
    let f = raw(
        6,
        1,
        flags::PADDED | flags::PRIORITY,
        1,
        &[6, 0, 0, 0, 0, 0],
    );
    assert_eq!(conn_code(&f), ErrorCode::PROTOCOL_ERROR);
    let f = raw(1, 1, flags::PADDED | flags::PRIORITY, 1, &[0]);
    assert_eq!(conn_code(&f), ErrorCode::FRAME_SIZE_ERROR);
    // Exactly the priority fields after the padding is removed.
    let f = raw(
        7,
        1,
        flags::PADDED | flags::PRIORITY,
        1,
        &[1, 0, 0, 0, 3, 9, 0],
    );
    assert!(matches!(decode(&f), Ok(Frame::Headers(h)) if h.fragment.is_empty()));
    // PUSH_PROMISE whose padding overlaps the promised stream.
    let f = raw(5, 5, flags::PADDED, 1, &[2, 0, 0, 0, 2]);
    assert_eq!(conn_code(&f), ErrorCode::FRAME_SIZE_ERROR);
    let f = raw(6, 5, flags::PADDED, 1, &[1, 0, 0, 0, 2, 0]);
    assert!(matches!(decode(&f), Ok(Frame::PushPromise(p)) if p.promised_stream_id == sid(2)));
}

#[test]
fn maximum_frame_size_bounds() {
    let exact = raw(16_384, 0, 0, 1, &[0; 16_384]);
    assert!(matches!(decode_frame(&exact, 16_384), Some((_, Ok(_)))));
    // Values below the protocol minimum are raised to it.
    assert!(matches!(decode_frame(&exact, 0), Some((_, Ok(_)))));
    let over = raw(16_385, 0, 0, 1, &[]);
    assert!(matches!(decode_frame(&over, 1), Some((9, Err(_)))));
}

#[test]
fn field_block_split_boundaries() {
    for (max, len) in [
        (16_384, 32_768),
        (16_384, 16_385),
        (16_384, 16_384),
        (20_000, 1),
    ] {
        let block = vec![7u8; len];
        let mut out = Vec::new();
        encode_headers(&mut out, sid(1), &block, false, max).unwrap();
        let mut rest = &out[..];
        let mut joined = Vec::new();
        let mut frames = 0;
        while let Some((n, frame)) = decode_frame(rest, max) {
            let (fragment, end) = match frame.unwrap() {
                Frame::Headers(h) => (h.fragment, h.end_headers),
                Frame::Continuation(c) => (c.fragment, c.end_headers),
                other => panic!("{other:?}"),
            };
            assert!(!fragment.is_empty() || len == 0);
            rest = &rest[n..];
            assert_eq!(end, rest.is_empty());
            joined.extend_from_slice(fragment);
            frames += 1;
        }
        assert_eq!(joined, block);
        assert_eq!(frames, len.div_ceil(max as usize));
    }
}

/// Decodes many pseudo-random frames, which must never panic and must
/// consume between a header and the whole buffer.
#[test]
fn random_frames_do_not_panic() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..200_000 {
        let r = next();
        let len = (r % 24) as u32;
        let ty = ((r >> 8) % 12) as u8;
        let fl = (r >> 16) as u8;
        let id = ((r >> 24) as u32 % 8) | ((r >> 32) as u32 & 0x8000_0000);
        let payload: Vec<u8> = (0..len + (r >> 40) as u32 % 3)
            .map(|_| next() as u8)
            .collect();
        let mut buf = raw(len, ty, fl, id, &payload);
        buf.truncate(buf.len() - (r >> 44) as usize % 2);
        if let Some((n, _)) = decode_frame(&buf, DEFAULT_MAX_FRAME_SIZE) {
            assert!((FRAME_HEADER_LEN..=buf.len()).contains(&n));
        }
    }
}
