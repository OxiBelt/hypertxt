//! `h2_frame`: the HTTP/2 framing layer of `whitetext-h2`.
//!
//! Input: a byte choosing `SETTINGS_MAX_FRAME_SIZE`, then a stream of
//! frames.
//!
//! Frames are decoded one after another. A frame must take exactly its
//! header and payload, and no prefix of it may decode. A decoded frame that
//! an encoder can write (every type but `PRIORITY` and unknown types) is
//! encoded again and must decode to the same frame, without the padding
//! and priority fields the encoders do not write. The extension frames of
//! the enabled features (`ALTSVC`, `PRIORITY_UPDATE`), which decode as
//! unknown frames, must read their payload only on success and encode back
//! to the same frame.

use whitetext_h2::frame::{
    self, DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN, Frame, FrameError, FrameHeader,
    MAX_MAX_FRAME_SIZE,
};
use whitetext_h2::origin::OriginSet;

/// The `h2_frame` fuzz target.
pub fn h2_frame(data: &[u8]) {
    let Some((&selector, mut buf)) = data.split_first() else {
        return;
    };
    let max_frame_size = match selector % 4 {
        0 => DEFAULT_MAX_FRAME_SIZE,
        1 => MAX_MAX_FRAME_SIZE,
        2 => 0,
        _ => u32::from(selector) << 8,
    };
    while let Some((len, result)) = frame::decode_frame(buf, max_frame_size) {
        assert!(len >= FRAME_HEADER_LEN && len <= buf.len());
        let header = FrameHeader::parse(buf[..FRAME_HEADER_LEN].try_into().unwrap());
        match result {
            Ok(decoded) => {
                assert_eq!(len, FRAME_HEADER_LEN + header.length as usize);
                assert_eq!(decoded.stream_id(), header.stream_id);
                assert!(frame::decode_frame(&buf[..len - 1], max_frame_size).is_none());
                round_trip(&decoded, max_frame_size);
            }
            Err(FrameError::Connection { .. }) => return,
            Err(FrameError::Stream { stream_id, .. }) => {
                assert_eq!(stream_id, header.stream_id);
                assert!(!stream_id.is_zero());
            }
        }
        buf = &buf[len..];
    }
}

/// Encodes `decoded` again and checks that it decodes to the same frame.
fn round_trip(decoded: &Frame<'_>, max_frame_size: u32) {
    let mut out = Vec::new();
    let encoded = match *decoded {
        Frame::Data(f) => frame::encode_data(&mut out, f.stream_id, f.data, f.end_stream),
        Frame::Headers(f) if f.end_headers => frame::encode_headers(
            &mut out,
            f.stream_id,
            f.fragment,
            f.end_stream,
            max_frame_size,
        ),
        Frame::RstStream(f) => frame::encode_rst_stream(&mut out, f.stream_id, f.error_code),
        Frame::Settings(f) if f.is_ack() => {
            frame::encode_settings_ack(&mut out);
            Ok(())
        }
        Frame::Settings(f) => frame::encode_settings(&mut out, &f.iter().collect::<Vec<_>>()),
        Frame::PushPromise(f) if f.end_headers => frame::encode_push_promise(
            &mut out,
            f.stream_id,
            f.promised_stream_id,
            f.fragment,
            max_frame_size,
        ),
        Frame::Ping(f) => {
            frame::encode_ping(&mut out, f.payload, f.ack);
            Ok(())
        }
        Frame::GoAway(f) => {
            frame::encode_goaway(&mut out, f.last_stream_id, f.error_code, f.debug_data)
        }
        Frame::WindowUpdate(f) => frame::encode_window_update(&mut out, f.stream_id, f.increment),
        Frame::Continuation(f) => {
            frame::encode_continuation(&mut out, f.stream_id, f.fragment, f.end_headers)
        }
        Frame::Unknown(u) => {
            extension(&u);
            return;
        }
        // Without `END_HEADERS` the encoders would set it; the priority
        // type has no encoder.
        Frame::Headers(_) | Frame::PushPromise(_) | Frame::Priority(_) => {
            return;
        }
    };
    if encoded.is_err() {
        // Only a `PUSH_PROMISE` that a server could not send is refused.
        assert!(matches!(decoded, Frame::PushPromise(_)), "{encoded:?}");
        assert!(out.is_empty());
        return;
    }
    let (len, again) = frame::decode_frame(&out, max_frame_size).expect("a whole frame");
    assert_eq!(len, out.len(), "one frame for a block that fits");
    let again = again.expect("an encoded frame decodes");
    match (decoded, &again) {
        (Frame::Data(a), Frame::Data(b)) => {
            assert_eq!(
                (a.stream_id, a.data, a.end_stream),
                (b.stream_id, b.data, b.end_stream)
            );
            assert_eq!(b.flow_controlled_len as usize, b.data.len());
        }
        (Frame::Headers(a), Frame::Headers(b)) => {
            assert_eq!(
                (a.stream_id, a.fragment, a.end_stream, a.end_headers),
                (b.stream_id, b.fragment, b.end_stream, b.end_headers)
            );
            assert_eq!(b.priority, None);
        }
        (Frame::PushPromise(a), Frame::PushPromise(b)) => {
            assert_eq!(
                (a.stream_id, a.promised_stream_id, a.fragment, a.end_headers),
                (b.stream_id, b.promised_stream_id, b.fragment, b.end_headers)
            );
        }
        (a, b) => assert_eq!(a, b),
    }
}

/// Reads an extension frame and encodes it back.
fn extension(u: &frame::Unknown<'_>) {
    let mut out = Vec::new();
    if let Some(result) = frame::AltSvcFrame::decode(u) {
        let Ok(f) = result else {
            assert!(
                u.payload.len()
                    < 2 + usize::from(u16::from_be_bytes([
                        u.payload.first().copied().unwrap_or(0),
                        u.payload.get(1).copied().unwrap_or(0),
                    ]))
            );
            return;
        };
        assert_eq!(2 + f.origin.len() + f.field_value.len(), u.payload.len());
        frame::encode_altsvc(&mut out, u.header.stream_id, f.origin, f.field_value).unwrap();
    } else if let Some(result) = frame::OriginFrame::decode(u) {
        let Ok(f) = result else {
            return;
        };
        assert!(u.header.stream_id.is_zero());
        let entries: Vec<&[u8]> = f.entries().collect();
        let mut set = OriginSet::new("https://example.com").unwrap();
        assert_eq!(set.receive(&f), f.is_understood());
        assert!(set.origins().count() <= OriginSet::MAX_ORIGINS);
        assert!(set.origins().all(|o| o.len() <= OriginSet::MAX_ORIGIN_LEN));
        if !f.is_understood() {
            // Not checked, so its payload need not be entries.
            return;
        }
        let len: usize = entries.iter().map(|e| 2 + e.len()).sum();
        assert_eq!(len, u.payload.len());
        frame::encode_origin(&mut out, &entries).unwrap();
    } else if let Some(result) = frame::PriorityUpdate::decode(u) {
        let Ok(f) = result else {
            return;
        };
        assert!(u.header.stream_id.is_zero() && !f.prioritized_stream_id.is_zero());
        frame::encode_priority_update(&mut out, f.prioritized_stream_id, f.field_value).unwrap();
    } else {
        return;
    }
    let mut expected = u.header;
    expected.flags = 0;
    assert_eq!(&out[..FRAME_HEADER_LEN], &expected.encode());
    if u.header.frame_type == frame::FrameType::PRIORITY_UPDATE {
        // The reserved bit of the prioritized stream is not kept.
        assert_eq!(out[FRAME_HEADER_LEN] & 0x7f, u.payload[0] & 0x7f);
        assert_eq!(&out[FRAME_HEADER_LEN + 1..], &u.payload[1..]);
    } else {
        assert_eq!(&out[FRAME_HEADER_LEN..], u.payload);
    }
}
