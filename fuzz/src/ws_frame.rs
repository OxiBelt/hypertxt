//! `ws_frame`: the WebSocket framing of `whitetext-ws` (RFC 6455 §5.2).
//!
//! Input: frames, back to back, each a header and as much payload as the
//! input holds.
//!
//! A header that decodes takes exactly the octets it reports, no prefix of
//! it decodes, and written again (in the fewest octets) it decodes to the
//! same header. Masking a payload whole and in two pieces gives the same
//! octets, and masking twice restores them. A close payload that reads
//! writes back to the same octets.

use whitetext_ws::frame::{ClosePayload, FrameHeader, MAX_CONTROL_PAYLOAD, OpCode, apply_mask};

/// The `ws_frame` fuzz target.
pub fn ws_frame(data: &[u8]) {
    let mut rest = data;
    while !rest.is_empty() {
        let (header, len) = match FrameHeader::decode(rest) {
            Ok(Some(found)) => found,
            Ok(None) | Err(_) => return,
        };
        assert!((2..=14).contains(&len) && len <= rest.len());
        for end in 0..len {
            assert_eq!(FrameHeader::decode(&rest[..end]), Ok(None));
        }
        assert_eq!(FrameHeader::decode(&rest[..len]), Ok(Some((header, len))));
        let mut out = Vec::new();
        header.encode(&mut out).unwrap();
        assert_eq!(out.len(), header.encoded_len());
        assert!(out.len() <= len);
        assert_eq!(FrameHeader::decode(&out), Ok(Some((header, out.len()))));

        rest = &rest[len..];
        let take = usize::try_from(header.payload_len)
            .unwrap_or(usize::MAX)
            .min(rest.len());
        let (payload, next) = rest.split_at(take);
        rest = next;
        if let Some(key) = header.mask {
            check_mask(payload, key);
        }
        if header.opcode == OpCode::CLOSE && payload.len() <= MAX_CONTROL_PAYLOAD {
            check_close(payload);
        }
    }
}

fn check_mask(payload: &[u8], key: [u8; 4]) {
    let mut whole = payload.to_vec();
    apply_mask(&mut whole, key, 0);
    let split = usize::from(key[0]) % (payload.len() + 1);
    let mut pieces = payload.to_vec();
    let (x, y) = pieces.split_at_mut(split);
    apply_mask(x, key, 0);
    apply_mask(y, key, split as u64);
    assert_eq!(pieces, whole);
    apply_mask(&mut whole, key, 0);
    assert_eq!(whole, payload);
}

fn check_close(payload: &[u8]) {
    let Ok(close) = ClosePayload::decode(payload) else {
        return;
    };
    if let ClosePayload::Status(code, _) = close {
        assert!(code.is_sendable());
    }
    let mut out = Vec::new();
    close.encode(&mut out).unwrap();
    assert_eq!(out, payload);
}
