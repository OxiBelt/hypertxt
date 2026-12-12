use alloc::vec::Vec;

use super::*;

fn header(opcode: OpCode, payload_len: u64, mask: Option<[u8; 4]>) -> FrameHeader {
    FrameHeader {
        fin: true,
        rsv: 0,
        opcode,
        mask,
        payload_len,
    }
}

#[test]
fn rfc_examples() {
    // §5.7: a single-frame unmasked text message, "Hello".
    let bytes = [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
    let (h, n) = FrameHeader::decode(&bytes).unwrap().unwrap();
    assert_eq!((h, n), (header(OpCode::TEXT, 5, None), 2));
    // The same, masked.
    let mut bytes = [
        0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
    ];
    let (h, n) = FrameHeader::decode(&bytes).unwrap().unwrap();
    assert_eq!(h, header(OpCode::TEXT, 5, Some([0x37, 0xfa, 0x21, 0x3d])));
    apply_mask(&mut bytes[n..], h.mask.unwrap(), 0);
    assert_eq!(&bytes[n..], b"Hello");
    // A fragmented message: "Hel" then "lo".
    let (h, _) = FrameHeader::decode(&[0x01, 0x03]).unwrap().unwrap();
    assert!(!h.fin && h.opcode == OpCode::TEXT);
    let (h, _) = FrameHeader::decode(&[0x80, 0x02]).unwrap().unwrap();
    assert!(h.fin && h.opcode == OpCode::CONTINUATION);
    // 256 bytes and 64 KiB of binary data in a single unmasked frame.
    let (h, n) = FrameHeader::decode(&[0x82, 0x7e, 0x01, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!((h, n), (header(OpCode::BINARY, 256, None), 4));
    let bytes = [0x82, 0x7f, 0, 0, 0, 0, 0, 1, 0, 0];
    let (h, n) = FrameHeader::decode(&bytes).unwrap().unwrap();
    assert_eq!((h, n), (header(OpCode::BINARY, 65_536, None), 10));
}

#[test]
fn round_trips_in_the_fewest_octets() {
    for len in [0, 1, 125, 126, 127, 0xffff, 0x1_0000, u64::MAX >> 1] {
        for mask in [None, Some([1, 2, 3, 4])] {
            for (fin, rsv, opcode) in [
                (true, 0, OpCode::BINARY),
                (false, 5, OpCode::new(0xb).unwrap()),
            ] {
                let h = FrameHeader {
                    fin,
                    rsv,
                    opcode,
                    mask,
                    payload_len: len,
                };
                let mut out = Vec::new();
                h.encode(&mut out).unwrap();
                assert_eq!(out.len(), h.encoded_len());
                // Every prefix is incomplete.
                for end in 0..out.len() {
                    assert_eq!(FrameHeader::decode(&out[..end]), Ok(None));
                }
                out.push(0xff);
                assert_eq!(FrameHeader::decode(&out), Ok(Some((h, out.len() - 1))));
            }
        }
    }
    let too_long = header(OpCode::BINARY, 1 << 63, None);
    assert_eq!(too_long.encode(&mut Vec::new()), Err(InvalidHeader));
    let mut rsv = header(OpCode::BINARY, 0, None);
    rsv.rsv = 8;
    assert_eq!(rsv.encode(&mut Vec::new()), Err(InvalidHeader));
}

#[test]
fn lengths() {
    // The most significant bit of a 64-bit length must be 0.
    let bytes = [0x82, 0x7f, 0x80, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(FrameHeader::decode(&bytes), Err(InvalidHeader));
    // A length in more octets than needed is read.
    let (h, _) = FrameHeader::decode(&[0x82, 0x7e, 0, 5]).unwrap().unwrap();
    assert_eq!(h.payload_len, 5);
}

#[test]
fn opcodes() {
    let reserved: Vec<u8> = (0..16)
        .filter(|&v| OpCode::new(v).unwrap().is_reserved())
        .collect();
    assert_eq!(reserved, [3, 4, 5, 6, 7, 0xb, 0xc, 0xd, 0xe, 0xf]);
    let control: Vec<u8> = (0..16)
        .filter(|&v| OpCode::new(v).unwrap().is_control())
        .collect();
    assert_eq!(control, [8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf]);
    assert_eq!(OpCode::new(0xa), Some(OpCode::PONG));
    assert_eq!(OpCode::new(0x1a), None);
    assert_eq!(alloc::format!("{:?}", OpCode::PING), "PING");
    assert_eq!(
        alloc::format!("{:?}", OpCode::new(3).unwrap()),
        "OpCode(0x3)"
    );
}

#[test]
fn masking_in_pieces() {
    let key = [0xa1, 0xb2, 0xc3, 0xd4];
    let data: Vec<u8> = (0..=40).collect();
    let mut whole = data.clone();
    apply_mask(&mut whole, key, 0);
    for split in 0..data.len() {
        let mut pieces = data.clone();
        let (x, y) = pieces.split_at_mut(split);
        apply_mask(x, key, 0);
        apply_mask(y, key, split as u64);
        assert_eq!(pieces, whole);
    }
    apply_mask(&mut whole, key, 0);
    assert_eq!(whole, data);
}

#[test]
fn close_payloads() {
    assert_eq!(ClosePayload::decode(b""), Ok(ClosePayload::Empty));
    assert_eq!(
        ClosePayload::decode(b"\x03\xe8bye"),
        Ok(ClosePayload::Status(CloseCode::NORMAL, "bye"))
    );
    assert_eq!(
        ClosePayload::decode(b"\x0f\xa0"),
        Ok(ClosePayload::Status(CloseCode::new(4000), ""))
    );
    assert_eq!(
        ClosePayload::decode(b"\x03"),
        Err(CloseCode::PROTOCOL_ERROR)
    );
    for code in [1000u16, 1003, 1007, 1011, 1012, 1013, 1014, 3000, 4999] {
        let payload = code.to_be_bytes();
        assert_eq!(
            ClosePayload::decode(&payload),
            Ok(ClosePayload::Status(CloseCode::new(code), "")),
            "{code}"
        );
    }
    for code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65_535] {
        let payload = code.to_be_bytes();
        assert_eq!(
            ClosePayload::decode(&payload),
            Err(CloseCode::PROTOCOL_ERROR),
            "{code}"
        );
    }
    assert_eq!(
        ClosePayload::decode(b"\x03\xe8\xff"),
        Err(CloseCode::INVALID_DATA)
    );

    let mut out = Vec::new();
    ClosePayload::Status(CloseCode::GOING_AWAY, "later")
        .encode(&mut out)
        .unwrap();
    assert_eq!(out, b"\x03\xe9later");
    out.clear();
    ClosePayload::Empty.encode(&mut out).unwrap();
    assert!(out.is_empty());
    let long = "x".repeat(124);
    for (payload, ok) in [
        (ClosePayload::Status(CloseCode::NORMAL, &long[..123]), true),
        (ClosePayload::Status(CloseCode::NORMAL, &long), false),
        (ClosePayload::Status(CloseCode::NO_STATUS, ""), false),
    ] {
        assert_eq!(payload.encode(&mut out).is_ok(), ok);
    }
}
