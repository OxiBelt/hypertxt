//! `connect_ip_packets`: the capsules and packet checks of IP proxying
//! (RFC 9484 §4.7, §4.8, §7.2).
//!
//! The input is a program: a selector byte, then a capsule value or an IP
//! packet. Address and route capsules that decode encode back to the same
//! capsule. A packet that parses keeps its addresses, protocol and hop
//! limit through `decrement_hop_limit`, except the hop limit, which drops
//! by one when above one; an IPv4 header checksum that was valid stays
//! valid.

use whitetext_core::capsule::Capsule;
use whitetext_core::connect_ip::{
    ADDRESS_ASSIGN, ADDRESS_REQUEST, IpCapsule, ROUTE_ADVERTISEMENT, decrement_hop_limit,
    parse_packet,
};

use crate::input::Input;

/// The `connect_ip_packets` fuzz target.
pub fn connect_ip_packets(data: &[u8]) {
    let mut input = Input::new(data);
    let selector = input.byte();
    let rest = input.rest();
    match selector % 4 {
        0 => capsule(ADDRESS_ASSIGN, rest),
        1 => capsule(ADDRESS_REQUEST, rest),
        2 => capsule(ROUTE_ADVERTISEMENT, rest),
        _ => packet(rest),
    }
}

fn capsule(capsule_type: u64, value: &[u8]) {
    let capsule = Capsule::new(capsule_type, value.to_vec());
    let Ok(decoded) = IpCapsule::decode(&capsule) else {
        return;
    };
    let decoded = decoded.unwrap();
    let encoded = decoded.to_capsule().unwrap();
    assert_eq!(encoded.capsule_type, capsule_type);
    // Request IDs may be encoded longer than needed: compare what the
    // bytes mean.
    assert_eq!(IpCapsule::decode(&encoded), Ok(Some(decoded)));
}

fn packet(packet: &[u8]) {
    let Ok(info) = parse_packet(packet) else {
        let mut copy = packet.to_vec();
        assert!(decrement_hop_limit(&mut copy).is_err());
        assert_eq!(copy, packet);
        return;
    };
    let checksum_valid = info.source.is_ipv4() && ipv4_checksum_valid(packet);
    let mut copy = packet.to_vec();
    let sent = decrement_hop_limit(&mut copy).unwrap();
    assert_eq!(sent, info.hop_limit > 1);
    let after = parse_packet(&copy).unwrap();
    assert_eq!(after.source, info.source);
    assert_eq!(after.destination, info.destination);
    assert_eq!(after.protocol, info.protocol);
    if sent {
        assert_eq!(after.hop_limit, info.hop_limit - 1);
    } else {
        assert_eq!(copy, packet);
    }
    if checksum_valid {
        assert!(ipv4_checksum_valid(&copy));
    }
}

/// Whether the IPv4 header checksum of `packet` verifies (RFC 791, RFC
/// 1071): its words sum to all ones in ones' complement.
fn ipv4_checksum_valid(packet: &[u8]) -> bool {
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let mut sum: u32 = packet[..header_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u32::from(u16::from_be_bytes(*w)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}
