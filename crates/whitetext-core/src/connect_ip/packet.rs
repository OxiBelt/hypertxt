//! The headers of the IP packets that a tunnel carries (§4.8, §7.2).

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What a proxy or client checks of an IP packet: its addresses, its
/// outermost upper-layer protocol and its hop limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PacketInfo {
    /// The source address.
    pub source: IpAddr,
    /// The destination address.
    pub destination: IpAddr,
    /// The outermost protocol number that is not an IPv6 extension header
    /// (§4.8): the IPv4 Protocol field, or the IPv6 Next Header after the
    /// chain of extension headers. ESP and No Next Header end the chain.
    pub protocol: u8,
    /// The IPv4 TTL or the IPv6 Hop Limit.
    pub hop_limit: u8,
}

/// Reads the header of an IPv4 or IPv6 packet (§6: a full packet, from
/// the version field on). The IPv4 header checksum is not verified, since
/// the next hop does that.
pub fn parse_packet(packet: &[u8]) -> Result<PacketInfo, InvalidPacket> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => parse_v4(packet),
        Some(6) => parse_v6(packet),
        _ => Err(InvalidPacket("not IPv4 or IPv6")),
    }
}

fn parse_v4(packet: &[u8]) -> Result<PacketInfo, InvalidPacket> {
    let header: &[u8; 20] = packet
        .first_chunk()
        .ok_or(InvalidPacket("truncated IPv4 header"))?;
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    // A datagram holds exactly one packet (§6).
    if header_len < 20 || total_len < header_len || total_len != packet.len() {
        return Err(InvalidPacket("invalid IPv4 lengths"));
    }
    Ok(PacketInfo {
        source: IpAddr::V4(Ipv4Addr::new(
            header[12], header[13], header[14], header[15],
        )),
        destination: IpAddr::V4(Ipv4Addr::new(
            header[16], header[17], header[18], header[19],
        )),
        protocol: header[9],
        hop_limit: header[8],
    })
}

fn parse_v6(packet: &[u8]) -> Result<PacketInfo, InvalidPacket> {
    let header: &[u8; 40] = packet
        .first_chunk()
        .ok_or(InvalidPacket("truncated IPv6 header"))?;
    let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    // A datagram holds exactly one packet (§6); a jumbogram, with a
    // Payload Length of 0, is longer than any datagram can be.
    if 40 + payload_len != packet.len() {
        return Err(InvalidPacket("invalid IPv6 payload length"));
    }
    let mut source = [0; 16];
    source.copy_from_slice(&header[8..24]);
    let mut destination = [0; 16];
    destination.copy_from_slice(&header[24..40]);
    // Walk the extension headers (RFC 8200 §4) to the upper layer.
    let mut next = header[6];
    let mut rest = &packet[40..40 + payload_len];
    loop {
        let len = match next {
            // Hop-by-Hop, Routing, Destination Options, Mobility, HIP,
            // Shim6 and the experimental 253 and 254 (RFC 7045): 8-octet
            // units after the first 8.
            0 | 43 | 60 | 135 | 139 | 140 | 253 | 254 => {
                let units = *rest.get(1).ok_or(TRUNCATED_EXTENSION)?;
                (usize::from(units) + 1) * 8
            }
            // Fragment. Only the first fragment (offset 0) holds the
            // headers that follow; the Next Header of a later one names
            // the first of them, which is as far as the packet tells.
            44 => {
                let offset = rest.get(2..4).ok_or(TRUNCATED_EXTENSION)?;
                if u16::from_be_bytes([offset[0], offset[1]]) >> 3 != 0 {
                    next = *rest.first().ok_or(TRUNCATED_EXTENSION)?;
                    break;
                }
                8
            }
            // Authentication Header: 4-octet units after the first 8.
            51 => {
                let units = *rest.get(1).ok_or(TRUNCATED_EXTENSION)?;
                (usize::from(units) + 2) * 4
            }
            _ => break,
        };
        let following = *rest.first().ok_or(TRUNCATED_EXTENSION)?;
        rest = rest.get(len..).ok_or(TRUNCATED_EXTENSION)?;
        next = following;
    }
    Ok(PacketInfo {
        source: IpAddr::V6(Ipv6Addr::from(source)),
        destination: IpAddr::V6(Ipv6Addr::from(destination)),
        protocol: next,
        hop_limit: header[7],
    })
}

const TRUNCATED_EXTENSION: InvalidPacket = InvalidPacket("truncated IPv6 extension header");

/// Decrements the TTL or Hop Limit of a packet about to be sent in an HTTP
/// Datagram (§7.2), updating the IPv4 header checksum (RFC 1624). Returns
/// `false`, leaving the packet unchanged, when the limit is 0 or 1: the
/// packet must then be dropped, and an ICMP Time Exceeded may be sent.
pub fn decrement_hop_limit(packet: &mut [u8]) -> Result<bool, InvalidPacket> {
    let info = parse_packet(packet)?;
    if info.hop_limit <= 1 {
        return Ok(false);
    }
    match info.source {
        IpAddr::V4(_) => {
            // The TTL is the high octet of the 16-bit word at offset 8.
            let old = u16::from_be_bytes([packet[8], packet[9]]);
            packet[8] -= 1;
            let new = u16::from_be_bytes([packet[8], packet[9]]);
            let checksum = u16::from_be_bytes([packet[10], packet[11]]);
            // HC' = ~(~HC + ~m + m'), in one's complement arithmetic.
            let mut sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            // The loop leaves at most 16 bits.
            let sum = u16::try_from(sum).unwrap_or(u16::MAX);
            packet[10..12].copy_from_slice(&(!sum).to_be_bytes());
        }
        IpAddr::V6(_) => packet[7] -= 1,
    }
    Ok(true)
}

/// Why bytes are not an IP packet that can be checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPacket(&'static str);

impl InvalidPacket {
    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for InvalidPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid IP packet: {}", self.0)
    }
}

impl core::error::Error for InvalidPacket {}
