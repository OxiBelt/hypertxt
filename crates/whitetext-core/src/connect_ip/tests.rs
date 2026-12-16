use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::net::IpAddr;

use super::*;
use crate::Protocol;
use crate::capsule::Capsule;
use crate::header::{HeaderName, HeaderValue};
use crate::method::Method;
use crate::uri::PathAndQuery;

const WELL_KNOWN: &str = "https://example.org/.well-known/masque/ip/{target}/{ipproto}/";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn prefix(addr: &str, len: u8) -> IpPrefix {
    IpPrefix::new(ip(addr), len).unwrap()
}

#[test]
fn prefixes() {
    let p = prefix("192.0.2.0", 24);
    assert!(p.contains(ip("192.0.2.200")));
    assert!(!p.contains(ip("192.0.3.1")));
    assert!(!p.contains(ip("::ffff:192.0.2.1")));
    assert_eq!(p.to_string(), "192.0.2.0/24");
    assert!(prefix("0.0.0.0", 0).contains(ip("203.0.113.9")));
    assert!(prefix("::", 0).contains(ip("2001:db8::1")));
    assert!(prefix("2001:db8::", 32).contains(ip("2001:db8:ffff::1")));
    assert!(IpPrefix::host(ip("::1")).is_host());
    assert!(IpPrefix::host(ip("::1")).contains(ip("::1")));
    // Bits past the length, and lengths past the address.
    assert_eq!(IpPrefix::new(ip("192.0.2.1"), 24), Err(InvalidPrefix));
    assert_eq!(IpPrefix::new(ip("192.0.2.0"), 33), Err(InvalidPrefix));
    assert_eq!(IpPrefix::new(ip("::"), 129), Err(InvalidPrefix));
    assert!(IpPrefix::new(ip("2001:db8::1"), 128).is_ok());
}

#[test]
fn templates_of_the_rfc() {
    for (template, request) in [
        (WELL_KNOWN, "/.well-known/masque/ip/192.0.2.0%2F24/17/"),
        (
            "https://proxy.example.org:4443/masque/ip?t={target}&i={ipproto}",
            "/masque/ip?t=192.0.2.0%2F24&i=17",
        ),
        (
            "https://proxy.example.org:4443/masque/ip{?target,ipproto}",
            "/masque/ip?target=192.0.2.0%2F24&ipproto=17",
        ),
    ] {
        let template = Template::parse(template).unwrap();
        let scope = Scope {
            target: ScopeTarget::Prefix(prefix("192.0.2.0", 24)),
            ipproto: Some(17),
        };
        let uri = template.expand(&scope).unwrap();
        assert_eq!(uri.path_and_query().as_str(), request);
        assert_eq!(template.match_scope(request).unwrap(), scope);
    }
    // No variables: always the full scope.
    let template = Template::parse("https://masque.example.org/?user=bob").unwrap();
    assert_eq!(template.match_scope("/?user=bob"), Ok(Scope::any()));
    assert_eq!(
        template.expand(&Scope::any()).unwrap().to_string(),
        "https://masque.example.org/?user=bob"
    );
    let narrow = Scope {
        target: ScopeTarget::Any,
        ipproto: Some(6),
    };
    assert!(template.expand(&narrow).is_err());
}

#[test]
fn wildcards() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    let uri = template.expand(&Scope::any()).unwrap();
    assert_eq!(
        uri.path_and_query().as_str(),
        "/.well-known/masque/ip/%2A/%2A/"
    );
    // The literal `*` of the RFC's examples too.
    for path in [
        "/.well-known/masque/ip/*/*/",
        "/.well-known/masque/ip/%2A/%2a/",
    ] {
        assert_eq!(template.match_scope(path), Ok(Scope::any()), "{path}");
    }
    let default = Template::default_for(
        &Scheme::HTTP,
        &Authority::from_bytes(b"proxy.example").unwrap(),
    )
    .unwrap();
    assert_eq!(
        default.as_str(),
        "http://proxy.example/.well-known/masque/ip/{target}/{ipproto}/"
    );
}

#[test]
fn scopes() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    for (path, expected) in [
        (
            "/.well-known/masque/ip/2001%3Adb8%3A%3A42/6/",
            Ok(Scope {
                target: ScopeTarget::Prefix(IpPrefix::host(ip("2001:db8::42"))),
                ipproto: Some(6),
            }),
        ),
        (
            "/.well-known/masque/ip/vpn.example/255/",
            Ok(Scope {
                target: ScopeTarget::Name("vpn.example".into()),
                ipproto: Some(255),
            }),
        ),
        (
            "/.well-known/masque/ip/192.0.2.1%2F24/6/",
            Err(ScopeError::InvalidTarget),
        ),
        (
            "/.well-known/masque/ip/192.0.2.0%2F024/6/",
            Err(ScopeError::InvalidTarget),
        ),
        (
            "/.well-known/masque/ip/192.0.2.0%2F/6/",
            Err(ScopeError::InvalidTarget),
        ),
        (
            "/.well-known/masque/ip/fe80%3A%3A1%25eth0/6/",
            Err(ScopeError::InvalidTarget),
        ),
        (
            "/.well-known/masque/ip/a%2Fb/6/",
            Err(ScopeError::InvalidTarget),
        ),
        ("/.well-known/masque/ip//6/", Err(ScopeError::InvalidTarget)),
        (
            "/.well-known/masque/ip/*/256/",
            Err(ScopeError::InvalidIpproto),
        ),
        (
            "/.well-known/masque/ip/*/0017/",
            Err(ScopeError::InvalidIpproto),
        ),
        (
            "/.well-known/masque/ip/*//",
            Err(ScopeError::InvalidIpproto),
        ),
        ("/.well-known/masque/udp/*/*/", Err(ScopeError::NoMatch)),
    ] {
        assert_eq!(template.match_scope(path), expected, "{path}");
    }
}

#[test]
fn scope_checks_packets() {
    let scope = Scope {
        target: ScopeTarget::Prefix(prefix("192.0.2.0", 24)),
        ipproto: Some(17),
    };
    assert!(scope.allows(ip("192.0.2.9"), 17));
    assert!(!scope.allows(ip("192.0.2.9"), 6));
    assert!(scope.allows(ip("192.0.2.9"), 1), "ICMP is always allowed");
    assert!(!scope.allows(ip("192.0.2.9"), 58), "ICMPv6 is not ICMP");
    assert!(!scope.allows(ip("198.51.100.1"), 17));
    assert!(Scope::any().allows(ip("2001:db8::1"), 6));
}

fn h1_request(path: &str) -> RequestHead {
    let mut head = RequestHead::new(
        Method::GET,
        PathAndQuery::from_bytes(path.as_bytes()).unwrap(),
    );
    head.version = Version::Http11;
    for (name, value) in [
        (HeaderName::HOST, "example.org"),
        (HeaderName::CONNECTION, "Upgrade"),
        (HeaderName::UPGRADE, "connect-ip"),
        (HeaderName::CAPSULE_PROTOCOL, "?1"),
    ] {
        head.headers.append(name, HeaderValue::from_static(value));
    }
    head
}

#[test]
fn requests_and_responses() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    let path = "/.well-known/masque/ip/*/*/";
    assert_eq!(
        check_request(&h1_request(path), &template),
        Ok(Scope::any())
    );
    let mut udp = h1_request(path);
    udp.headers.remove(HeaderName::UPGRADE);
    udp.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("connect-udp"));
    assert_eq!(
        check_request(&udp, &template),
        Err(RequestError::NotConnectIp)
    );
    let mut post = h1_request(path);
    post.method = Method::POST;
    assert_eq!(
        check_request(&post, &template),
        Err(RequestError::Malformed)
    );
    let error = check_request(&h1_request("/.well-known/masque/ip/*/x/"), &template).unwrap_err();
    assert_eq!(error, RequestError::Scope(ScopeError::InvalidIpproto));
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    let error = check_request(&h1_request("/other"), &template).unwrap_err();
    assert_eq!(error.status(), StatusCode::NOT_FOUND);

    let mut h2 = RequestHead::new(
        Method::CONNECT,
        PathAndQuery::from_bytes(path.as_bytes()).unwrap(),
    );
    h2.version = Version::Http2;
    h2.protocol = Some(Protocol::CONNECT_IP);
    h2.scheme = Some(Scheme::HTTPS);
    h2.authority = Some(Authority::from_bytes(b"example.org").unwrap());
    assert!(is_connect_ip(&h2));
    assert_eq!(check_request(&h2, &template), Ok(Scope::any()));

    let mut ok = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
    ok.headers
        .append(HeaderName::CONNECTION, HeaderValue::from_static("Upgrade"));
    ok.headers
        .append(HeaderName::UPGRADE, HeaderValue::from_static("connect-ip"));
    assert!(check_response(&ok, Version::Http11));
    assert!(check_response(
        &ResponseHead::new(StatusCode::OK),
        Version::Http2
    ));
    assert!(!check_response(
        &ResponseHead::new(StatusCode::MOVED_PERMANENTLY),
        Version::Http2
    ));
}

#[test]
fn capsules_round_trip() {
    for capsule in [
        IpCapsule::AddressAssign(vec![
            AssignedAddress {
                request_id: 1,
                prefix: prefix("192.0.2.11", 32),
            },
            AssignedAddress {
                request_id: 0,
                prefix: prefix("2001:db8:1234::", 48),
            },
        ]),
        IpCapsule::AddressAssign(Vec::new()),
        IpCapsule::AddressRequest(vec![RequestedAddress {
            request_id: 0x4000,
            prefix: prefix("::", 128),
        }]),
        IpCapsule::RouteAdvertisement(vec![
            IpAddressRange {
                start: ip("0.0.0.0"),
                end: ip("255.255.255.255"),
                protocol: 0,
            },
            IpAddressRange {
                start: ip("192.0.2.0"),
                end: ip("192.0.2.255"),
                protocol: 17,
            },
            IpAddressRange {
                start: ip("192.0.3.0"),
                end: ip("192.0.3.0"),
                protocol: 17,
            },
            IpAddressRange {
                start: ip("::"),
                end: ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
                protocol: 0,
            },
        ]),
    ] {
        let encoded = capsule.to_capsule().unwrap();
        assert_eq!(IpCapsule::decode(&encoded), Ok(Some(capsule)));
    }
    // An ADDRESS_ASSIGN of one IPv4 address, byte by byte.
    let assign = IpCapsule::AddressAssign(vec![AssignedAddress {
        request_id: 1,
        prefix: prefix("192.0.2.11", 32),
    }]);
    assert_eq!(
        assign.to_capsule().unwrap(),
        Capsule::new(ADDRESS_ASSIGN, vec![1, 4, 192, 0, 2, 11, 32])
    );
    assert_eq!(IpCapsule::decode(&Capsule::datagram(vec![0])), Ok(None));
}

#[test]
fn malformed_capsules() {
    for (capsule_type, value) in [
        // Truncated, a bad version, bits past the prefix, a long prefix.
        (ADDRESS_ASSIGN, &[1, 4, 192, 0, 2][..]),
        (ADDRESS_ASSIGN, &[1, 5, 192, 0, 2, 11, 32]),
        (ADDRESS_ASSIGN, &[1, 4, 192, 0, 2, 11, 24]),
        (ADDRESS_ASSIGN, &[1, 4, 192, 0, 2, 11, 33]),
        // An empty request, Request ID 0, and a Request ID twice.
        (ADDRESS_REQUEST, &[]),
        (ADDRESS_REQUEST, &[0, 4, 0, 0, 0, 0, 32]),
        (
            ADDRESS_REQUEST,
            &[1, 4, 0, 0, 0, 0, 32, 1, 4, 0, 0, 0, 0, 32],
        ),
        // A range whose start is above its end.
        (ROUTE_ADVERTISEMENT, &[4, 192, 0, 2, 9, 192, 0, 2, 1, 0]),
        // Overlapping, and out of order by version and by protocol.
        (
            ROUTE_ADVERTISEMENT,
            &[
                4, 10, 0, 0, 0, 10, 0, 0, 9, 6, 4, 10, 0, 0, 9, 10, 0, 0, 10, 6,
            ],
        ),
        (
            ROUTE_ADVERTISEMENT,
            &[
                6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 1, 0, 4, 10, 0, 0, 0, 10, 0, 0, 1, 0,
            ],
        ),
        (
            ROUTE_ADVERTISEMENT,
            &[
                4, 10, 0, 0, 0, 10, 0, 0, 1, 17, 4, 10, 0, 0, 5, 10, 0, 0, 6, 6,
            ],
        ),
    ] {
        let capsule = Capsule::new(capsule_type, value.to_vec());
        assert!(IpCapsule::decode(&capsule).is_err(), "{value:?}");
    }
    assert!(IpCapsule::AddressRequest(Vec::new()).to_capsule().is_err());
}

/// An IPv4 header of `protocol` with a valid checksum, and `payload`.
fn ipv4(ttl: u8, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + payload.len()).unwrap();
    let mut packet = vec![0x45, 0];
    packet.extend_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0x40, 0, ttl, protocol, 0, 0]);
    packet.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 7]);
    let checksum = checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

#[test]
fn ipv4_packets() {
    let mut packet = ipv4(64, 17, b"udp!");
    let info = parse_packet(&packet).unwrap();
    assert_eq!(info.source, ip("192.0.2.1"));
    assert_eq!(info.destination, ip("198.51.100.7"));
    assert_eq!(info.protocol, 17);
    assert_eq!(info.hop_limit, 64);
    assert_eq!(decrement_hop_limit(&mut packet), Ok(true));
    assert_eq!(packet[8], 63);
    assert_eq!(checksum(&packet[..20]), 0, "the checksum stays valid");
    let mut last = ipv4(1, 6, b"");
    assert_eq!(decrement_hop_limit(&mut last), Ok(false));
    assert_eq!(last, ipv4(1, 6, b""));
    // Checksum wrap-around.
    for ttl in [2, 0x80, 0xff] {
        let mut packet = ipv4(ttl, 0xff, b"");
        decrement_hop_limit(&mut packet).unwrap();
        assert_eq!(checksum(&packet[..20]), 0, "ttl {ttl}");
    }
    for invalid in [
        &ipv4(64, 17, b"")[..19],
        &[0x44; 20][..],
        &ipv4(64, 17, b"x")[..20],
        b"",
        &[0x55; 40][..],
        // Bytes after the packet.
        &[&ipv4(64, 17, b"x")[..], b"!"].concat()[..],
    ] {
        assert!(parse_packet(invalid).is_err(), "{invalid:?}");
    }
}

/// An IPv6 packet from 2001:db8::1 to 2001:db8::2 with `next` and
/// `payload`.
fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    packet.extend_from_slice(&[next, 64]);
    packet.extend_from_slice(&ip_bytes("2001:db8::1"));
    packet.extend_from_slice(&ip_bytes("2001:db8::2"));
    packet.extend_from_slice(payload);
    packet
}

fn ip_bytes(addr: &str) -> [u8; 16] {
    match ip(addr) {
        IpAddr::V6(v6) => v6.octets(),
        IpAddr::V4(_) => panic!(),
    }
}

#[test]
fn ipv6_extension_headers() {
    let mut packet = ipv6(17, b"udp");
    assert_eq!(parse_packet(&packet).unwrap().protocol, 17);
    assert_eq!(decrement_hop_limit(&mut packet), Ok(true));
    assert_eq!(packet[7], 63);
    // Hop-by-Hop (8 octets), Fragment, Destination Options (16 octets),
    // then TCP.
    let mut chain = vec![44, 0, 0, 0, 0, 0, 0, 0];
    chain.extend_from_slice(&[60, 0, 0, 0, 0, 0, 0, 0]);
    chain.extend_from_slice(&[6, 1]);
    chain.extend_from_slice(&[0; 14]);
    chain.extend_from_slice(b"tcp");
    let packet = ipv6(0, &chain);
    let info = parse_packet(&packet).unwrap();
    assert_eq!(info.protocol, 6);
    assert_eq!(info.destination, ip("2001:db8::2"));
    // An Authentication Header of 12 octets, then ICMPv6.
    let mut ah = vec![58, 1];
    ah.extend_from_slice(&[0; 10]);
    assert_eq!(parse_packet(&ipv6(51, &ah)).unwrap().protocol, 58);
    // ESP and No Next Header end the chain.
    assert_eq!(parse_packet(&ipv6(50, b"secret")).unwrap().protocol, 50);
    assert_eq!(parse_packet(&ipv6(59, b"")).unwrap().protocol, 59);
    // Truncated chains and payload lengths.
    assert!(parse_packet(&ipv6(0, &[6, 1, 0, 0, 0, 0, 0, 0])).is_err());
    assert!(parse_packet(&ipv6(0, &[])).is_err());
    let mut short = ipv6(17, b"abc");
    short.truncate(41);
    assert!(parse_packet(&short).is_err());
    let mut long = ipv6(17, b"abc");
    long.push(0);
    assert!(parse_packet(&long).is_err());
    // A later fragment: what follows its Fragment header is not a header.
    let mut later = vec![6, 0, 0, 8, 0, 0, 0, 1];
    later.extend_from_slice(&[0, 0xff, 0, 0, 0, 0, 0, 0]);
    assert_eq!(parse_packet(&ipv6(44, &later)).unwrap().protocol, 6);
    // The experimental extension headers 253 and 254 are skipped.
    let mut experimental = vec![254, 0, 0, 0, 0, 0, 0, 0];
    experimental.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        parse_packet(&ipv6(253, &experimental)).unwrap().protocol,
        17
    );
}

#[test]
fn datagrams() {
    let mut out = Vec::new();
    encode_ip_packet(b"packet", &mut out);
    assert_eq!(decode_datagram(&out), Some(Datagram::Ip(b"packet")));
    assert_eq!(
        decode_datagram(b"\x07data"),
        Some(Datagram::Other {
            context_id: 7,
            payload: b"data"
        })
    );
    assert_eq!(decode_datagram(b""), None);
}
