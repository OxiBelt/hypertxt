//! Seeds of the proxy and tunnel targets (`proxy_fields`,
//! `capsule_stream`, `connect_tcp_stream`, `masque_templates`,
//! `connect_ip_packets`, `bhttp_message`).

use crate::input::put_short_field;

fn lines(selector: u8, lines: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![selector, u8::try_from(lines.len()).unwrap()];
    for line in lines {
        put_short_field(&mut out, line);
    }
    out
}

fn with(selector: u8, rest: &[u8]) -> Vec<u8> {
    let mut out = vec![selector];
    out.extend_from_slice(rest);
    out
}

pub(crate) fn proxy_fields() -> Vec<Vec<u8>> {
    vec![
        lines(0, &[b"for=192.0.2.60;proto=http;by=203.0.113.43"]),
        lines(
            0,
            &[
                br#"for="[2001:db8:cafe::17]:4711""#,
                b"for=_hidden, for=unknown",
            ],
        ),
        lines(0, &[br#"host="example.com:8080";ext="a\"b""#]),
        lines(
            1,
            &[b"ExampleCDN; error=connection_timeout; next-hop=backend.example.org"],
        ),
        lines(
            1,
            &[
                br#"r34.example.net; error=http_request_error; details="x""#,
                b"proxy; received-status=503",
            ],
        ),
        lines(1, &[b"proxy; next-hop-aliases=\"a.example,b.example\""]),
        lines(
            2,
            &[b"foo123.foocdn.example, barcdn.example; trace=\"abcdef\""],
        ),
        lines(
            2,
            &[
                b"AnotherCDN; abc=123; def=\"456\"",
                b"foo123.foocdn.example",
            ],
        ),
        with(3, b"/.well-known/masque/udp/192.0.2.6/443/"),
        with(3, b"/.well-known/security.txt"),
        with(3, b"/.well-known//x"),
    ]
}

pub(crate) fn capsule_stream() -> Vec<Vec<u8>> {
    let seed = |max: u16, split: u16, stream: &[u8]| {
        let mut out = max.to_be_bytes().to_vec();
        out.extend_from_slice(&split.to_be_bytes());
        out.extend_from_slice(stream);
        out
    };
    vec![
        // DATAGRAM with Context ID 0 and a UDP payload, then an unknown type.
        seed(64, 3, b"\x00\x06\x00hello\x3f\x00"),
        // An oversized capsule is skipped across the split.
        seed(2, 4, b"\x01\x08abcdefgh\x00\x01\x00"),
        // Two-byte type and length, a truncated last capsule.
        seed(1024, 1, b"\x40\x00\x40\x03abc\x00\x05ab"),
        // An IP packet in a DATAGRAM (RFC 9484 §6).
        seed(1024, 0, b"\x00\x15\x00\x45\x00\x00\x14\x00\x00\x00\x00\x40\x11\x00\x00\xc0\x00\x02\x01\xc0\x00\x02\x02"),
    ]
}

pub(crate) fn connect_tcp_stream() -> Vec<Vec<u8>> {
    let seed = |max: u16, a: u16, b: u16, stream: &[u8]| {
        let mut out = max.to_be_bytes().to_vec();
        out.extend_from_slice(&a.to_be_bytes());
        out.extend_from_slice(&b.to_be_bytes());
        out.extend_from_slice(stream);
        out
    };
    vec![
        // DATA "abc" (Figure 1), an empty DATA, FINAL_DATA "end".
        seed(16, 2, 6, b"\x08\x03abc\x08\x00\x09\x03end"),
        // An unknown capsule, one skipped across the splits, an empty
        // FINAL_DATA, and another capsule after it.
        seed(4, 3, 9, b"\x2a\x02hi\x2b\x08abcdefgh\x09\x00\x2c\x00"),
        // A DATA capsule with a two-byte length, cut short.
        seed(0, 1, 40, b"\x08\x40\x40abcdef"),
        // DATA after FINAL_DATA.
        seed(0, 0, 0, b"\x09\x01z\x08\x01y"),
        // No FINAL_DATA: an abrupt end.
        seed(0, 5, 5, b"\x08\x05hello"),
    ]
}

pub(crate) fn masque_templates() -> Vec<Vec<u8>> {
    let seed = |selector: u8, template: &[u8], path: &[u8]| {
        let mut out = vec![selector];
        put_short_field(&mut out, template);
        out.extend_from_slice(path);
        out
    };
    vec![
        seed(
            0,
            b"https://example.org/.well-known/masque/udp/{target_host}/{target_port}/",
            b"/.well-known/masque/udp/192.0.2.6/443/",
        ),
        seed(
            0,
            b"https://proxy.example.org:4443/masque?h={target_host}&p={target_port}",
            b"/masque?h=2001%3Adb8%3A%3A42&p=53",
        ),
        seed(
            0,
            b"https://proxy.example.org:4443/masque{?target_host,target_port}",
            b"/.well-known/masque/udp/example.com/8080/",
        ),
        seed(
            1,
            b"https://example.org/.well-known/masque/ip/{target}/{ipproto}/",
            b"/.well-known/masque/ip/192.0.2.0%2F24/17/",
        ),
        seed(
            1,
            b"https://proxy.example/ip{?target,ipproto}",
            b"/.well-known/masque/ip/*/*/",
        ),
        seed(
            1,
            b"https://proxy.example/ip",
            b"/.well-known/masque/ip/2001%3Adb8%3A%3A%2F32/6/",
        ),
        // Figure 2 and Figure 5 of draft-ietf-httpbis-connect-tcp-18.
        seed(
            2,
            b"https://example.com/proxy{?target_host,target_port}",
            b"/proxy?target_host=192.0.2.1&target_port=443",
        ),
        seed(
            2,
            b"https://example.com/proxy{?target_host,target_port}",
            b"/.well-known/masque/tcp/2001%3Adb8%3A%3A1/443/",
        ),
    ]
}

pub(crate) fn connect_ip_packets() -> Vec<Vec<u8>> {
    // An IPv4 header with a valid checksum, TTL 64, UDP.
    let mut v4 = vec![
        0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ];
    let sum: u32 = v4
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u32::from(u16::from_be_bytes(*w)))
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !u16::try_from(folded & 0xffff).unwrap();
    v4[10..12].copy_from_slice(&checksum.to_be_bytes());
    v4.extend_from_slice(&[0; 8]);
    // IPv6 with a Hop-by-Hop header before TCP.
    let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 0, 64];
    v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    v6.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
    vec![
        // ADDRESS_ASSIGN: Request ID 0, 192.0.2.1/32.
        with(0, &[0x00, 4, 192, 0, 2, 1, 32]),
        // ADDRESS_REQUEST: Request ID 1, 2001:db8::/64.
        with(
            1,
            &[
                0x01, 6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64,
            ],
        ),
        // ROUTE_ADVERTISEMENT: two ordered IPv4 ranges.
        with(
            2,
            &[
                4, 10, 0, 0, 0, 10, 0, 0, 255, 0, 4, 10, 0, 1, 0, 10, 0, 1, 255, 6,
            ],
        ),
        with(3, &v4),
        with(3, &v6),
        with(
            3,
            &[
                0x45, 0, 0, 20, 0, 0, 0, 0, 1, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ],
        ),
    ]
}

pub(crate) fn bhttp_message() -> Vec<Vec<u8>> {
    let hex = |s: &str| -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    vec![
        // RFC 9292 Figure 8 (known-length request).
        with(
            0,
            &hex(
                "00034745 54056874 74707300 0a2f6865 6c6c6f2e 74787440 6c0a7573
            65722d61 67656e74 34637572 6c2f372e 31362e33 206c6962 6375726c 2f372e31 362e3320
            4f70656e 53534c2f 302e392e 376c207a 6c69622f 312e322e 3304686f 73740f77 77772e65
            78616d70 6c652e63 6f6d0f61 63636570 742d6c61 6e677561 67650665 6e2c206d 690000",
            ),
        ),
        // RFC 9292 Figure 13 (known-length response, trailing parts cut).
        with(
            1,
            &hex(
                "0140c800 1d546869 7320636f 6e74656e 7420636f 6e746169 6e732043
            524c462e 0d0a0d07 74726169 6c657204 74657874",
            ),
        ),
        // Indeterminate-length request with content, trailers, padding.
        with(
            2,
            &hex("02 04504f5354 0468747470 0b6578616d706c652e636f6d 012f
            0e636f6e74656e742d6c656e677468 0133 00
            03616263 00
            0178 0179 00 0000"),
        ),
        // A HEAD response that keeps Content-Length, after a 103.
        with(
            1,
            &hex("03 4067 046c696e6b 083c2f612e6373733e 00
            40c8 0e636f6e74656e742d6c656e677468 023130 00 00 00"),
        ),
        // CONNECT with only an authority.
        with(
            0,
            &hex("00 07434f4e4e454354 00 0f6578616d706c652e636f6d3a343433 00 00 00 00"),
        ),
    ]
}
