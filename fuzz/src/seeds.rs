//! Starting inputs for each target, generated rather than committed.
//!
//! `cargo test` runs every harness over its seeds on the stable toolchain;
//! `cargo run --example seed_corpus` writes them to `corpus/<target>/` for
//! `cargo fuzz`. `scripts/fuzz/plan.py check` keeps [`TARGETS`] in step
//! with `targets.toml` and the `[[bin]]` targets of `Cargo.toml`.

use crate::input::{put_field, put_short_field};

/// A target name, its harness and its seeds.
pub type Target = (&'static str, fn(&[u8]), fn() -> Vec<Vec<u8>>);

/// Every fuzz target.
pub const TARGETS: &[Target] = &[
    ("core_types", crate::core_types, core_types),
    ("core_auth", crate::core_auth, core_auth),
    ("core_cache", crate::core_cache, core_cache),
    (
        "core_cache_extensions",
        crate::core_cache_extensions,
        core_cache_extensions,
    ),
    (
        "core_live_ranges",
        crate::core_live_ranges,
        core_live_ranges,
    ),
    ("core_memento", crate::core_memento, core_memento),
    (
        "core_conditional",
        crate::core_conditional,
        core_conditional,
    ),
    ("core_encoding", crate::core_encoding, core_encoding),
    ("core_alt_svc", crate::core_alt_svc, core_alt_svc),
    ("core_field", crate::core_field, core_field),
    (
        "core_negotiation",
        crate::core_negotiation,
        core_negotiation,
    ),
    ("core_range", crate::core_range, core_range),
    ("core_redirect", crate::core_redirect, core_redirect),
    ("core_semantics", crate::core_semantics, core_semantics),
    ("core_uri", crate::core_uri, core_uri),
    ("iri_origin", crate::iri_origin, iri_origin),
    ("core_query", crate::core_query, core_query),
    (
        "core_incremental",
        crate::core_incremental,
        core_incremental,
    ),
    ("h1_request_head", crate::h1_request_head, h1_request_head),
    (
        "h1_response_head",
        crate::h1_response_head,
        h1_response_head,
    ),
    ("h1_chunked", crate::h1_chunked, h1_chunked),
    (
        "h1_server_conn",
        crate::h1_server_conn,
        crate::h1_conn::server_seeds,
    ),
    (
        "h1_client_conn",
        crate::h1_client_conn,
        crate::h1_conn::client_seeds,
    ),
    ("h2_frame", crate::h2_frame, h2_frame),
    ("hpack", crate::hpack, crate::hpack::seeds),
    (
        "h2_server_conn",
        crate::h2_server_conn,
        crate::h2_conn::server_seeds,
    ),
    (
        "h2_client_conn",
        crate::h2_client_conn,
        crate::h2_conn::client_seeds,
    ),
    ("ws_frame", crate::ws_frame, ws_frame),
    ("ws_handshake", crate::ws_handshake, ws_handshake),
    ("ws_conn", crate::ws_conn, ws_conn),
    ("ws_uri", crate::ws_uri, ws_uri),
    ("webdav_xml", crate::webdav_xml, webdav_xml),
    ("webdav_fields", crate::webdav_fields, webdav_fields),
    (
        "negotiation_fields",
        crate::negotiation_fields,
        negotiation_fields,
    ),
    ("header_fields", crate::header_fields, header_fields),
    ("uri_templates", crate::uri_templates, uri_templates),
    ("json_formats", crate::json_formats, json_formats),
    ("sec_precis", crate::sec_precis, crate::sec_precis::seeds),
    ("sec_ece", crate::sec_ece, crate::sec_ece::seeds),
    (
        "sec_digest_fields",
        crate::sec_digest_fields,
        crate::sec_digest_fields::seeds,
    ),
    (
        "sec_signatures",
        crate::sec_signatures,
        crate::sec_signatures::seeds,
    ),
    (
        "sec_basic_bearer",
        crate::sec_basic_bearer,
        crate::sec_auth::sec_basic_bearer_seeds,
    ),
    (
        "sec_digest_auth",
        crate::sec_digest_auth,
        crate::sec_auth::sec_digest_auth_seeds,
    ),
    ("sec_scram", crate::sec_scram, crate::sec_scram::seeds),
    ("sec_hoba", crate::sec_hoba, crate::sec_hoba::seeds),
    (
        "sec_mutual",
        crate::sec_mutual,
        crate::sec_mutual::sec_mutual_seeds,
    ),
    (
        "sec_mutual_exchange",
        crate::sec_mutual_exchange,
        crate::sec_mutual::sec_mutual_exchange_seeds,
    ),
    (
        "proxy_fields",
        crate::proxy_fields,
        crate::seeds_proxy::proxy_fields,
    ),
    (
        "capsule_stream",
        crate::capsule_stream,
        crate::seeds_proxy::capsule_stream,
    ),
    (
        "masque_templates",
        crate::masque_templates,
        crate::seeds_proxy::masque_templates,
    ),
    (
        "connect_ip_packets",
        crate::connect_ip_packets,
        crate::seeds_proxy::connect_ip_packets,
    ),
    (
        "bhttp_message",
        crate::bhttp_message,
        crate::seeds_proxy::bhttp_message,
    ),
];

/// Programs for `ws_conn`: a server and a client receiving fragments,
/// control frames and a close frame, and sending.
fn ws_conn() -> Vec<Vec<u8>> {
    use crate::input::put_field;
    use whitetext_ws::frame::{FrameHeader, OpCode, apply_mask};

    let frame = |masked: bool, fin: bool, opcode: u8, payload: &[u8]| {
        let mask = masked.then_some([1, 2, 3, 4]);
        let mut out = Vec::new();
        FrameHeader {
            fin,
            rsv: 0,
            opcode: OpCode::new(opcode).unwrap(),
            mask,
            payload_len: payload.len() as u64,
        }
        .encode(&mut out)
        .unwrap();
        let start = out.len();
        out.extend_from_slice(payload);
        if let Some(key) = mask {
            apply_mask(&mut out[start..], key, 0);
        }
        out
    };
    let mut seeds = Vec::new();
    for (client, limit) in [(false, 0), (true, 0), (false, 3)] {
        let masked = !client;
        let mut peer = frame(masked, false, 0x1, "hé".as_bytes());
        peer.extend(frame(masked, true, 0x9, b"ping"));
        peer.extend(frame(masked, true, 0x0, b"llo"));
        peer.extend(frame(masked, true, 0x2, &[0; 130]));
        peer.extend(frame(masked, true, 0x8, b"\x03\xe8bye"));
        let mut seed = vec![u8::from(client), limit];
        seed.push(1);
        put_short_field(&mut seed, b"hello");
        seed.push(0);
        put_field(&mut seed, &peer);
        seed.extend_from_slice(&[6, 0xff, 0xff]);
        seed.push(5);
        seed.extend_from_slice(&[0x03, 0xe8, 0, 1]);
        seeds.push(seed);
    }
    seeds
}

fn ws_frame() -> Vec<Vec<u8>> {
    [
        // §5.7: "Hello" unmasked and masked, fragmented, a ping.
        &b"\x81\x05Hello"[..],
        b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58\x01\x03Hel\x80\x02lo",
        b"\x89\x05Hello\x8a\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58",
        // 16- and 64-bit lengths, one not minimal.
        b"\x82\x7e\x01\x00",
        b"\x82\x7f\x00\x00\x00\x00\x00\x00\x00\x03abc",
        // Close frames: a code and reason, empty, one octet, masked.
        b"\x88\x05\x03\xe8bye\x88\x00\x88\x01\x03",
        b"\x88\x82\x01\x02\x03\x04\x02\xea",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn ws_handshake() -> Vec<Vec<u8>> {
    [
        // §1.2 and §1.3.
        &b"\x00GET /chat HTTP/1.1\r\nHost: server.example.com\r\n\
           Upgrade: websocket\r\nConnection: Upgrade\r\n\
           Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
           Origin: http://example.com\r\n\
           Sec-WebSocket-Protocol: chat, superchat\r\n\
           Sec-WebSocket-Version: 13\r\n\r\n"[..],
        b"\x00GET / HTTP/1.1\r\nHost: a\r\nUpgrade: WebSocket\r\n\
          Connection: keep-alive, Upgrade\r\n\
          Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\
          Sec-WebSocket-Version: 8\r\n\r\n",
        b"\x01HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
          Sec-WebSocket-Protocol: chat\r\n\r\n",
        b"\x01HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn ws_uri() -> Vec<Vec<u8>> {
    [
        // RFC 6455 §1.3 and §3; RFC 8307 well-known URIs.
        &b"\x00ws://server.example.com/chat"[..],
        b"\x00WSS://[2001:db8::1]:8443?x=1",
        b"\x00ws://a/p?",
        b"\x00ws://a/.well-known/example/more?q",
        b"\x00ws://a/chat#top",
        b"\x00http://a/",
        b"\x01example",
        b"\x03a%2Fb:c@d",
        b"\x01a/b",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_auth() -> Vec<Vec<u8>> {
    [
        &br#"Newauth realm="apps", type=1, title="Login to \"apps\"", Basic realm="simple""#[..],
        b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
        br#"Digest username="Mufasa", realm="http-auth@example.org", nc=00000001"#,
        b"Negotiate, Bearer , Other x=\"\"",
        br#"nextnonce="abc", qop=auth"#,
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_conditional() -> Vec<Vec<u8>> {
    [
        (0x24, &b"if-none-match: W/\"v\", \"x\""[..]),
        (
            0x06,
            b"if-match: *\nif-unmodified-since: Sun, 06 Nov 1994 08:49:37 GMT",
        ),
        (0x30, b"if-match: \"v\"\nif-none-match: *"),
        (
            0x20,
            b"if-modified-since: Sunday, 06-Nov-94 08:49:37 GMT\netag: \"v\"",
        ),
        (
            0x04,
            b"if-range: \"v\"\nvary: accept\ncontent-type: text/plain",
        ),
    ]
    .iter()
    .map(|&(selector, rest)| {
        let mut input = vec![selector];
        input.extend_from_slice(rest);
        input
    })
    .collect()
}

fn core_encoding() -> Vec<Vec<u8>> {
    [
        &b""[..],
        b"Zm9vYmFy",
        b"Zm9vYg==",
        b"-_8",
        b"MZXW6YQ=",
        b"CPNMUOJ1E8======",
        b"666f6F",
        b"Zh==",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_alt_svc() -> Vec<Vec<u8>> {
    [
        &b"\x00h2=\":8000\""[..],
        b"\x13h3=\":443\"; ma=3600, h2=\"alt.example:443\"; persist=1",
        b"\x21w%3Dx%3Ay#z=\"[::1]:1\"; ma=60\nh2=\":443\"",
        b"\x05clear",
        b"\xffh2=\":443\", clear",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_field() -> Vec<Vec<u8>> {
    [
        &br#"text/html; charset="utf-8", text/plain;q=0.5"#[..],
        b"gzip;q=1.0, identity; q=0.5, *;q=0",
        br#""a\"b", (c (d) \)), ,e"#,
        b"1.0 fred, 1.1 p.example.net (Apache/1.1)",
        b"0.125",
        b"(nested (comment))",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_query() -> Vec<Vec<u8>> {
    let program = |accept: &[u8], types: &[&[u8]], status: u16| {
        let mut out = Vec::new();
        put_short_field(&mut out, accept);
        out.push(u8::try_from(types.len()).unwrap());
        for value in types {
            put_short_field(&mut out, value);
        }
        out.extend_from_slice(&status.to_be_bytes());
        out
    };
    vec![
        br#"application/sql; charset="UTF-8""#.to_vec(),
        b"text/plain;charset=utf-8;format=flowed".to_vec(),
        program(
            br#"application/jsonpath, "application/sql";charset="UTF-8""#,
            &[b"application/sql; charset=utf-8"],
            307,
        ),
        program(b"text/*, */*;q=x", &[b"text/csv"], 303),
        program(
            b"application/x-www-form-urlencoded",
            &[b"text/plain", b"text/csv"],
            308,
        ),
        program(b"", &[b"*/*"], 200),
        program(b"(", &[], 301),
    ]
}

fn core_incremental() -> Vec<Vec<u8>> {
    let program = |lines: &[&[u8]], proxy: &[u8]| {
        let mut out = vec![u8::try_from(lines.len()).unwrap()];
        for line in lines {
            put_short_field(&mut out, line);
        }
        out.extend_from_slice(proxy);
        out
    };
    vec![
        program(&[b"?1"], b"proxy.example.net"),
        program(&[b"?0;a=1"], b"proxy with space"),
        program(&[b"?1", b"?1"], b""),
        program(&[b"1"], b"tab\tname"),
        program(&[], b"caf\xc3\xa9"),
    ]
}

fn core_semantics() -> Vec<Vec<u8>> {
    [
        &b"Sun, 06 Nov 1994 08:49:37 GMT"[..],
        b"\x30\x00\x00\x00Sunday, 06-Nov-94 08:49:37 GMT",
        b"Sun Nov  6 08:49:37 1994",
        b"120",
        br#"text/html; charset="utf-8""#,
        br#"multipart/form-data;boundary="a b""#,
        br#"W/"xyzzy""#,
        br#""a", W/"b,c" ,, "d""#,
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn iri_origin() -> Vec<Vec<u8>> {
    [
        "http://r\u{e9}sum\u{e9}.example.org/\u{3c0}?\u{e000}#\u{1f600}",
        "http://\u{e1}/b/c/d;p?q\n../\u{3c0}/./g?y#s",
        "http://www.example.org/D%C3%BCrst%FC%e2%80%ae",
        "x:/a/b\n..//\u{3c0}",
        "https://Example.COM:8443",
        "https://a.example http://[::1]:81",
        "null",
        "foo://h:1",
        "http://%31.2.3.4/%D8%9C",
        "http://[V1.A]:80",
        "Ws://M:84403",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect()
}

fn core_uri() -> Vec<Vec<u8>> {
    [
        &b"https://user:pw@[::1]:8080/a/./b/../c?q=1#f"[..],
        b"http://a/b/c/d;p?q\n../../g?y#s",
        b"eXAMPLE://a/./b/../b/%63/%7bfoo%7d",
        b"x:/a/b\n..//g",
        b"mailto:a@example.com",
        b"http://a/b\nftp:x",
        b"urn:example:a/../b",
        b"http://h/a b/?x=<1>#f#g",
        b"//h:/p",
        b"192.0.2.1",
        b"[v7.a:b]",
        b"/a{b}%zz?c|d",
        b"%41%2f%",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_cache_extensions() -> Vec<Vec<u8>> {
    let program = |status: &[&[u8]], fields: [&[u8]; 6], length: u16| {
        let mut out = vec![u8::try_from(status.len()).unwrap()];
        for line in status {
            put_short_field(&mut out, line);
        }
        for value in fields {
            put_short_field(&mut out, value);
        }
        out.extend_from_slice(&length.to_be_bytes());
        out
    };
    let date = b"Sun, 09 Sep 2001 01:46:40 GMT";
    vec![
        program(
            &[
                b"ExampleCache; hit; ttl=376",
                b"Origin; fwd=stale; fwd-status=304; stored",
            ],
            [
                b"max-age=600",
                b"\"a\", \"b\"",
                b"",
                b"max-age=60, stale-while-revalidate=30",
                b"\"v1\"",
                date,
            ],
            5,
        ),
        program(
            &[b"C; fwd=uri-miss; key=\"k\"; detail=x; ext=?1"],
            [
                b"no-store",
                b"\"a\", \"a\", 1",
                b"\"a\"",
                b"retain=3600, im, no-store",
                b"W/\"v\"",
                b"",
            ],
            0,
        ),
        program(
            &[b"bad ;"],
            [
                b"max-age=\"1\", stale-if-error",
                b"",
                b"",
                b"retain, stale-if-error=5",
                b"",
                b"",
            ],
            65535,
        ),
    ]
}

fn core_live_ranges() -> Vec<Vec<u8>> {
    let program =
        |range: &[u8], content_range: &[u8], start: u32, shift: u8, held: u16, growing: bool| {
            let mut out = Vec::new();
            put_short_field(&mut out, range);
            put_short_field(&mut out, content_range);
            out.extend_from_slice(&start.to_be_bytes());
            out.push(shift);
            out.extend_from_slice(&held.to_be_bytes());
            out.push(u8::from(growing));
            out
        };
    vec![
        program(
            b"bytes=5-9007199254740991",
            b"bytes 5-9007199254740991/*",
            0,
            0,
            10,
            true,
        ),
        program(b"bytes=0-", b"bytes 0-9/*", 100, 0, 10, true),
        program(b"bytes=-5", b"bytes 0-9/10", 0, 0, 10, false),
        program(b"bytes=0-1,5-6", b"bytes */10", 0, 0, 10, true),
        program(b"bytes=200-300", b"bytes 1-0/*", 1, 32, 100, true),
    ]
}

fn core_memento() -> Vec<Vec<u8>> {
    let program = |body: &[u8], datetime: &[u8], link: &[u8]| {
        let mut out = Vec::new();
        put_field(&mut out, body);
        put_short_field(&mut out, datetime);
        out.extend_from_slice(link);
        out
    };
    let map: &[u8] = b"<http://a.example.org>;rel=\"original\",\r\n\
<http://arxiv.example.net/timegate/http://a.example.org>; rel=\"timegate\",\r\n\
<http://arxiv.example.net/web/20000620180259/http://a.example.org>\r\n\
  ; rel=\"first memento\";datetime=\"Tue, 20 Jun 2000 18:02:59 GMT\",\r\n\
<http://arxiv.example.net/web/20091027204954/http://a.example.org>\r\n\
  ; rel=\"last memento\";datetime=\"Tue, 27 Oct 2009 20:49:54 GMT\"";
    vec![
        program(map, b"Thu, 31 May 2007 20:35:00 GMT", b"<http://a.example.org>; rel=original"),
        program(map, b"Thursday, 31-May-07 20:35:00 GMT", b""),
        program(map, b"", b"<m>; rel=memento; datetime=\"Sat, 01 Jan 2000 00:00:00 GMT\"\n<g>; rel=timegate; anchor=x"),
        program(b"<a>; rel=original", b"Sat, 01 Jan 2000 00:00:00 GMT", b"<a>; rel=original, <b>; rel=original"),
    ]
}

fn core_cache() -> Vec<Vec<u8>> {
    [
        (0, &b"cache-control: max-age=60, must-revalidate\netag: \"v1\"\n\naccept: */*"[..]),
        (1, b"Cache-Control: s-maxage=10, private=\"set-cookie\"\nAge: 5\nDate: Tue, 14 Nov 2023 22:13:20 GMT"),
        (4, b"expires: 0\nvary: accept-language\n\naccept-language: en\ncache-control: max-stale=30"),
        (2, b"last-modified: SUN, 06 NOV 1994 08:49:37 gmt\ncontent-location: /a/c\nlocation: http://other/"),
        (0, b"Thu, 01 Dec 1994 16:00:00 GMT"),
    ]
    .iter()
    .map(|(selector, rest)| {
        let mut input = vec![*selector, 3, 9];
        input.extend_from_slice(rest);
        input
    })
    .collect()
}

fn core_negotiation() -> Vec<Vec<u8>> {
    [
        &b"text/*;q=0.3, text/plain;q=0.7, text/plain;format=flowed, */*;q=0.5"[..],
        b"text/html;level=1;q=0.5;ext=x\napplication/json",
        b"iso-8859-5, unicode-1-1;q=0.8",
        b"gzip;q=1.0, identity; q=0.5, *;q=0",
        b"da, en-gb;q=0.8, en;q=0.7\n*;q=0.1",
        b"Accept-Language",
        b"Origin, ACCEPT\naccept",
        b"*\nUser-Agent",
        b"x-gzip;q=0.5, gzip, x-compress;q=0",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_range() -> Vec<Vec<u8>> {
    [
        &b"bytes=0-499, 500-, -500"[..],
        b"bytes=500-700,601-999,0-9",
        b"Bytes=0-0,2-2,4-4,6-6,8-8",
        b"bytes 42-1233/1234",
        b"bytes */1234",
        b"bytes 42-1233/*",
    ]
    .iter()
    .map(|rest| {
        let mut input = vec![0x10, 0x27, 3];
        input.extend_from_slice(rest);
        input
    })
    .collect()
}

fn core_redirect() -> Vec<Vec<u8>> {
    [
        (1, 2, &b"../c?d#e"[..]),
        (3, 3, b"http://a/b#f\n//other:81/x"),
        (5, 2, b"https://h/p\nhttp://h/p"),
        (6, 1, b"/ \xc3\xa9"),
        (2, 0, b"http://u@h/"),
    ]
    .iter()
    .map(|&(status, method, rest)| {
        let mut input = vec![status, method];
        input.extend_from_slice(rest);
        input
    })
    .collect()
}

fn header_fields() -> Vec<Vec<u8>> {
    [
        &b"u=2, i"[..],
        b"a=(1 2.5 \"s\" tok :YWJj: ?0 @1659578233 %\"%c3%a9\");x=1, b",
        b"UTF-8'de'n%c3%a4chstes%20Kapitel",
        b"iso-8859-1'en'%A3%20rates",
        b"attachment; filename=\"EURO rates\"; filename*=utf-8''%e2%82%ac%20rates",
        b"inline; filename=\"../../etc/passwd\"",
        b"</TheBook/chapter2>; rel=\"previous\"; title*=UTF-8'de'letztes%20Kapitel, \
          <http://example.org/>; rel=\"start http://example.net/relation/other\"; anchor=\"#x\"",
        b"Sec-CH-UA, Sec-CH-UA-Platform;x=1",
        b"@1688169599",
        b"Sat, 31 Dec 2018 23:59:59 GMT",
        b"Monday, 31-Dec-18 23:59:59 GMT",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn uri_templates() -> Vec<Vec<u8>> {
    [
        &b"{var}/{+path}{?list*,keys}{#hello}"[..],
        b"X{.list}{/keys*}{;keys,empty}{&var:3}",
        b"{long}{long}{long}{long}{long}",
        b"\"/{username}\"; rel=\"item\", \"/books/{book_id}/author\"; anchor=\"#{book_id}\"; title=%\"%c3%a9\"",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn json_formats() -> Vec<Vec<u8>> {
    [
        &br#"{"type":"https://example.com/probs/out-of-credit","status":403,"title":"x","balance":30,"accounts":["/a","/b"]}"#[..],
        br#"[1, -0.5e3, true, null, "\u00e9\ud83d\ude00", {"a": {}}]"#,
        br#"{"linkset":[{"anchor":"https://example.net/bar","next":[{"href":"https://example.com/foo","type":"text/html","hreflang":["en","de"],"title*":[{"value":"n\u00e4chstes","language":"de"}],"foo":["a","b"]}]}]}"#,
        br#"{"linkset":[{"anchor":"https://www.example.com/.well-known/api-catalog","item":[{"href":"https://developer.example.com/apis/foo_api"}],"api-catalog":"https://www.example.net/.well-known/api-catalog"}]}"#,
        b"<https://example.org/a>\n; rel=\"author\"\n; anchor=\"https://example.org/r\",\n<https://example.org/b>; rel=memento",
        br#"{"linkset":[{"next":[{"href":"/a","type":"a","type*":[{"value":"b"},{"value":"c"}],"media*":[{"value":"m"},{"value":"n","language":"en"}]}]}]}"#,
        br#"{"linkset":[{"next":[{"href":"/a","title":"a","TITLE":"b","Media*":[{"value":"m"},{"value":"n"}]}]}]}"#,
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn core_types() -> Vec<Vec<u8>> {
    [
        &b"GET"[..],
        b"200",
        b"https",
        b"example.com:8080",
        b"[::1]:443",
        b"/a/b?c=d",
        b"http://example.com/x?y#z",
        b"Content-Type",
        b"text/html; charset=utf-8",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

/// A limits selector byte (default and small limits) before each head.
fn with_selectors(heads: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for head in heads {
        for selector in [0u8, 0xff] {
            let mut seed = vec![selector];
            seed.extend_from_slice(head);
            seeds.push(seed);
        }
    }
    seeds
}

fn h1_request_head() -> Vec<Vec<u8>> {
    with_selectors(&[
        b"GET /index.html?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
        b"\r\nPOST http://example.com:8080/x HTTP/1.1\r\nHost: example.com:8080\r\n\
          Content-Length: 3\r\n\r\nabc",
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n",
        b"PUT /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.0\r\n\r\n",
    ])
}

fn h1_response_head() -> Vec<Vec<u8>> {
    with_selectors(&[
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nServer: x\r\n\r\nhello",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.0 404 \r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n",
        b"HTTP/1.1 999\r\nX: \t a b \r\n\r\n",
    ])
}

fn h1_chunked() -> Vec<Vec<u8>> {
    let bodies: [&[u8]; 3] = [
        b"5\r\nhello\r\n0\r\n\r\n",
        b"3;name=value\r\nabc\r\nA\r\n0123456789\r\n0\r\nX-Sum: 1\r\n\r\nnext",
        b"1\r\na\r\n0\r\nContent-Length: 1\r\n\r\n",
    ];
    let mut seeds = Vec::new();
    for body in bodies {
        for (selector, sizes) in [(0u8, &[][..]), (0, &[1, 2, 3]), (0xff, &[4, 0])] {
            let mut seed = vec![selector];
            put_short_field(&mut seed, sizes);
            seed.extend_from_slice(body);
            seeds.push(seed);
        }
    }
    seeds
}

fn h2_frame() -> Vec<Vec<u8>> {
    use whitetext_h2::frame::{self, ErrorCode, Setting, SettingId, StreamId};
    let one = StreamId::new(1).unwrap();
    let mut out = vec![0];
    frame::encode_settings(
        &mut out,
        &[
            Setting::new(SettingId::MAX_CONCURRENT_STREAMS, 100),
            Setting::new(SettingId::INITIAL_WINDOW_SIZE, 1 << 20),
        ],
    )
    .unwrap();
    frame::encode_settings_ack(&mut out);
    frame::encode_headers(&mut out, one, b"\x82\x86\x84", false, 16_384).unwrap();
    frame::encode_continuation(&mut out, one, b"\x41\x01h", true).unwrap();
    frame::encode_data(&mut out, one, b"hello", true).unwrap();
    frame::encode_push_promise(&mut out, one, StreamId::new(2).unwrap(), b"\x82", 16_384).unwrap();
    frame::encode_rst_stream(&mut out, one, ErrorCode::CANCEL).unwrap();
    frame::encode_ping(&mut out, *b"12345678", false);
    frame::encode_window_update(&mut out, StreamId::ZERO, 1000).unwrap();
    frame::encode_goaway(&mut out, one, ErrorCode::NO_ERROR, b"bye").unwrap();
    // A padded DATA frame, a PRIORITY frame and an unknown frame.
    out.extend_from_slice(b"\x00\x00\x04\x00\x08\x00\x00\x00\x01\x02ab");
    out.extend_from_slice(b"\x00\x00\x05\x02\x00\x00\x00\x00\x03\x00\x00\x00\x01\x10");
    out.extend_from_slice(b"\x00\x00\x01\xfa\x00\x00\x00\x00\x00x");
    // Extension frames: ALTSVC on stream 0 and on a stream, ORIGIN and
    // PRIORITY_UPDATE.
    frame::encode_altsvc(&mut out, StreamId::ZERO, b"http://a", b"h2=\":443\"").unwrap();
    frame::encode_altsvc(&mut out, one, b"", b"clear").unwrap();
    frame::encode_origin(&mut out, &[b"https://a", b"bad", b"http://b:8080"]).unwrap();
    frame::encode_priority_update(&mut out, one, b"u=1, i").unwrap();
    let mut large = out.clone();
    large[0] = 1;
    vec![out, large]
}

fn webdav_xml() -> Vec<Vec<u8>> {
    let documents: [&[u8]; 11] = [
        b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:propfind xmlns:D=\"DAV:\"><D:prop>\
          <D:getetag/><R:x xmlns:R=\"urn:r\"/></D:prop></D:propfind>",
        b"<propfind xmlns=\"DAV:\"><allprop/><include><supported-lock/></include></propfind>",
        b"<D:propertyupdate xmlns:D=\"DAV:\" xmlns:Z=\"urn:z\"><D:set><D:prop>\
          <Z:a Z:b=\"c\">t&amp;&#x41;<![CDATA[<x>]]></Z:a></D:prop></D:set>\
          <D:remove><D:prop><Z:d/></D:prop></D:remove></D:propertyupdate>",
        b"<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>\
          <D:locktype><D:write/></D:locktype><D:owner><D:href>u</D:href></D:owner></D:lockinfo>",
        b"<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/>\
          </D:locktype><D:lockscope><D:shared/></D:lockscope><D:depth>infinity</D:depth>\
          <D:timeout>Second-60</D:timeout><D:locktoken><D:href>urn:uuid:1</D:href>\
          </D:locktoken><D:lockroot><D:href>/a</D:href></D:lockroot></D:activelock>\
          </D:lockdiscovery></D:prop>",
        b"<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/a</D:href><D:propstat>\
          <D:prop><D:displayname>A</D:displayname></D:prop>\
          <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\
          <D:response><D:href>/b</D:href><D:status>HTTP/1.1 404 Not Found</D:status>\
          </D:response></D:multistatus>",
        b"<D:error xmlns:D=\"DAV:\"><D:lock-token-submitted><D:href>/a</D:href>\
          </D:lock-token-submitted></D:error>",
        b"<D:bind xmlns:D=\"DAV:\"><D:segment>s</D:segment><D:href>/x</D:href></D:bind>",
        b"<D:unbind xmlns:D=\"DAV:\"><D:segment>s</D:segment></D:unbind>",
        b"<D:rebind xmlns:D=\"DAV:\"><D:segment>t</D:segment><D:href>/y</D:href></D:rebind>",
        b"<D:supportedlock xmlns:D=\"DAV:\"><D:lockentry><D:lockscope><D:exclusive/>\
          </D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>",
    ];
    let mut seeds = Vec::new();
    for document in documents {
        for limits in [[0u8, 0], [0xff, 0xff]] {
            let mut seed = limits.to_vec();
            seed.extend_from_slice(document);
            seeds.push(seed);
        }
    }
    seeds
}

fn webdav_fields() -> Vec<Vec<u8>> {
    [
        &b"infinity"[..],
        b"Second-3600, Infinite",
        b"T",
        b"/a/b%20c",
        b"http://example.com/a",
        b"<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2>",
        b"1, 2, 3, <http://example.com/ext>, extended-mkcol",
        b"<http://example.com/a> (<urn:uuid:1> [\"etag\"]) (Not <DAV:no-lock>)",
        b"(<urn:uuid:1>) ([W/\"x\"])",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

fn negotiation_fields() -> Vec<Vec<u8>> {
    // An `Alternates`, then the parameters of a choice response: the list
    // flag, the override, the validator, location, list and variant
    // `Vary` and the variant's `ETag`.
    let mut choice = b"{\"a.html\" 1 {type text/html}}\0".to_vec();
    choice.extend_from_slice(&[1, 2]);
    for field in [
        &b"vlv"[..],
        b"a.html?x=1",
        b"negotiate, accept",
        b"cookie",
        b"W/\"e\"",
    ] {
        put_short_field(&mut choice, field);
    }
    let mut seeds: Vec<Vec<u8>> = [
        &b"application/json-patch+json, text/x-diff;charset=\"utf-8\""[..],
        b"vcdiff, diffe;q=0.5, gzip;x=\"a, b\", identity;q=0",
        b"vcdiff, gzip",
        b"trans, vlist, guess-small, 1.0, 2.5, *, x-a=b",
        b"choice, re-choose, x=\"y\"",
        b"accept-language, cookie",
        b"\"etag;vlv\"",
        b"colordepth=[4-6]",
        b"!textonly [blebber !wolx] colordepth=3;+0.7 x;-0.5",
        b"blex, !blebber, colordepth={5}, paper = A4, paper!=\"A2\", x=1;y=\"z\", *",
        b"{\"paper.1\" 0.9 {type text/html} {language en, fr}}, \
          {\"paper.2\" 0.7 {features tables;+2} {description \"Caf%C3%A9\" fr} {x-y z}}, \
          {\"fallback\"}, proxy-rvsa=\"1.0, 2.5\", x-ext",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect();
    seeds.push(choice);
    seeds
}
