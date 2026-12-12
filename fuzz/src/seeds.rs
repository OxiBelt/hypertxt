//! Starting inputs for each target, generated rather than committed.
//!
//! `cargo test` runs every harness over its seeds on the stable toolchain;
//! `cargo run --example seed_corpus` writes them to `corpus/<target>/` for
//! `cargo fuzz`. `scripts/fuzz/plan.py check` keeps [`TARGETS`] in step
//! with `targets.toml` and the `[[bin]]` targets of `Cargo.toml`.

use crate::input::put_short_field;

/// A target name, its harness and its seeds.
pub type Target = (&'static str, fn(&[u8]), fn() -> Vec<Vec<u8>>);

/// Every fuzz target.
pub const TARGETS: &[Target] = &[
    ("core_types", crate::core_types, core_types),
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
    ("webdav_xml", crate::webdav_xml, webdav_xml),
    ("webdav_fields", crate::webdav_fields, webdav_fields),
    (
        "negotiation_fields",
        crate::negotiation_fields,
        negotiation_fields,
    ),
];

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
    use hypertxt_h2::frame::{self, ErrorCode, Setting, SettingId, StreamId};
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
