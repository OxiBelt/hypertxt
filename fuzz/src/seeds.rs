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
    ("core_encoding", crate::core_encoding, core_encoding),
    ("core_field", crate::core_field, core_field),
    ("core_semantics", crate::core_semantics, core_semantics),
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
    ("header_fields", crate::header_fields, header_fields),
    ("uri_templates", crate::uri_templates, uri_templates),
    ("json_formats", crate::json_formats, json_formats),
];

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
