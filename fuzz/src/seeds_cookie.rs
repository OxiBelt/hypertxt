//! Seeds of the cookie targets (`cookie_fields`, `cookie_jar`).

use crate::input::put_short_field;

fn with(selector: u8, rest: &[u8]) -> Vec<u8> {
    let mut out = vec![selector];
    out.extend_from_slice(rest);
    out
}

pub(crate) fn cookie_fields() -> Vec<Vec<u8>> {
    let mut lines = vec![2, 2];
    put_short_field(&mut lines, b"SID=31d4d96e407aad42; lang=en-US");
    put_short_field(&mut lines, b"$Version=1; =bare;; c=\"q\"");
    let mut server = vec![3, 0b0111_1111];
    for field in [
        &b"__Host-id"[..],
        b"a3fWa",
        b"Example.com",
        b"/",
        b"Partitioned",
    ] {
        put_short_field(&mut server, field);
    }
    server.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0x10, 0, 3]);
    vec![
        with(
            0,
            b"SID=31d4d96e407aad42; Path=/; Secure; HttpOnly; SameSite=Lax",
        ),
        with(
            0,
            b"lang=en-US; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Domain=.Example.com",
        ),
        with(
            0,
            b" a = b ; max-age=-1; max-age=12; samesite=bogus; Version=1; Comment=x",
        ),
        with(0, b"nameless; Path=relative"),
        with(1, b"Sun, 06 Nov 1994 08:49:37 GMT"),
        with(1, b"Sunday, 06-Nov-94 08:49:37 GMT"),
        with(1, b"6 nov 1994 8:49:37xyz"),
        lines,
        server,
    ]
}

/// A program step: operation, host index, path index, context flags,
/// and for stores a `Set-Cookie` line.
fn step(out: &mut Vec<u8>, op: u8, host: u8, path: u8, flags: u8, line: &[u8]) {
    out.extend_from_slice(&[op, host, path, flags]);
    if op % 4 < 2 {
        put_short_field(out, line);
    } else if op % 4 == 3 {
        out.push(line.first().copied().unwrap_or(0));
    }
}

pub(crate) fn cookie_jar() -> Vec<Vec<u8>> {
    let mut basic = vec![0];
    step(
        &mut basic,
        0,
        1,
        2,
        1,
        b"sid=1; Domain=example.com; Path=/; Secure",
    );
    step(&mut basic, 0, 1, 2, 0, b"lang=en; Max-Age=60");
    step(&mut basic, 0, 1, 2, 0, b"__Host-x=1; Secure; Path=/");
    step(&mut basic, 2, 2, 0, 1, b"");
    step(&mut basic, 3, 0, 0, 0, &[100]);
    step(&mut basic, 2, 1, 2, 0, b"");
    let mut same_site = vec![1];
    step(&mut same_site, 0, 0, 0, 3, b"none=1; SameSite=None; Secure");
    step(&mut same_site, 0, 0, 0, 7, b"strict=1; SameSite=Strict");
    step(&mut same_site, 1, 0, 0, 1, b"default=1");
    step(&mut same_site, 2, 0, 0, 15, b"");
    step(&mut same_site, 2, 0, 0, 19, b"");
    step(&mut same_site, 0x83, 0, 0, 0, b"");
    let mut eviction = vec![0];
    for (i, name) in [b"a", b"b", b"c", b"d", b"e", b"f"].iter().enumerate() {
        let line = [
            &name[..],
            b"=1; Path=/",
            if i % 2 == 0 { b"; Secure" } else { b"" },
        ]
        .concat();
        step(&mut eviction, 0, 4, 0, 1, &line);
    }
    step(&mut eviction, 0, 5, 0, 0, b"ip=1; Domain=192.0.2.1");
    step(&mut eviction, 0, 6, 0, 0, b"v6=1");
    step(&mut eviction, 2, 4, 0, 1, b"");
    vec![basic, same_site, eviction]
}
