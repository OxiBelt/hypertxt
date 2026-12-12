//! Seeds of the Digest exchange of `sec_digest_auth`.

use crate::input::put_short_field;
use crate::sec_auth::put_u64;

/// An exchange seed: settings, then the strings.
#[derive(Clone, Copy)]
struct Seed<'s> {
    algorithms: u8,
    flags: u8,
    more: u8,
    now: u64,
    delta: u16,
    max_age: u16,
    requests: u8,
    downgrade: [u8; 4],
    realm: &'s str,
    user: &'s str,
    password: &'s str,
    wrong: &'s str,
    method: &'s str,
    uri: &'s str,
    cnonce: &'s str,
    info: &'s [u8],
}

impl Seed<'_> {
    fn encode(&self) -> Vec<u8> {
        let mut seed = vec![1, self.algorithms, 0, self.flags, self.more, 3];
        seed.extend_from_slice(&u16::MAX.to_be_bytes());
        put_u64(&mut seed, self.now);
        seed.extend_from_slice(&self.delta.to_be_bytes());
        seed.extend_from_slice(&self.max_age.to_be_bytes());
        seed.push(5);
        seed.extend_from_slice(&[0x5a; 16]);
        seed.push(self.requests - 1);
        seed.extend_from_slice(&self.downgrade);
        for field in [
            self.realm,
            self.user,
            self.password,
            self.wrong,
            self.method,
            self.uri,
            self.cnonce,
            "request body",
            "response body",
        ] {
            put_short_field(&mut seed, field.as_bytes());
        }
        seed.extend_from_slice(self.info);
        seed
    }
}

/// Seeds: exchanges with each algorithm, quality of protection, charset,
/// `userhash`, stored `H(A1)`, stale and future nonces, `nextnonce` and
/// downgrades.
pub(in crate::sec_auth) fn seeds() -> Vec<Vec<u8>> {
    let base = Seed {
        algorithms: 0b0000_0100,
        flags: 0b0000_0001,
        more: 0,
        now: 1_700_000_000,
        delta: 10,
        max_age: 300,
        requests: 1,
        downgrade: [2, 0, 0, 9],
        realm: "http-auth@example.org",
        user: "Mufasa",
        password: "Circle of Life",
        wrong: "Circle of life",
        method: "GET",
        uri: "/dir/index.html",
        cnonce: "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
        info: b"",
    };
    let seeds = [
        base,
        Seed {
            algorithms: 0b0011_1111,
            flags: 0b0101_0011,
            more: 0b0000_0111,
            requests: 3,
            info: b"rspauth=\"@R\", qop=auth-int, cnonce=\"@C\", nc=@N",
            ..base
        },
        Seed {
            algorithms: 0b0011_0000,
            flags: 0b0011_1101,
            more: 0b0001_0101,
            requests: 3,
            downgrade: [0, 0, 0, 1],
            realm: "api@example.org",
            user: "J\u{e4}s\u{f8}n Doe",
            password: "Secret, or not?",
            wrong: "Secret, or not? ",
            method: "POST",
            uri: "/doe.json",
            cnonce: "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v",
            info: b"rspauth=@R, qop=AUTH, cnonce=\"@C\", nc=@N, nextnonce=x",
            ..base
        },
        Seed {
            algorithms: 0b0000_1010,
            flags: 0b1100_1011,
            more: 0b0001_0011,
            requests: 2,
            downgrade: [4, 1, 3, 2],
            ..base
        },
        Seed {
            algorithms: 0b0000_0011,
            flags: 0b0100_0010,
            more: 0b0000_0010,
            downgrade: [0, 0, 4, 0],
            info: b"nextnonce=\"abc\"",
            ..base
        },
        Seed {
            algorithms: 0b0000_0001,
            flags: 0b0000_0001,
            ..base
        },
        // A new challenge without `userhash`, and one without `auth-int`
        // after an `auth-int` request, each the only downgrade.
        Seed {
            flags: 0b0000_1001,
            ..base
        },
        Seed {
            flags: 0b0000_0011,
            more: 0b0000_0010,
            ..base
        },
        Seed { delta: 400, ..base },
        Seed {
            more: 0b0000_1000,
            delta: 6,
            ..base
        },
        Seed {
            more: 0b0000_1000,
            delta: 5,
            now: 3,
            ..base
        },
        Seed {
            flags: 0b0000_0101,
            user: "a:b",
            ..base
        },
        Seed {
            flags: 0b0000_0101,
            user: "\u{FF2A}uliet  Capulet",
            password: "\u{2163}",
            wrong: "IV",
            ..base
        },
        Seed {
            method: "GET /",
            ..base
        },
        Seed { uri: "", ..base },
    ];
    seeds.iter().map(Seed::encode).collect()
}
