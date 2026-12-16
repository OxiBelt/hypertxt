//! Seeds of `sec_signatures`: the HMAC example of RFC 9421 Appendix B.2.5
//! and signatures over requests and responses covering each kind of
//! component.

use crate::input::{put_field, put_short_field};
use whitetext_core::encoding::BASE64;

/// The shared secret of the RFC 9421 examples (`test-shared-secret`,
/// Appendix B.1.5), a published test key.
const RFC_SHARED_SECRET: &str = concat!(
    "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBt",
    "bmHhIDi6pcl8jsasjlTMtDQ==",
);

/// The fields of the test request of RFC 9421 Appendix B.2.
const REQUEST_FIELDS: &str = concat!(
    "Host: example.com\n",
    "Date: Tue, 20 Apr 2021 02:07:55 GMT\n",
    "Content-Type: application/json\n",
    "Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+T",
    "aPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\n",
    "Content-Length: 18\n",
    "Example-Dict: a=1, b=2;x=1;y=2, c=(a b c)\n",
);

/// One seed.
struct Seed<'a> {
    flags: u8,
    method: &'a str,
    target: &'a str,
    authority: &'a str,
    status: u16,
    request: &'a str,
    response: &'a str,
    trailers: &'a str,
    signature_input: &'a str,
    signature: &'a str,
    key: &'a [u8],
    config: u8,
    now: u32,
    spec: &'a [u8],
    param_flags: u8,
    value: &'a str,
    policy: [u8; 3],
    tamper: u8,
}

impl Seed<'_> {
    fn bytes(&self) -> Vec<u8> {
        let mut out = vec![self.flags];
        put_short_field(&mut out, self.method.as_bytes());
        put_short_field(&mut out, self.target.as_bytes());
        put_short_field(&mut out, self.authority.as_bytes());
        out.extend_from_slice(&self.status.to_be_bytes());
        put_field(&mut out, self.request.as_bytes());
        put_field(&mut out, self.response.as_bytes());
        put_field(&mut out, self.trailers.as_bytes());
        put_field(&mut out, self.signature_input.as_bytes());
        put_field(&mut out, self.signature.as_bytes());
        put_short_field(&mut out, self.key);
        out.push(self.config);
        // The verification and fulfilment times of the fuzzed fields.
        out.extend_from_slice(&self.now.to_be_bytes());
        out.extend_from_slice(&(self.now - 7).to_be_bytes());
        // The round trip.
        put_short_field(&mut out, b"sig1");
        put_short_field(&mut out, self.spec);
        out.push(self.param_flags);
        put_short_field(&mut out, self.value.as_bytes());
        out.extend_from_slice(&self.now.to_be_bytes());
        out.extend_from_slice(&(-30i16).to_be_bytes());
        out.extend_from_slice(&300i16.to_be_bytes());
        out.extend_from_slice(&self.policy);
        out.push(self.tamper);
        out.extend_from_slice(&0x2345u16.to_be_bytes());
        out
    }
}

pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let secret = BASE64.decode(RFC_SHARED_SECRET.as_bytes()).unwrap();
    let rfc = Seed {
        flags: 0,
        method: "POST",
        target: "/foo?param=Value&Pet=dog",
        authority: "",
        status: 200,
        request: REQUEST_FIELDS,
        response: "",
        trailers: "",
        signature_input: concat!(
            "sig-b25=(\"date\" \"@authority\" \"content-type\")",
            ";created=1618884473;keyid=\"test-shared-secret\"",
        ),
        signature: "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:",
        key: &secret,
        config: 0,
        now: 1_618_884_480,
        spec: &[],
        param_flags: 0,
        value: "",
        policy: [0, 0, 0],
        tamper: 0,
    };
    let mut seeds = vec![rfc.bytes()];
    // Every derived component of a request, the query parameter, fields
    // with `sf`, `key` and `bs`, and every parameter.
    seeds.push(
        Seed {
            flags: 0x04 | 0x40,
            authority: "Example.COM:443",
            spec: &[
                0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 1, 9, 0, 10, 3, 11, 2, 12, 0x17,
            ],
            param_flags: 0x3f,
            value: "fz-key",
            policy: [0x0f, 40, 10],
            tamper: 3,
            ..rfc
        }
        .bytes(),
    );
    // A response with `@status`, request components with `req`, and
    // trailers; Ed25519.
    seeds.push(
        Seed {
            flags: 0x01 | 0x02 | 0x08 | 0x10 | 0x80,
            response: "Content-Type: application/json\nContent-Length: 23\n",
            trailers: "Expires: Wed, 21 Oct 2015 07:28:00 GMT\n",
            spec: &[8, 0, 0x80, 0, 0x85, 0, 9, 0, 13, 6, 14, 2, 15, 6, 0x87, 0],
            param_flags: 0x25,
            value: "n-1",
            policy: [0x22, 0, 30],
            tamper: 1,
            ..rfc
        }
        .bytes(),
    );
    // An absolute target, a small base length limit and a declared
    // Structured Field; the Signature-Input of RFC 9421 §4.3 with two
    // labels, the first signed again and verified, then its `@target-uri`
    // changed.
    seeds.push(
        Seed {
            flags: 0x20,
            method: "GET",
            target: "https://www.example.com/path?param=value&q=a+b%20c",
            signature_input: concat!(
                "sig1=(\"@method\" \"@target-uri\" \"@query-param\";name=\"q\")",
                ";created=1618884475;keyid=\"test-key-ecc-p256\", ",
                "proxy_sig=(\"signature\";key=\"sig1\" \"@authority\" \"forwarded\")",
                ";created=1618884480;alg=\"rsa-v1_5-sha256\"",
            ),
            signature: "sig1=:YWJj:, proxy_sig=:ZGVm:",
            // A 996-byte base length limit; the first field is a List.
            config: 0xf9,
            spec: &[],
            param_flags: 0x0c,
            value: "other",
            policy: [0x10, 0, 0],
            tamper: 1,
            ..rfc
        }
        .bytes(),
    );
    seeds
}

#[cfg(test)]
mod tests {
    use super::Seed;

    /// A component line that fits in the base of all components but not,
    /// with its own `@signature-params` line, in the base of it alone: the
    /// base fails with the error of the next component.
    #[test]
    fn a_component_alone_may_exceed_the_base_length_limit() {
        let request = format!("x-a: {}\n", "a".repeat(65_520));
        let seed = Seed {
            flags: 0,
            method: "GET",
            target: "/",
            authority: "",
            status: 200,
            request: &request,
            response: "",
            trailers: "",
            signature_input: "sig=(\"x-a\" \"x-b\")",
            signature: "",
            key: b"k",
            config: 0,
            now: 1_618_884_480,
            spec: &[],
            param_flags: 0,
            value: "",
            policy: [0, 0, 0],
            tamper: 0,
        };
        super::super::sec_signatures(&seed.bytes());
    }
}
