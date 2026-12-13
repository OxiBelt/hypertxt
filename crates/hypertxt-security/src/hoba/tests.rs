//! The syntax of HOBA values, without a crypto provider.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use whitetext_core::auth::{Challenge, Credentials};

use super::*;

/// The `kid`, challenge and nonce of RFC 7486 Appendix B.
const KID: &str = "vesscamS2Kze4FFOg3e2UyCJPhuQ6_3_gzN-k_L6t3w";
const CHALLENGE: &str = "pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=";
const NONCE: &str = "Pm3yUW-sW5Q";

#[test]
fn algorithms() {
    assert_eq!(Algorithm::RsaSha256.number(), 0);
    assert_eq!(Algorithm::RsaSha1.number(), 1);
    assert_eq!(Algorithm::from_number(0), Some(Algorithm::RsaSha256));
    assert_eq!(Algorithm::from_number(1), Some(Algorithm::RsaSha1));
    assert_eq!(Algorithm::from_number(2), None);
    assert_eq!(
        Algorithm::RsaSha1.signature_algorithm(),
        SignatureAlgorithm::RsaPkcs1v15Sha1
    );
    assert_eq!(
        Algorithm::from_signature_algorithm(SignatureAlgorithm::RsaPkcs1v15Sha256),
        Some(Algorithm::RsaSha256)
    );
    assert_eq!(
        Algorithm::from_signature_algorithm(SignatureAlgorithm::RsaPssSha512),
        None
    );
    assert_eq!(
        Algorithm::from_signature_algorithm(SignatureAlgorithm::Ed25519),
        None
    );
}

/// The blob of RFC 7486 Appendix B: no realm, so its length is 0.
#[test]
fn to_be_signed_appendix_b() {
    let tbs = to_be_signed(
        NONCE,
        Algorithm::RsaSha256,
        "https://example.com:443",
        None,
        KID,
        CHALLENGE,
    )
    .unwrap();
    assert_eq!(
        tbs,
        format!("11:{NONCE}1:023:https://example.com:4430:43:{KID}44:{CHALLENGE}").as_bytes()
    );
    // An empty realm is the same as none.
    let empty = to_be_signed(
        NONCE,
        Algorithm::RsaSha256,
        "https://example.com:443",
        Some(b""),
        KID,
        CHALLENGE,
    )
    .unwrap();
    assert_eq!(empty, tbs);
}

/// Each field is preceded by its length in octets, the algorithm by its
/// number (RFC 7486 §2, the `ABCD` example).
#[test]
fn to_be_signed_fields() {
    let tbs = to_be_signed(
        "ABCD",
        Algorithm::RsaSha1,
        "http://[2001:db8::1]:8080",
        Some("réalm".as_bytes()),
        "k",
        "c",
    )
    .unwrap();
    assert_eq!(
        tbs,
        "4:ABCD1:125:http://[2001:db8::1]:80806:réalm1:k1:c".as_bytes()
    );
}

#[test]
fn to_be_signed_refuses_bad_fields() {
    let tbs = |nonce: &str, origin: &str, kid: &str, challenge: &str| {
        to_be_signed(nonce, Algorithm::RsaSha256, origin, None, kid, challenge)
    };
    let origin = "https://example.com:443";
    assert_eq!(tbs("", origin, "k", "c"), Err(Error::Malformed));
    assert_eq!(tbs("a/b", origin, "k", "c"), Err(Error::Malformed));
    assert_eq!(tbs("a.b", origin, "k", "c"), Err(Error::Malformed));
    assert_eq!(tbs("n", origin, "k+", "c"), Err(Error::Malformed));
    assert_eq!(tbs("n", origin, "k", "c.d"), Err(Error::Malformed));
    assert_eq!(tbs("n", origin, "k", ""), Err(Error::Malformed));
    let long = "a".repeat(MAX_FIELD_LEN + 1);
    assert_eq!(tbs(&long, origin, "k", "c"), Err(Error::TooLong));
    assert_eq!(tbs("n", origin, &long, "c"), Err(Error::TooLong));
    assert_eq!(tbs("n", origin, "k", &long), Err(Error::TooLong));
    let long_realm = vec![b'r'; MAX_FIELD_LEN + 1];
    assert_eq!(
        to_be_signed(
            "n",
            Algorithm::RsaSha256,
            origin,
            Some(&long_realm),
            "k",
            "c"
        ),
        Err(Error::TooLong)
    );
}

#[test]
fn origins() {
    for (input, normalized) in [
        (
            "https://www.example.com:8080",
            "https://www.example.com:8080",
        ),
        ("http://example.com:80", "http://example.com:80"),
        ("web+app://h:1", "web+app://h:1"),
        ("https://[::1]:443", "https://[::1]:443"),
        ("https://192.0.2.1:65535", "https://192.0.2.1:65535"),
        ("https://example.com:0", "https://example.com:0"),
        // RFC 6454 §6.2: the scheme and host are lowercase.
        ("HTTPS://WWW.Example.COM:443", "https://www.example.com:443"),
        ("Web+App://H:1", "web+app://h:1"),
        ("https://[2001:DB8::A]:443", "https://[2001:db8::a]:443"),
        (
            "https://[::ffff:192.0.2.1]:443",
            "https://[::ffff:192.0.2.1]:443",
        ),
        (
            "https://xn--bcher-kva.example:443",
            "https://xn--bcher-kva.example:443",
        ),
        // RFC 5952 §4: IPv6 literals in their canonical form, whatever
        // form of RFC 4291 §2.2 they come in.
        ("https://[0:0:0:0:0:0:0:1]:443", "https://[::1]:443"),
        (
            "https://[2001:0DB8:0::0001]:443",
            "https://[2001:db8::1]:443",
        ),
        (
            "https://[2001:db8:0:0:1:0:0:1]:443",
            "https://[2001:db8::1:0:0:1]:443",
        ),
        (
            "https://[2001:0:0:1:0:0:0:1]:443",
            "https://[2001:0:0:1::1]:443",
        ),
        (
            "https://[2001:db8::1:1:1:1:1]:443",
            "https://[2001:db8:0:1:1:1:1:1]:443",
        ),
        ("https://[::]:443", "https://[::]:443"),
        // RFC 5952 §5: IPv4-mapped addresses in mixed notation.
        (
            "https://[::FFFF:C000:0201]:443",
            "https://[::ffff:192.0.2.1]:443",
        ),
        (
            "https://[2001:db8::192.0.2.1]:443",
            "https://[2001:db8::c000:201]:443",
        ),
        // A trailing dot is kept: it names another origin.
        ("https://example.com.:443", "https://example.com.:443"),
    ] {
        assert_eq!(
            normalize_origin(input).as_deref(),
            Ok(normalized),
            "{input}"
        );
    }
    for bad in [
        "https://example.com",
        "https://example.com:",
        "https://example.com:443/",
        "https://example.com:443/foo",
        "https://user@example.com:443",
        "https://:443",
        "https//example.com:443",
        "://example.com:443",
        "1https://example.com:443",
        "https://exa mple.com:443",
        "https://example.com:44a",
        "https://example.com:123456",
        "https://example.com?:443",
        // Leading zeros, or above 65535.
        "https://example.com:0443",
        "https://example.com:00",
        "https://example.com:65536",
        "https://example.com:99999",
        // A `:` in the host outside an IPv6 literal.
        "https://::1:443",
        "https://a:b:443",
        "https://example.com:443:443",
        // IPv6 literals: brackets, hexadecimal, and a port.
        "https://[::1]",
        "https://[::1]443",
        "https://[::1]:",
        "https://[::g]:443",
        "https://[]:443",
        "https://[example.com]:443",
        "https://[::1:443",
        "https://::1]:443",
        "https://a[::1]:443",
        // Not IPv6 addresses.
        "https://[:]:443",
        "https://[:::]:443",
        "https://[1:2:3:4:5:6:7:8:9]:443",
        "https://[1::2::3]:443",
        "https://[12345::1]:443",
        "https://[::1.2.3]:443",
        // Zone identifiers and percent-encoding.
        "https://[fe80::1%25eth0]:443",
        "https://[fe80::1%eth0]:443",
        "https://ex%61mple.com:443",
        "https://%:443",
        // Non-ASCII hosts go as A-labels.
        "https://b\u{fc}cher.example:443",
    ] {
        assert_eq!(normalize_origin(bad), Err(Error::InvalidOrigin), "{bad}");
    }
    let long = format!("https://{}:443", "a".repeat(MAX_FIELD_LEN));
    assert_eq!(normalize_origin(&long), Err(Error::TooLong));
}

#[test]
fn to_be_signed_normalizes_the_origin() {
    let blob = |origin| to_be_signed("n", Algorithm::RsaSha256, origin, None, "kid", "abc");
    let canonical = blob("https://example.com:443").unwrap();
    assert_eq!(blob("HTTPS://Example.Com:443").unwrap(), canonical);
    assert_eq!(blob("https://example.com:0443"), Err(Error::InvalidOrigin));
    // Two forms of one IPv6 address sign the same octets.
    assert_eq!(
        blob("https://[2001:DB8:0:0::1]:443").unwrap(),
        blob("https://[2001:db8::1]:443").unwrap()
    );
}

#[test]
fn challenge_parameters() {
    let parsed = Challenge::parse_list(
        br#"Basic realm="x", HOBA challenge="abc_-=", max-age=10, realm="hoba realm", x=y"#,
    )
    .unwrap();
    assert_eq!(HobaChallenge::parse(&parsed[0]), Err(Error::NotHoba));
    let challenge = HobaChallenge::parse(&parsed[1]).unwrap();
    assert_eq!(challenge.challenge(), "abc_-=");
    assert_eq!(challenge.max_age(), 10);
    assert_eq!(challenge.realm(), Some(&b"hoba realm"[..]));
    assert_eq!(
        challenge.to_challenge().unwrap().to_header_value(),
        r#"HOBA challenge="abc_-=", max-age=10, realm="hoba realm""#
    );

    let parse = |v: &str| HobaChallenge::parse(&Challenge::parse_list(v.as_bytes()).unwrap()[0]);
    assert_eq!(
        parse("HOBA challenge=abc, max-age=0").unwrap(),
        HobaChallenge::with_challenge("abc", 0).unwrap()
    );
    for bad in [
        "HOBA",
        "HOBA abc==",
        "HOBA max-age=10",
        "HOBA challenge=abc",
        "HOBA challenge=abc, max-age=-1",
        "HOBA challenge=abc, max-age=1.5",
        "HOBA challenge=abc, max-age=4294967296",
        r#"HOBA challenge="a.b", max-age=1"#,
        r#"HOBA challenge="", max-age=1"#,
        r#"HOBA challenge="a b", max-age=1"#,
    ] {
        assert_eq!(parse(bad), Err(Error::Malformed), "{bad}");
    }
    let long = format!(
        "HOBA challenge={}, max-age=1",
        "a".repeat(MAX_FIELD_LEN + 1)
    );
    assert_eq!(parse(&long), Err(Error::TooLong));
    let long = format!(
        r#"HOBA challenge=a, max-age=1, realm="{}""#,
        "a".repeat(MAX_FIELD_LEN + 1)
    );
    assert_eq!(parse(&long), Err(Error::TooLong));
    assert_eq!(
        HobaChallenge::with_challenge("abc", 1)
            .unwrap()
            .with_realm(b"a\nb"),
        Err(Error::Malformed)
    );
}

#[test]
fn client_result_syntax() {
    let sig = "VD-0LGVBVEVjfq4xEd35FjnOrIqzJ2OQMx5w8E52dgVvxFD6R0ryEsHcD31ykh0i";
    let value = format!("{KID}.{CHALLENGE}.{NONCE}.{sig}");
    let result = ClientResult::parse(value.as_bytes()).unwrap();
    assert_eq!(result.kid(), KID);
    assert_eq!(result.challenge(), CHALLENGE);
    assert_eq!(result.nonce(), NONCE);
    assert_eq!(result.signature().len(), 48);
    assert_eq!(result.encode(), value);
    let credentials = result.to_credentials().unwrap().to_header_value();
    assert_eq!(credentials, format!(r#"HOBA result="{value}""#).as_str());
    let back = ClientResult::from_credentials(&Credentials::parse(credentials.as_bytes()).unwrap());
    assert_eq!(back.unwrap(), result);
    // Debug shows the kid only.
    assert!(!format!("{result:?}").contains(NONCE));

    // A padded signature decodes too, and is written back without padding.
    let padded = ClientResult::parse(b"k.c.n.AAE=").unwrap();
    assert_eq!(padded.signature(), [0, 1]);
    assert_eq!(padded.encode(), "k.c.n.AAE");
}

#[test]
fn client_result_refuses_bad_values() {
    for bad in [
        "",
        "k.c.n",
        "k.c.n.s.x",
        ".c.n.AAAA",
        "k..n.AAAA",
        "k.c..AAAA",
        "k.c.n.",
        "k/.c.n.AAAA",
        "k.c.n/.AAAA",
        "k.c d.n.AAAA",
        "k.c.n.AA/A",
        "k.c.n.AA+A",
        // Not canonical base64url: unused bits set, padding wrong.
        "k.c.n.AAF",
        "k.c.n.AAE==",
        "k.c.n.AA=E",
        "k.c.n.A",
    ] {
        assert_eq!(
            ClientResult::parse(bad.as_bytes()),
            Err(Error::Malformed),
            "{bad}"
        );
    }
    assert_eq!(ClientResult::parse(b"k.c.n.\xff"), Err(Error::Malformed));
    let long = format!("k.c.n.{}", "A".repeat(MAX_RESULT_LEN));
    assert_eq!(ClientResult::parse(long.as_bytes()), Err(Error::TooLong));
    let long_sig = format!("k.c.n.{}", "A".repeat(1368));
    assert_eq!(
        ClientResult::parse(long_sig.as_bytes()),
        Err(Error::TooLong)
    );
    let long_kid = format!("{}.c.n.AAAA", "k".repeat(MAX_FIELD_LEN + 1));
    assert_eq!(
        ClientResult::parse(long_kid.as_bytes()),
        Err(Error::TooLong)
    );

    let parse =
        |v: &str| ClientResult::from_credentials(&Credentials::parse(v.as_bytes()).unwrap());
    assert_eq!(parse("Basic result=k.c.n.AAAA"), Err(Error::NotHoba));
    assert_eq!(parse("HOBA k.c.n.AAAA"), Err(Error::Malformed));
    assert_eq!(parse("HOBA other=k.c.n.AAAA"), Err(Error::Malformed));
    assert!(parse("HOBA result=k.c.n.AAAA").is_ok());
}

#[test]
fn hobareg() {
    assert_eq!(HOBAREG.as_str(), "hobareg");
    assert_eq!(Hobareg::parse(b"regok"), Hobareg::RegOk);
    assert_eq!(Hobareg::parse(b" RegOK "), Hobareg::RegOk);
    assert_eq!(Hobareg::parse(b"reginwork"), Hobareg::RegInWork);
    // Lists and invalid values read as `reginwork`.
    assert_eq!(Hobareg::parse(b"regok, regok"), Hobareg::RegInWork);
    assert_eq!(Hobareg::parse(b"yes"), Hobareg::RegInWork);
    assert_eq!(Hobareg::parse(b""), Hobareg::RegInWork);
    assert_eq!(Hobareg::RegOk.as_str(), "regok");
    assert_eq!(Hobareg::RegInWork.as_str(), "reginwork");
}

#[test]
fn getchal_body() {
    assert_eq!(
        parse_getchal_body(b"  w1d7yyrTbNcE5qjTjj2y6PbY\r\nJ7KJXr-FCFmzsS4uSGk\n").unwrap(),
        "w1d7yyrTbNcE5qjTjj2y6PbYJ7KJXr-FCFmzsS4uSGk"
    );
    assert_eq!(parse_getchal_body(b" \n"), Err(Error::Malformed));
    assert_eq!(parse_getchal_body(b"a.b"), Err(Error::Malformed));
    assert_eq!(parse_getchal_body(b"\xffab"), Err(Error::Malformed));
    let long = vec![b'a'; MAX_FIELD_LEN + 1];
    assert_eq!(parse_getchal_body(&long), Err(Error::TooLong));
    let mut fits = vec![b'a'; MAX_FIELD_LEN];
    assert_eq!(parse_getchal_body(&fits).unwrap().len(), MAX_FIELD_LEN);
    // Non-ASCII octets are refused at once, even at the length limit.
    fits.truncate(MAX_FIELD_LEN - 1);
    fits.push(0xc3);
    assert_eq!(parse_getchal_body(&fits), Err(Error::Malformed));
    fits.pop();
    fits.extend_from_slice("\u{e9}".as_bytes());
    assert_eq!(parse_getchal_body(&fits), Err(Error::Malformed));
    assert_eq!(WELL_KNOWN_GETCHAL, "/.well-known/hoba/getchal");
    assert_eq!(WELL_KNOWN_REGISTER, "/.well-known/hoba/register");
    assert_eq!(WELL_KNOWN_LOGOUT, "/.well-known/hoba/logout");
}

#[test]
fn errors_display() {
    assert_eq!(
        format!("{}", Error::Expired),
        String::from("HOBA: challenge expired")
    );
    assert_eq!(
        format!("{}", Error::Crypto(CryptoError::BadSignature)),
        "HOBA: signature verification failed"
    );
}
