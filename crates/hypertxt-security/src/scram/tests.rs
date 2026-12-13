//! The syntax of the SCRAM messages and of their HTTP parameters, without
//! a crypto provider.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use whitetext_core::auth::{Challenge, Credentials};

use super::message::{
    ServerFinalMessage, parse_client_final, parse_client_first, parse_server_final,
    parse_server_first, text,
};
use super::*;

#[test]
fn mechanisms() {
    assert_eq!(Mechanism::ScramSha256.scheme(), "SCRAM-SHA-256");
    assert_eq!(Mechanism::ScramSha1.scheme(), "SCRAM-SHA-1");
    assert_eq!(
        Mechanism::from_scheme("scram-sha-256"),
        Some(Mechanism::ScramSha256)
    );
    assert_eq!(
        Mechanism::from_scheme("SCRAM-SHA-1"),
        Some(Mechanism::ScramSha1)
    );
    assert_eq!(Mechanism::from_scheme("SCRAM-SHA-256-PLUS"), None);
    assert_eq!(Mechanism::from_scheme("Digest"), None);
    assert_eq!(Mechanism::ScramSha1.hash(), HashAlgorithm::Sha1);
}

#[test]
fn saslname_escaping() {
    assert_eq!(escape_saslname("a,b=c"), "a=2Cb=3Dc");
    assert_eq!(unescape_saslname("a=2Cb=3Dc").unwrap(), "a,b=c");
    assert_eq!(unescape_saslname("=3D=2C").unwrap(), "=,");
    for bad in ["", "a=", "a=2", "a=2c", "a=3d", "a=2D", "a==3D", "a\0b"] {
        assert_eq!(
            unescape_saslname(bad),
            Err(Error::InvalidUsername),
            "{bad:?}"
        );
    }
}

#[test]
fn username_profile() {
    assert_eq!(enforce_username("user").unwrap(), "user");
    // Case is preserved; the width mapping applies.
    assert_eq!(enforce_username("User").unwrap(), "User");
    assert_eq!(enforce_username("\u{ff35}ser").unwrap(), "User");
    // Userparts separated by spaces (RFC 8265 §3.1).
    assert_eq!(
        enforce_username("Juliet Capulet").unwrap(),
        "Juliet Capulet"
    );
    // More than one space between userparts, kept as received.
    assert_eq!(
        enforce_username("Juliet  Capulet").unwrap(),
        "Juliet  Capulet"
    );
    assert_eq!(enforce_username("a:b").unwrap(), "a:b");
    for bad in ["", " ", " user", "user ", "a  ", "us\u{0007}er", "\u{2163}"] {
        assert_eq!(
            enforce_username(bad),
            Err(Error::InvalidUsername),
            "{bad:?}"
        );
    }
}

#[test]
fn password_profile() {
    assert_eq!(enforce_password("pencil").unwrap().as_str(), "pencil");
    // Non-ASCII spaces become U+0020 (RFC 8265 §4.2.1).
    assert_eq!(enforce_password("a\u{00a0}b").unwrap().as_str(), "a b");
    assert_eq!(enforce_password(""), Err(Error::InvalidPassword));
    assert_eq!(enforce_password("a\u{0007}"), Err(Error::InvalidPassword));
}

#[test]
fn message_text() {
    let limits = Limits::default();
    assert_eq!(text(b"r=abc", &limits), Ok("r=abc"));
    assert_eq!(text(b"r=a\0c", &limits), Err(Error::Malformed));
    assert_eq!(text(b"r=\xff", &limits), Err(Error::Malformed));
    let long = vec![b'a'; limits.max_message_len + 1];
    assert_eq!(text(&long, &limits), Err(Error::TooLong));
    let fits = vec![b'a'; limits.max_message_len];
    assert!(text(&fits, &limits).is_ok());
}

#[test]
fn client_first_syntax() {
    let m = parse_client_first("n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL").unwrap();
    assert_eq!(m.gs2_header, "n,,");
    assert_eq!(m.authzid, None);
    assert_eq!(m.username, "user");
    assert_eq!(m.nonce, "fyko+d2lbbFgONRv9qkxdawL");
    assert_eq!(m.bare, "n=user,r=fyko+d2lbbFgONRv9qkxdawL");

    let m = parse_client_first("n,a=ad=2Cmin,n=us=3Der,r=x,q=ignored").unwrap();
    assert_eq!(m.gs2_header, "n,a=ad=2Cmin,");
    assert_eq!(m.authzid.as_deref(), Some("ad,min"));
    assert_eq!(m.username, "us=er");
    assert_eq!(m.bare, "n=us=3Der,r=x,q=ignored");

    assert_eq!(
        parse_client_first("p=tls-unique,,n=user,r=x").unwrap_err(),
        Error::ChannelBindingNotSupported
    );
    assert_eq!(
        parse_client_first("n,,m=ext,n=user,r=x").unwrap_err(),
        Error::ExtensionsNotSupported
    );
    assert_eq!(
        parse_client_first("n,,n=user,r=x,m=ext").unwrap_err(),
        Error::ExtensionsNotSupported
    );
    assert_eq!(
        parse_client_first("n,,n=us=er,r=x").unwrap_err(),
        Error::InvalidUsername
    );
    for bad in [
        "",
        "n",
        "n,",
        "n,,",
        "x,,n=user,r=x",
        "y,,n=user,r=x",
        "Y,,n=user,r=x",
        "n,b=x,n=user,r=x",
        "n,,r=x,n=user",
        "n,,n=user",
        "n,,n=user,r=",
        "n,,n=,r=x",
        "n,,n=user,r=a b",
        "n,,n=user,r=x,",
        "n,,n=user,r=x,,",
        "n,,n=user,r=x,1=y",
        "n,,n=user,r=x,ab",
        "n,,n=user,r=\u{e9}",
    ] {
        assert!(parse_client_first(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn server_first_syntax() {
    let limits = Limits::default();
    let m = parse_server_first("r=abcdef,s=QSXCR+Q6sek8bf92,i=4096", &limits).unwrap();
    assert_eq!(m.nonce, "abcdef");
    assert_eq!(m.salt, b"\x41\x25\xc2\x47\xe4\x3a\xb1\xe9\x3c\x6d\xff\x76");
    assert_eq!(m.iterations, 4096);
    assert!(parse_server_first("r=a,s=QQ==,i=4096,x=extension", &limits).is_ok());

    assert_eq!(
        parse_server_first("m=x,r=a,s=QQ==,i=4096", &limits).unwrap_err(),
        Error::ExtensionsNotSupported
    );
    for bad in [
        "r=a,s=QQ==",
        "s=QQ==,r=a,i=4096",
        "r=a,s=,i=4096",
        "r=a,s=QQ,i=4096",
        "r=a,s=Q Q=,i=4096",
        "r=a,s=QR==,i=4096",
        "r=a,s=QQ==,i=",
        "r=a,s=QQ==,i=0",
        "r=a,s=QQ==,i=04096",
        "r=a,s=QQ==,i=+4096",
        "r=a,s=QQ==,i=4096x",
        "r=a,s=QQ==,i=4096,",
        "e=other-error",
    ] {
        assert_eq!(
            parse_server_first(bad, &limits).unwrap_err(),
            Error::Malformed,
            "{bad:?}"
        );
    }
}

#[test]
fn iteration_bounds() {
    let limits = Limits::default();
    let msg = |i: &str| format!("r=a,s=QQ==,i={i}");
    for ok in ["4096", "1000000"] {
        assert!(parse_server_first(&msg(ok), &limits).is_ok());
    }
    for out in [
        "1",
        "4095",
        "1000001",
        "4294967295",
        "4294967296",
        "99999999999999",
    ] {
        assert_eq!(
            parse_server_first(&msg(out), &limits).unwrap_err(),
            Error::IterationCount,
            "{out}"
        );
    }
    let custom = Limits {
        min_iterations: 1,
        max_iterations: 10,
        ..Limits::DEFAULT
    };
    assert_eq!(
        parse_server_first(&msg("1"), &custom).unwrap().iterations,
        1
    );
    assert_eq!(
        parse_server_first(&msg("11"), &custom).unwrap_err(),
        Error::IterationCount
    );
}

#[test]
fn client_final_syntax() {
    let m = parse_client_final("c=biws,r=abc,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=").unwrap();
    assert_eq!(m.channel_binding, b"n,,");
    assert_eq!(m.nonce, "abc");
    assert_eq!(m.without_proof, "c=biws,r=abc");
    assert_eq!(m.proof.len(), 20);
    let m = parse_client_final("c=biws,r=abc,x=1,p=AAAA").unwrap();
    assert_eq!(m.without_proof, "c=biws,r=abc,x=1");

    assert_eq!(
        parse_client_final("c=biws,r=abc,m=1,p=AAAA").unwrap_err(),
        Error::ExtensionsNotSupported
    );
    for bad in [
        "c=biws,r=abc",
        "c=biws,p=AAAA",
        "r=abc,c=biws,p=AAAA",
        "c=biws,r=abc,p=AAA",
        "c=biws,r=abc,p=",
        "c=bi ws,r=abc,p=AAAA",
        "c=biws,r=abc,p=AAAA,x=1",
        "c=biws,r=abc,,p=AAAA",
    ] {
        assert!(parse_client_final(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn server_final_syntax() {
    match parse_server_final("v=rmF9pqV8S7suAoZWja4dJRkFsKQ=").unwrap() {
        ServerFinalMessage::Verifier(v) => assert_eq!(v.len(), 20),
        ServerFinalMessage::Error(_) => panic!("verifier expected"),
    }
    match parse_server_final("e=invalid-proof,x=1").unwrap() {
        ServerFinalMessage::Error(e) => assert_eq!(e, "invalid-proof"),
        ServerFinalMessage::Verifier(_) => panic!("error expected"),
    }
    for bad in ["", "v=", "v=AA", "r=abc", "v=AAAA,", "x=1,v=AAAA"] {
        assert!(parse_server_final(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        parse_server_final("v=AAAA,m=1").unwrap_err(),
        Error::ExtensionsNotSupported
    );
}

#[test]
fn server_error_values() {
    assert_eq!(Error::Malformed.server_error_value(), "invalid-encoding");
    assert_eq!(Error::InvalidProof.server_error_value(), "invalid-proof");
    assert_eq!(
        Error::ChannelBindingNotSupported.server_error_value(),
        "channel-binding-not-supported"
    );
    assert_eq!(
        Error::ChannelBindingMismatch.server_error_value(),
        "channel-bindings-dont-match"
    );
    assert_eq!(
        Error::ExtensionsNotSupported.server_error_value(),
        "extensions-not-supported"
    );
    assert_eq!(
        Error::InvalidUsername.server_error_value(),
        "invalid-username-encoding"
    );
    assert_eq!(Error::NonceMismatch.server_error_value(), "other-error");
}

/// The first challenges of RFC 7804 §5, unfolded.
#[test]
fn rfc7804_initial_challenges() {
    let scram_part = r#"SCRAM-SHA-256 realm="testrealm@example.com""#;
    let value = format!(
        "{}{}{scram_part}",
        r#"Digest realm="realm1@example.com", Digest realm="realm2@example.com", "#,
        r#"Digest realm="realm3@example.com", SCRAM-SHA-256 realm="realm3@example.com", "#,
    );
    let limits = Limits::default();
    let scram: Vec<ScramChallenge> = Challenge::parse_list(value.as_bytes())
        .unwrap()
        .iter()
        .filter_map(|c| ScramChallenge::parse(c, &limits).ok())
        .collect();
    assert_eq!(scram.len(), 2);
    assert_eq!(scram[1].mechanism, Mechanism::ScramSha256);
    assert_eq!(
        scram[1].realm.as_deref(),
        Some(&b"testrealm@example.com"[..])
    );
    assert_eq!(scram[1].sid, None);
    assert_eq!(scram[1].data, None);
    assert_eq!(
        scram[1].to_challenge().unwrap().to_header_value(),
        scram_part
    );
}

/// The reauthentication challenges of RFC 7804 §5.1, with the comma
/// between challenges that the RFC leaves out.
#[test]
fn rfc7804_reauthentication_challenges() {
    let second_part = r#"SCRAM-SHA-256 realm="testrealm2@example.com", sr=AAABBBCCCDDD, ttl=120"#;
    let value = format!(
        "{}{second_part}",
        r#"SCRAM-SHA-256 realm="testrealm@example.com", sr="%hvYDpWUa2RaTCAfuxFIlj)hNlF", "#,
    );
    let limits = Limits::default();
    let challenges = Challenge::parse_list(value.as_bytes()).unwrap();
    let first = ScramChallenge::parse(&challenges[0], &limits).unwrap();
    assert_eq!(first.sr.as_deref(), Some("%hvYDpWUa2RaTCAfuxFIlj)hNlF"));
    assert_eq!(first.ttl, None);
    let second = ScramChallenge::parse(&challenges[1], &limits).unwrap();
    assert_eq!(second.sr.as_deref(), Some("AAABBBCCCDDD"));
    assert_eq!(second.ttl, Some(120));
    assert!(!second.stale);
    assert_eq!(
        second.to_challenge().unwrap().to_header_value(),
        second_part
    );

    let mut stale = ScramChallenge::new(Mechanism::ScramSha1);
    stale.sr = Some(String::from("XYZ"));
    stale.stale = true;
    let header = stale.to_challenge().unwrap().to_header_value();
    assert_eq!(header, "SCRAM-SHA-1 sr=XYZ, stale=true");
    let parsed = Challenge::parse_list(b"SCRAM-SHA-1 sr=XYZ, stale=TRUE").unwrap();
    assert_eq!(ScramChallenge::parse(&parsed[0], &limits).unwrap(), stale);
    // `stale` is `true` or `false` (RFC 7804 §7), without regard to case.
    for (value, expected) in [("false", false), ("FALSE", false), ("True", true)] {
        let header = format!("SCRAM-SHA-1 sr=XYZ, stale={value}");
        let parsed = Challenge::parse_list(header.as_bytes()).unwrap();
        let challenge = ScramChallenge::parse(&parsed[0], &limits).unwrap();
        assert_eq!(challenge.stale, expected, "{value}");
    }
    for value in ["yes", "1", "\"\"", "truex", "t"] {
        let header = format!("SCRAM-SHA-1 sr=XYZ, stale={value}");
        let parsed = Challenge::parse_list(header.as_bytes()).unwrap();
        assert_eq!(
            ScramChallenge::parse(&parsed[0], &limits).unwrap_err(),
            Error::Malformed,
            "{value}"
        );
    }
}

#[test]
fn challenge_parameters() {
    let limits = Limits::default();
    let parse = |v: &str| {
        let c = Challenge::parse_list(v.as_bytes()).unwrap();
        ScramChallenge::parse(&c[0], &limits)
    };
    assert_eq!(
        parse("Basic realm=x").unwrap_err(),
        Error::UnsupportedMechanism
    );
    assert_eq!(parse("SCRAM-SHA-256 abc==").unwrap_err(), Error::Malformed);
    assert_eq!(parse("SCRAM-SHA-256 ttl=0").unwrap().ttl, Some(0));
    assert!(parse("SCRAM-SHA-256 unknown=1").is_ok());
    for bad in [
        "SCRAM-SHA-256 ttl=012",
        "SCRAM-SHA-256 ttl=1a",
        "SCRAM-SHA-256 ttl=4294967296",
        r#"SCRAM-SHA-256 sid="a b""#,
        r#"SCRAM-SHA-256 sr="a,b""#,
        r#"SCRAM-SHA-256 data="!!!!""#,
        r#"SCRAM-SHA-256 data="cg""#,
        r#"SCRAM-SHA-256 data="""#,
    ] {
        assert_eq!(parse(bad).unwrap_err(), Error::Malformed, "{bad}");
    }
    let mut c = ScramChallenge::new(Mechanism::ScramSha256);
    c.sid = Some(String::from("a b"));
    assert_eq!(c.to_challenge().unwrap_err(), Error::Malformed);
    let mut c = ScramChallenge::new(Mechanism::ScramSha256);
    c.sr = Some(String::from("a,b"));
    assert_eq!(c.to_challenge().unwrap_err(), Error::Malformed);
    let c = ScramChallenge::new(Mechanism::ScramSha256);
    assert_eq!(c.to_challenge().unwrap().to_header_value(), "SCRAM-SHA-256");
}

#[test]
fn data_size_limit() {
    let limits = Limits {
        max_message_len: 6,
        ..Limits::DEFAULT
    };
    let parse = |v: &str, limits: &Limits| {
        let c = Credentials::parse(v.as_bytes()).unwrap();
        ScramCredentials::parse(&c, limits)
    };
    // "n,,n=u" is 6 octets: 8 base64 characters.
    let ok = parse(r#"SCRAM-SHA-256 data="biwsbj11""#, &limits).unwrap();
    assert_eq!(ok.data, b"n,,n=u");
    assert_eq!(
        parse(r#"SCRAM-SHA-256 data="biwsbj11cw==""#, &limits).unwrap_err(),
        Error::TooLong
    );
    assert_eq!(
        ScramInfo::parse(br#"data="dj1BQUFBQUFB""#, &limits).unwrap_err(),
        Error::TooLong
    );
}

#[test]
fn credentials_parameters() {
    let limits = Limits::default();
    let parse = |v: &str| {
        let c = Credentials::parse(v.as_bytes()).unwrap();
        ScramCredentials::parse(&c, &limits)
    };
    let c = parse(r#"SCRAM-SHA-1 sid=s1, data="cj1h""#).unwrap();
    assert_eq!(c.mechanism, Mechanism::ScramSha1);
    assert_eq!(c.sid.as_deref(), Some("s1"));
    assert_eq!(c.data, b"r=a");
    assert_eq!(parse("SCRAM-SHA-1 sid=s1").unwrap_err(), Error::Malformed);
    assert_eq!(parse("SCRAM-SHA-1").unwrap_err(), Error::Malformed);
    assert_eq!(
        parse("Bearer abc").unwrap_err(),
        Error::UnsupportedMechanism
    );
    // Debug does not show the data.
    assert!(!format!("{c:?}").contains("r=a"));

    let mut built = ScramCredentials::new(Mechanism::ScramSha256, b"n,,n=u,r=x".to_vec());
    built.realm = Some(b"r".to_vec());
    let header = built.to_credentials().unwrap().to_header_value();
    assert_eq!(
        header,
        r#"SCRAM-SHA-256 realm="r", data="biwsbj11LHI9eA==""#
    );
}

#[test]
fn authentication_info_parameters() {
    let limits = Limits::default();
    let info = ScramInfo::parse(br#"sid=AAAABBBBCCCCDDDD, data="dj1BQUFB", x=y"#, &limits).unwrap();
    assert_eq!(info.sid.as_deref(), Some("AAAABBBBCCCCDDDD"));
    assert_eq!(info.data, b"v=AAAA");
    assert_eq!(
        info.to_header_value().unwrap(),
        "sid=AAAABBBBCCCCDDDD, data=dj1BQUFB"
    );
    assert_eq!(
        ScramInfo::parse(b"sid=AAAABBBBCCCCDDDD", &limits).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        ScramInfo::parse(b"data=a b", &limits).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        ScramInfo::new(b"v=AAAA".to_vec())
            .to_header_value()
            .unwrap(),
        "data=dj1BQUFB"
    );
}
