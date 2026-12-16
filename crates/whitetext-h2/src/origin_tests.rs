use super::*;

#[test]
fn parses_and_normalizes() {
    assert_eq!(
        parse(b"HTTPS://Example.COM:443").as_deref(),
        Some("https://example.com")
    );
    assert_eq!(
        parse(b"http://example.com:8080").as_deref(),
        Some("http://example.com:8080")
    );
    assert_eq!(
        parse(b"https://[2001:DB8::1]:8443").as_deref(),
        Some("https://[2001:db8::1]:8443")
    );
    for bad in [
        &b"https://example.com/"[..],
        b"https://user@example.com",
        b"https://example.com:0",
        b"ftp://example.com",
        b"example.com",
        b"null",
        b"https://",
    ] {
        assert_eq!(parse(bad), None, "{:?}", String::from_utf8_lossy(bad));
    }
}

#[cfg(feature = "alt-svc")]
#[test]
fn serializes_like_alt_svc() {
    for (scheme, authority) in [
        ("https", "Example.com:443"),
        ("HTTP", "a.example:80"),
        ("https", "[::1]:8443"),
    ] {
        let scheme = Scheme::from_bytes(scheme.as_bytes()).unwrap();
        let authority = Authority::from_bytes(authority.as_bytes()).unwrap();
        assert_eq!(
            serialize(&scheme, &authority),
            whitetext_core::alt_svc::origin(&scheme, &authority)
        );
    }
}

#[cfg(feature = "origin-frame")]
mod origin_set {
    use super::super::*;
    use crate::frame::{
        FRAME_HEADER_LEN, Frame, FrameType, OriginFrame, StreamId, Unknown, decode_frame,
        encode_origin,
    };

    /// Encodes an `ORIGIN` frame with `origins` and `flags` and processes
    /// it.
    fn receive(set: &mut OriginSet, flags: u8, origins: &[&str]) -> bool {
        let mut bytes = Vec::new();
        let origins: Vec<&[u8]> = origins.iter().map(|o| o.as_bytes()).collect();
        encode_origin(&mut bytes, &origins).unwrap();
        bytes[4] = flags;
        let (_, frame) = decode_frame(&bytes, 1 << 24).unwrap();
        let Ok(Frame::Unknown(u)) = frame else {
            panic!("{frame:?}")
        };
        assert_eq!(u.header.frame_type, FrameType::ORIGIN);
        assert_eq!(u.header.stream_id, StreamId::ZERO);
        let u = Unknown {
            header: u.header,
            payload: &bytes[FRAME_HEADER_LEN..],
        };
        set.receive(&OriginFrame::decode(&u).unwrap().unwrap())
    }

    fn origins(set: &OriginSet) -> Vec<&str> {
        set.origins().collect()
    }

    #[test]
    fn initial_origins() {
        let set = OriginSet::new("https://Example.com:443").unwrap();
        assert_eq!(set.initial(), "https://example.com");
        assert!(OriginSet::new("https://192.0.2.1:8443").is_some());
        assert!(OriginSet::new("http://example.com").is_none());
        assert!(OriginSet::new("https://example.com/").is_none());
        let long = format!("https://{}", "a".repeat(300));
        assert!(OriginSet::new(&long).is_none());
    }

    #[test]
    fn frames_initialize_and_add() {
        let mut set = OriginSet::new("https://example.com").unwrap();
        assert!(!set.is_initialized());
        assert_eq!(set.contains("https://other.example"), None);
        assert!(origins(&set).is_empty());

        // A reserved flag: ignored, the set stays uninitialized.
        assert!(!receive(&mut set, 0x4, &["https://other.example"]));
        assert!(!set.is_initialized());

        // An empty frame limits the connection to the initial origin
        // (Appendix B); unknown flags past the reserved ones are fine.
        assert!(receive(&mut set, 0x10, &[]));
        assert_eq!(origins(&set), ["https://example.com"]);
        assert_eq!(set.contains("https://other.example"), Some(false));
        assert_eq!(set.contains("HTTPS://EXAMPLE.COM:443"), Some(true));

        // Entries that do not parse are skipped, the others added.
        let entries = [
            "https://Other.example",
            "not an origin",
            "https://other.example:443",
            "http://plain.example",
            "https://a.example/path",
        ];
        assert!(receive(&mut set, 0, &entries));
        assert_eq!(
            origins(&set),
            [
                "http://plain.example",
                "https://example.com",
                "https://other.example"
            ]
        );
        assert_eq!(set.contains("https://a.example"), Some(false));
    }

    #[test]
    fn misdirected_requests_remove_their_origin() {
        let mut set = OriginSet::new("https://example.com").unwrap();
        // Nothing to remove before initialization.
        assert!(!set.misdirected("https://example.com"));
        receive(&mut set, 0, &["https://other.example"]);
        assert!(set.misdirected("https://Other.example:443"));
        assert!(!set.misdirected("https://other.example"));
        assert!(set.misdirected("https://example.com"));
        assert_eq!(set.contains("https://example.com"), Some(false));
        assert!(set.is_initialized());
        // A later frame adds back.
        receive(&mut set, 0, &["https://example.com"]);
        assert_eq!(set.contains("https://example.com"), Some(true));
    }

    #[test]
    fn bounded() {
        let mut set = OriginSet::new("https://example.com").unwrap();
        let many: Vec<String> = (0..300).map(|i| format!("https://h{i}.example")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let long = format!("https://{}", "a".repeat(300));
        receive(&mut set, 0, &[&long]);
        assert_eq!(set.origins().count(), 1);
        receive(&mut set, 0, &refs);
        assert_eq!(set.origins().count(), OriginSet::MAX_ORIGINS);
        assert!(set.origins().all(|o| o.len() <= OriginSet::MAX_ORIGIN_LEN));
    }

    #[test]
    fn subsets() {
        let mut small = OriginSet::new("https://example.com").unwrap();
        let mut large = small.clone();
        assert!(!small.is_proper_subset_of(&large));
        receive(&mut small, 0, &[]);
        assert!(!small.is_proper_subset_of(&large));
        receive(&mut large, 0, &["https://other.example"]);
        assert!(small.is_proper_subset_of(&large));
        assert!(!large.is_proper_subset_of(&small));
        assert!(!small.is_proper_subset_of(&small.clone()));
    }
}
