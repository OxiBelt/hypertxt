//! `core_alt_svc`: the `Alt-Svc` field and the alternative service cache
//! of `whitetext_core::alt_svc` (RFC 7838).
//!
//! The first byte selects a clock and an age, the rest is a field value
//! whose lines are split at line feeds. A value that parses holds
//! alternatives with a protocol and a bounded `ma`, and writes back to
//! text that parses to the same value, read whole or as field lines.
//! Feeding it to a small cache keeps the cache within its bounds, with
//! distinct alternatives, and only fresh alternatives are returned.

use whitetext_core::alt_svc::{AltSvc, Alternative, Cache};

/// The `core_alt_svc` fuzz target.
pub fn core_alt_svc(data: &[u8]) {
    let Some((&selector, value)) = data.split_first() else {
        return;
    };
    let parsed = AltSvc::parse(value);
    if let Ok(alt_svc) = &parsed {
        check(alt_svc);
    }
    let lines: Vec<&[u8]> = value.split(|&b| b == b'\n').collect();
    if let Ok(alt_svc) = AltSvc::parse_lines(lines.iter().copied()) {
        check(&alt_svc);
        let now = u64::from(selector >> 4) * 1000;
        let age = u64::from(selector & 15) * 100;
        let mut cache = Cache::new(2);
        for origin in ["http://a", "http://b", "http://c", "http://a"] {
            cache.update(origin, &alt_svc, now, age);
            assert!(cache.len() <= 2);
            assert!(cache.entries(origin).len() <= Cache::MAX_ALTERNATIVES);
            for entry in cache.entries(origin) {
                assert!(entry.expires > now);
            }
            assert!(cache.get(origin, now).count() <= cache.entries(origin).len());
            let entries = cache.entries(origin);
            for (i, a) in entries.iter().enumerate() {
                for b in &entries[i + 1..] {
                    let (a, b) = (&a.alternative, &b.alternative);
                    assert!(
                        (a.protocol(), a.host(), a.port()) != (b.protocol(), b.host(), b.port())
                    );
                }
            }
        }
        cache.network_changed();
        for origin in ["http://a", "http://b", "http://c"] {
            assert!(
                cache
                    .entries(origin)
                    .iter()
                    .all(|e| e.alternative.persist())
            );
        }
        cache.purge(u64::MAX);
        assert!(cache.is_empty());
    }
}

fn check(alt_svc: &AltSvc) {
    if let AltSvc::Alternatives(list) = alt_svc {
        assert!(!list.is_empty());
        for alternative in list {
            assert!(!alternative.protocol().is_empty());
            assert!(alternative.protocol().len() <= Alternative::MAX_LEN);
            assert!(
                alternative
                    .host()
                    .is_none_or(|h| h.len() <= Alternative::MAX_LEN)
            );
            assert_ne!(alternative.port(), 0);
            assert!(alternative.max_age() <= Alternative::MAX_MAX_AGE);
        }
    }
    let text = alt_svc.serialize().expect("a parsed value writes");
    assert_eq!(AltSvc::parse(text.as_bytes()).as_ref(), Ok(alt_svc));
    assert!(alt_svc.to_header_value().is_ok());
}
