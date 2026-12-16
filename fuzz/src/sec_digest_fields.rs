//! `sec_digest_fields`: the Digest Fields of
//! `whitetext_security::digest_fields` (RFC 9530).
//!
//! The first byte chooses the mode.
//!
//! - Fields: a candidate selector, data to digest, then a field value;
//!   one with a line feed never parses and is read instead as two field
//!   lines, split at the first line feed, whose combination is the value
//!   checked. Read as a `Content-Digest` and as a `Want-Content-Digest`
//!   field, the value holds one entry per registered key of its
//!   Dictionary, with that member's value; it writes back (whole, and
//!   split into two lines) to a value that parses equal. `verify`
//!   against digests of the data agrees with an oracle: a mismatch in any
//!   supported algorithm fails, deprecated digests never match, and the
//!   matched and unchecked algorithms are those of the field in order; a
//!   field whose supported digests have the right lengths verifies against
//!   those digests. `preferred` and `preferred_among` pick a supported,
//!   acceptable algorithm of highest preference, `sha-512` on a tie.
//! - Digests: algorithms, preferences, piece sizes, a byte to change, then
//!   data. `DigestHasher::new` fails exactly for no algorithm or a
//!   deprecated one; the hasher fed the data in pieces gives the digests
//!   of one call, which are the provider's hashes of the data; their
//!   field, whole or split into two lines, parses to the same digests and
//!   verifies completely; data with one byte changed, or a field with one
//!   digest changed, fails with a mismatch of the right algorithm. The
//!   preferences build a `Want-*` field that writes back to a value that
//!   parses equal.

use crate::input::{Input, put_short_field};
use crate::split;
use whitetext_core::sf::{BareItem, Dictionary, Key, ListEntry};
use whitetext_security::crypto::rustcrypto;
use whitetext_security::digest_fields::{
    Algorithm, DigestField, DigestHasher, Digests, Error, FieldError, MAX_PREFERENCE, VerifyError,
    WantDigest,
};

/// The `sec_digest_fields` fuzz target.
pub fn sec_digest_fields(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        digests(&mut input);
    } else {
        fields(&mut input);
    }
}

/// The supported algorithms the bits of `selector` choose; both when it
/// chooses none.
fn candidates(selector: u8) -> Vec<Algorithm> {
    let chosen: Vec<Algorithm> = Algorithm::SUPPORTED
        .iter()
        .enumerate()
        .filter(|(i, _)| selector & (1 << i) != 0)
        .map(|(_, &a)| a)
        .collect();
    if chosen.is_empty() {
        Algorithm::SUPPORTED.to_vec()
    } else {
        chosen
    }
}

/// The Dictionary key of `algorithm`.
fn key(algorithm: Algorithm) -> Key {
    Key::new(algorithm.key()).unwrap()
}

/// A `Content-Digest` value of `entries`, built independently of the
/// library's writer.
fn digest_value(entries: &[(Algorithm, Vec<u8>)]) -> String {
    let dict: Dictionary = entries
        .iter()
        .map(|(a, d)| (key(*a), ListEntry::from(BareItem::ByteSequence(d.clone()))))
        .collect();
    dict.serialize().unwrap()
}

fn fields(input: &mut Input<'_>) {
    let selector = input.byte();
    let data = input.short_field();
    let text = input.rest();
    let lines = text
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| (&text[..i], &text[i + 1..]));
    // Two field lines are checked as their combination (RFC 9110 §5.3).
    let combined;
    let value = match lines {
        Some((a, b)) => {
            assert!(matches!(
                DigestField::parse(text),
                Err(FieldError::Parse(_))
            ));
            assert!(matches!(WantDigest::parse(text), Err(FieldError::Parse(_))));
            combined = [a, b", ", b].concat();
            &combined[..]
        }
        None => text,
    };
    let dict = Dictionary::parse(value);
    digest_field(value, lines, dict.as_ref().ok(), data, selector);
    want_field(value, lines, dict.as_ref().ok(), selector);
}

/// The registered members of `dict`, in order.
fn registered(dict: &Dictionary) -> Vec<(Algorithm, &ListEntry)> {
    dict.iter()
        .filter_map(|(k, v)| Some((Algorithm::from_key(k.as_str())?, v)))
        .collect()
}

/// Checks the `Content-Digest` field `value`, sent as `lines` when there
/// are two, against its Dictionary `dict`.
fn digest_field(
    value: &[u8],
    lines: Option<(&[u8], &[u8])>,
    dict: Option<&Dictionary>,
    data: &[u8],
    selector: u8,
) {
    let parsed = match lines {
        Some((a, b)) => DigestField::parse_lines([a, b]),
        None => DigestField::parse(value),
    };
    let Some(dict) = dict else {
        assert!(matches!(parsed, Err(FieldError::Parse(_))));
        return;
    };
    let members = registered(dict);
    let field = match parsed {
        Ok(field) => field,
        Err(FieldError::InvalidMember(algorithm)) => {
            // The first registered member that is not a Byte Sequence.
            let bad = members.iter().find(|(_, m)| {
                m.as_item()
                    .and_then(|i| i.bare_item.as_byte_sequence())
                    .is_none()
            });
            assert_eq!(bad.map(|(a, _)| *a), Some(algorithm));
            return;
        }
        Err(e) => panic!("a Dictionary that parses failed with {e:?}"),
    };
    let entries: Vec<(Algorithm, Vec<u8>)> = field.iter().map(|(a, d)| (a, d.to_vec())).collect();
    assert_eq!(entries.len(), members.len());
    assert_eq!(field.len(), entries.len());
    assert_eq!(field.is_empty(), entries.is_empty());
    for ((a, d), (b, member)) in entries.iter().zip(&members) {
        assert_eq!(a, b);
        let item = member.as_item().unwrap();
        assert_eq!(item.bare_item.as_byte_sequence(), Some(d.as_slice()));
        assert_eq!(field.get(*a), Some(d.as_slice()));
    }
    assert!(field.algorithms().eq(entries.iter().map(|(a, _)| *a)));
    let supported: Vec<&(Algorithm, Vec<u8>)> =
        entries.iter().filter(|(a, _)| a.is_supported()).collect();
    assert_eq!(field.has_supported(), !supported.is_empty());

    // What parses writes back to a value that parses equal, whole and in
    // two field lines.
    let value = digest_value(&entries);
    assert_eq!(DigestField::parse(value.as_bytes()).unwrap(), field);
    let cut = usize::from(selector >> 2) % (entries.len() + 1);
    let (first, second) = entries.split_at(cut);
    let two = [digest_value(first), digest_value(second)];
    if !first.is_empty() && !second.is_empty() {
        assert_eq!(DigestField::parse_lines(&two).unwrap(), field);
    }

    // Verification against digests of `data` agrees with an oracle.
    let provider = rustcrypto::provider();
    let algorithms = candidates(selector);
    let computed = Digests::compute(provider, &algorithms, data).unwrap();
    let result = field.verify(&computed);
    let mismatch = supported
        .iter()
        .find(|(a, d)| computed.get(*a).is_some_and(|c| c != d.as_slice()));
    let matched: Vec<Algorithm> = supported
        .iter()
        .filter(|(a, d)| computed.get(*a) == Some(d.as_slice()))
        .map(|(a, _)| *a)
        .collect();
    let unchecked: Vec<Algorithm> = supported
        .iter()
        .filter(|(a, _)| computed.get(*a).is_none())
        .map(|(a, _)| *a)
        .collect();
    match (&result, mismatch) {
        (Err(VerifyError::Mismatch(a)), Some((b, _))) => assert_eq!(a, b),
        (_, Some(_)) => panic!("a differing digest gave {result:?}"),
        (Err(VerifyError::NoSupportedDigest), None) => assert!(supported.is_empty()),
        (Err(VerifyError::NotComputed), None) => {
            assert!(!supported.is_empty() && matched.is_empty());
        }
        (Ok(verified), None) => {
            assert_eq!(verified.matched(), matched);
            assert!(!matched.is_empty());
            assert_eq!(verified.unchecked(), unchecked);
            assert_eq!(verified.is_complete(), unchecked.is_empty());
            for a in verified.matched() {
                assert!(a.is_supported());
                assert_eq!(field.get(*a), computed.get(*a));
            }
        }
        (Err(e), None) => panic!("unexpected {e:?}"),
    }

    let hasher = DigestHasher::for_field(provider, &field);
    match hasher {
        Ok(hasher) => {
            assert!(hasher.algorithms().eq(supported.iter().map(|(a, _)| *a)));
        }
        Err(e) => {
            assert_eq!(e, Error::NoAlgorithm);
            assert!(supported.is_empty());
        }
    }

    // A field verifies against its own digests, when they have the length
    // of their algorithm.
    let known: Vec<(Algorithm, &[u8])> = supported.iter().map(|(a, d)| (*a, &d[..])).collect();
    let right_length = supported
        .iter()
        .all(|(a, d)| a.hash_algorithm().unwrap().output_len() == d.len());
    match Digests::from_known(&known) {
        Ok(own) => {
            assert!(right_length);
            let verified = field.verify(&own).unwrap();
            assert!(verified.is_complete());
            assert_eq!(verified.matched().len(), supported.len());
        }
        Err(Error::NoAlgorithm) => assert!(supported.is_empty()),
        Err(Error::InvalidDigest(a)) => {
            assert!(!right_length);
            assert_ne!(
                field.get(a).map(<[u8]>::len),
                Some(a.hash_algorithm().unwrap().output_len())
            );
        }
        Err(e) => panic!("unexpected {e:?}"),
    }
}

/// The algorithm [`WantDigest::preferred_among`] must choose.
fn best(want: &WantDigest, candidates: &[Algorithm]) -> Option<Algorithm> {
    want.iter()
        .filter(|(a, p)| *p > 0 && a.is_supported() && candidates.contains(a))
        .max_by_key(|(a, p)| (*p, *a == Algorithm::Sha512))
        .map(|(a, _)| a)
}

/// Checks the preference of `want` and its round trip.
fn check_want(want: &WantDigest, selector: u8) {
    assert_eq!(want.preferred(), best(want, Algorithm::SUPPORTED));
    let among = candidates(selector);
    let chosen = want.preferred_among(&among);
    assert_eq!(chosen, best(want, &among));
    if let Some(a) = chosen {
        assert!(a.is_supported() && among.contains(&a));
        let p = want.get(a).unwrap();
        assert!(p > 0);
        assert!(
            want.iter()
                .all(|(b, q)| !among.contains(&b) || !b.is_supported() || q <= p)
        );
    }
    assert!(want.iter().all(|(_, p)| p <= MAX_PREFERENCE));
    let value = want.serialize().unwrap();
    match want.to_header_value() {
        Ok(header) => assert_eq!(header.as_bytes(), value.as_bytes()),
        Err(_) => assert!(want.is_empty()),
    }
    if want.is_empty() {
        assert!(value.is_empty());
        return;
    }
    assert_eq!(WantDigest::parse(value.as_bytes()).as_ref(), Ok(want));
    // Split into two field lines.
    let cut = usize::from(selector >> 2) % want.len();
    let mut first = WantDigest::new();
    let mut second = WantDigest::new();
    for (i, (a, p)) in want.iter().enumerate() {
        let half = if i < cut { &mut first } else { &mut second };
        half.insert(a, p).unwrap();
    }
    let lines = [first.serialize().unwrap(), second.serialize().unwrap()];
    if !first.is_empty() {
        assert_eq!(WantDigest::parse_lines(&lines).as_ref(), Ok(want));
    }
}

/// Checks the `Want-*` field `value`, sent as `lines` when there are two,
/// against its Dictionary `dict`.
fn want_field(
    value: &[u8],
    lines: Option<(&[u8], &[u8])>,
    dict: Option<&Dictionary>,
    selector: u8,
) {
    let parsed = match lines {
        Some((a, b)) => WantDigest::parse_lines([a, b]),
        None => WantDigest::parse(value),
    };
    let Some(dict) = dict else {
        assert!(matches!(parsed, Err(FieldError::Parse(_))));
        return;
    };
    let members = registered(dict);
    let preference = |m: &ListEntry| {
        let n = m.as_item()?.bare_item.as_integer()?;
        u8::try_from(n).ok().filter(|&p| p <= MAX_PREFERENCE)
    };
    let want = match parsed {
        Ok(want) => want,
        Err(FieldError::InvalidMember(algorithm)) => {
            let bad = members.iter().find(|(_, m)| preference(m).is_none());
            assert_eq!(bad.map(|(a, _)| *a), Some(algorithm));
            return;
        }
        Err(e) => panic!("a Dictionary that parses failed with {e:?}"),
    };
    assert_eq!(want.len(), members.len());
    for ((a, p), (b, m)) in want.iter().zip(&members) {
        assert_eq!(a, *b);
        assert_eq!(Some(p), preference(m));
        assert_eq!(want.get(a), Some(p));
    }
    check_want(&want, selector);
}

fn digests(input: &mut Input<'_>) {
    let algorithms: Vec<Algorithm> = input
        .short_field()
        .iter()
        .map(|&b| Algorithm::ALL[usize::from(b) % Algorithm::ALL.len()])
        .collect();
    let preferences = input.short_field();
    let selector = input.byte();
    let sizes = input.short_field();
    let corrupt = input.u16();
    let data = input.rest();
    let provider = rustcrypto::provider();

    // The preferences of a `Want-*` field.
    let mut want = WantDigest::new();
    for pair in preferences.chunks(2) {
        let a = Algorithm::ALL[usize::from(pair[0]) % Algorithm::ALL.len()];
        let p = pair.get(1).copied().unwrap_or(0) % 16;
        let before = want.get(a);
        match want.insert(a, p) {
            Ok(previous) => {
                assert!(p <= MAX_PREFERENCE);
                assert_eq!(previous, before);
                assert_eq!(want.get(a), Some(p));
            }
            Err(e) => {
                assert_eq!(e, Error::InvalidPreference(p));
                assert_eq!(want.get(a), before);
            }
        }
    }
    check_want(&want, selector);

    let hasher = DigestHasher::new(provider, &algorithms);
    let deprecated = algorithms.iter().find(|a| !a.is_supported());
    let hasher = match (hasher, deprecated) {
        (Err(e), Some(&a)) => {
            assert_eq!(e, Error::Deprecated(a));
            assert_eq!(
                Digests::compute(provider, &algorithms, data).unwrap_err(),
                e
            );
            return;
        }
        (Err(e), None) => {
            assert_eq!(e, Error::NoAlgorithm);
            assert!(algorithms.is_empty());
            return;
        }
        (Ok(hasher), None) => hasher,
        (Ok(_), Some(a)) => panic!("{a} computed"),
    };
    let mut unique: Vec<Algorithm> = Vec::new();
    for a in &algorithms {
        if !unique.contains(a) {
            unique.push(*a);
        }
    }
    assert!(hasher.algorithms().eq(unique.iter().copied()));

    // Whole and in pieces, and the provider's hashes.
    let whole = Digests::compute(provider, &algorithms, data).unwrap();
    let mut hasher = hasher;
    for piece in split(data, sizes) {
        hasher.update(piece);
    }
    let pieces = hasher.finish();
    let list = |d: &Digests| -> Vec<(Algorithm, Vec<u8>)> {
        d.iter().map(|(a, d)| (a, d.to_vec())).collect()
    };
    assert_eq!(list(&whole), list(&pieces));
    assert!(whole.iter().map(|(a, _)| a).eq(unique.iter().copied()));
    for (a, d) in whole.iter() {
        let hash = provider.hash(a.hash_algorithm().unwrap()).unwrap();
        assert_eq!(d, hash.hash(data).as_bytes());
        assert_eq!(whole.get(a), Some(d));
    }
    assert_eq!(whole.len(), unique.len());
    assert!(!whole.is_empty());

    // The field: written by the library and by an independent writer.
    let value = whole.serialize().unwrap();
    assert_eq!(value, digest_value(&list(&whole)));
    assert_eq!(
        whole.to_header_value().unwrap().as_bytes(),
        value.as_bytes()
    );
    let field = DigestField::parse(value.as_bytes()).unwrap();
    assert!(field.iter().eq(whole.iter()));
    let entries = list(&whole);
    let cut = usize::from(selector) % entries.len();
    if cut > 0 {
        let lines = [digest_value(&entries[..cut]), digest_value(&entries[cut..])];
        assert_eq!(DigestField::parse_lines(&lines).unwrap(), field);
    }
    let verified = field.verify(&whole).unwrap();
    assert_eq!(verified.matched(), unique);
    assert!(verified.is_complete());
    let receiving = DigestHasher::for_field(provider, &field).unwrap();
    assert!(receiving.algorithms().eq(unique.iter().copied()));
    assert!(
        DigestHasher::supported_by(provider)
            .unwrap()
            .algorithms()
            .eq(Algorithm::SUPPORTED.iter().copied())
    );

    // Known digests are the same; one of the wrong length is refused.
    let known: Vec<(Algorithm, &[u8])> = whole.iter().collect();
    let again = Digests::from_known(&known).unwrap();
    assert_eq!(list(&again), entries);
    let short = &entries[0].1[..entries[0].1.len() - 1];
    assert_eq!(
        Digests::from_known(&[(entries[0].0, short)]).unwrap_err(),
        Error::InvalidDigest(entries[0].0)
    );

    // Other data never verifies.
    let mut changed = data.to_vec();
    if changed.is_empty() {
        changed.push(corrupt as u8);
    } else {
        let i = usize::from(corrupt) % changed.len();
        changed[i] ^= 1 << (corrupt >> 13);
    }
    let other = Digests::compute(provider, &algorithms, &changed).unwrap();
    assert_eq!(field.verify(&other), Err(VerifyError::Mismatch(unique[0])));

    // A field with one digest changed fails with that algorithm, even when
    // the others match.
    let target = usize::from(selector >> 4) % entries.len();
    let mut tampered = entries.clone();
    let digest = &mut tampered[target].1;
    let i = usize::from(corrupt) % digest.len();
    digest[i] ^= 1 << (corrupt >> 13);
    let tampered = DigestField::parse(digest_value(&tampered).as_bytes()).unwrap();
    assert_eq!(
        tampered.verify(&whole),
        Err(VerifyError::Mismatch(entries[target].0))
    );
}

/// Seeds: the example fields of RFC 9530 and digests of a few inputs.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (selector, text) in [
        (
            0u8,
            &b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"[..],
        ),
        (
            1,
            b"sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCs\
              yRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:, unixsum=30637",
        ),
        (6, b"sha-256=:AAA=:, md5=:AAA=:\nsha-512=:AA==:;p=1, x=1"),
        (3, b"sha-256=10, sha-512=3, unixsum=0"),
        (2, b"sha-512=1, sha-256=1\nsha=0, id-sha-256=10"),
        (0, b"sha-256=11"),
    ] {
        let mut seed = vec![0, selector];
        put_short_field(&mut seed, b"{\"hello\": \"world\"}");
        seed.extend_from_slice(text);
        seeds.push(seed);
    }
    for (algorithms, preferences, data) in [
        (
            &[1u8][..],
            &[1u8, 10, 0, 3][..],
            &b"{\"hello\": \"world\"}"[..],
        ),
        (&[0, 1, 0], &[0, 5, 1, 5, 2, 0], b"hello world, in pieces"),
        (&[1, 2], &[0, 12], b"x"),
        (&[], &[], b""),
    ] {
        let mut seed = vec![1];
        put_short_field(&mut seed, algorithms);
        put_short_field(&mut seed, preferences);
        seed.push(0x35);
        put_short_field(&mut seed, &[3, 1, 0]);
        seed.extend_from_slice(&0x4321u16.to_be_bytes());
        seed.extend_from_slice(data);
        seeds.push(seed);
    }
    seeds
}
