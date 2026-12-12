//! Known-answer and negative tests of the KAM3 groups (RFC 8121).

use alloc::vec;
use alloc::vec::Vec;

use super::pake_vectors::*;
use super::provider;
use crate::crypto::pake::{KamGroup, KamGroupId, KamSecret};
use crate::crypto::{CryptoError, SecureRandom};

pub(crate) fn hex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    s.chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// A random source that always gives the same octets, to draw known
/// secrets.
#[derive(Debug)]
pub(crate) struct Fixed(pub(crate) Vec<u8>);

impl SecureRandom for Fixed {
    fn fill(&self, dest: &mut [u8]) -> Result<(), CryptoError> {
        if dest.len() != self.0.len() {
            return Err(CryptoError::Random);
        }
        dest.copy_from_slice(&self.0);
        Ok(())
    }
}

fn group(id: KamGroupId) -> &'static dyn KamGroup {
    provider().kam_group(id).unwrap()
}

struct Vector {
    id: KamGroupId,
    pi: &'static str,
    s_c1: &'static str,
    s_s1: &'static str,
    j: &'static str,
    kc1: &'static str,
    ks1: &'static str,
    t1: &'static str,
    t2: &'static str,
    z: &'static str,
}

const VECTORS: &[Vector] = &[
    Vector {
        id: KamGroupId::Modp2048,
        pi: DL2048_PI,
        s_c1: DL2048_S_C1,
        s_s1: DL2048_S_S1,
        j: DL2048_J,
        kc1: DL2048_KC1,
        ks1: DL2048_KS1,
        t1: DL2048_T1,
        t2: DL2048_T2,
        z: DL2048_Z,
    },
    Vector {
        id: KamGroupId::P256,
        pi: P256_PI,
        s_c1: P256_S_C1,
        s_s1: P256_S_S1,
        j: P256_J,
        kc1: P256_KC1,
        ks1: P256_KS1,
        t1: P256_T1,
        t2: P256_T2,
        z: P256_Z,
    },
    Vector {
        id: KamGroupId::P521,
        pi: P521_PI,
        s_c1: P521_S_C1,
        s_s1: P521_S_S1,
        j: P521_J,
        kc1: P521_KC1,
        ks1: P521_KS1,
        t1: P521_T1,
        t2: P521_T2,
        z: P521_Z,
    },
];

#[test]
fn known_answers() {
    for v in VECTORS {
        let g = group(v.id);
        assert_eq!(
            g.password_element(&hex(v.pi)).unwrap(),
            hex(v.j),
            "{:?}",
            v.id
        );
        let (s_c1, kc1) = g.client_share(&Fixed(hex(v.s_c1))).unwrap();
        assert_eq!(s_c1.as_bytes(), hex(v.s_c1));
        assert_eq!(kc1, hex(v.kc1), "{:?}", v.id);
        g.check_element(&kc1).unwrap();
        let (s_s1, ks1) = g
            .server_share(&Fixed(hex(v.s_s1)), &hex(v.j), &kc1, &hex(v.t1))
            .unwrap();
        assert_eq!(ks1, hex(v.ks1), "{:?}", v.id);
        let z = g
            .client_secret(&s_c1, &hex(v.pi), &hex(v.t1), &hex(v.t2), &ks1)
            .unwrap();
        assert_eq!(z.as_bytes(), hex(v.z), "{:?}", v.id);
        let z = g.server_secret(&s_s1, &kc1, &hex(v.t2)).unwrap();
        assert_eq!(z.as_bytes(), hex(v.z), "{:?}", v.id);
    }
}

/// A full exchange with random secrets; `t1` and `t2` are arbitrary
/// octets here, the protocol hashes them.
fn round_trip(id: KamGroupId) {
    let g = group(id);
    let hash_len = id.hash().output_len();
    let pi = vec![0x5a; hash_len];
    let (t1, t2) = (vec![0x11; hash_len], vec![0xee; hash_len]);
    let random = provider().random;
    let j = g.password_element(&pi).unwrap();
    assert_eq!(j.len(), id.element_len());
    let (s_c1, kc1) = g.client_share(random).unwrap();
    let (s_s1, ks1) = g.server_share(random, &j, &kc1, &t1).unwrap();
    let client = g.client_secret(&s_c1, &pi, &t1, &t2, &ks1).unwrap();
    let server = g.server_secret(&s_s1, &kc1, &t2).unwrap();
    assert_eq!(client.as_bytes(), server.as_bytes());
    // Another password gives another secret.
    let other = g
        .client_secret(&s_c1, &vec![0x5b; hash_len], &t1, &t2, &ks1)
        .unwrap();
    assert_ne!(other.as_bytes(), server.as_bytes());
}

#[test]
fn round_trips() {
    round_trip(KamGroupId::Modp2048);
    round_trip(KamGroupId::P256);
    round_trip(KamGroupId::P521);
}

/// The 4096-bit group is the slow one in a debug build.
#[test]
fn round_trip_modp4096() {
    round_trip(KamGroupId::Modp4096);
}

fn assert_invalid(g: &dyn KamGroup, element: &[u8], valid: &[u8], what: &str) {
    let hash_len = g.id().hash().output_len();
    let t = vec![1; hash_len];
    let random = provider().random;
    assert_eq!(
        g.check_element(element),
        Err(CryptoError::InvalidElement),
        "{what}"
    );
    // As K_c1 on the server, as J, and as K_s1 on the client.
    assert_eq!(
        g.server_share(random, valid, element, &t).unwrap_err(),
        CryptoError::InvalidElement,
        "{what}"
    );
    assert_eq!(
        g.server_share(random, element, valid, &t).unwrap_err(),
        CryptoError::InvalidElement,
        "{what}"
    );
    let (s, _) = g.client_share(random).unwrap();
    assert_eq!(
        g.client_secret(&s, &t, &t, &t, element).unwrap_err(),
        CryptoError::InvalidElement,
        "{what}"
    );
    assert_eq!(
        g.server_secret(&s, element, &t).unwrap_err(),
        CryptoError::InvalidElement,
        "{what}"
    );
}

/// `n` as a big-endian integer of `len` octets.
fn int(len: usize, n: &[u8]) -> Vec<u8> {
    let mut out = vec![0; len - n.len()];
    out.extend_from_slice(n);
    out
}

fn sub_one(mut n: Vec<u8>) -> Vec<u8> {
    for b in n.iter_mut().rev() {
        let (d, borrow) = b.overflowing_sub(1);
        *b = d;
        if !borrow {
            break;
        }
    }
    n
}

fn add_one(mut n: Vec<u8>) -> Vec<u8> {
    for b in n.iter_mut().rev() {
        let (d, carry) = b.overflowing_add(1);
        *b = d;
        if !carry {
            break;
        }
    }
    n
}

#[test]
fn modp_rejects_invalid_elements() {
    let g = group(KamGroupId::Modp2048);
    let valid = hex(DL2048_KC1);
    let q = hex(concat!(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    ));
    let cases: &[(&str, Vec<u8>)] = &[
        ("0", int(256, &[0])),
        ("1", int(256, &[1])),
        ("q - 1", sub_one(q.clone())),
        ("q", q.clone()),
        ("q + 1", add_one(q.clone())),
        ("2^2048 - 1", vec![0xff; 256]),
        ("non-residue", int(256, &[DL2048_NON_RESIDUE])),
        ("short", valid[1..].to_vec()),
        ("long", int(257, &valid)),
        ("empty", Vec::new()),
    ];
    for (what, element) in cases {
        assert_invalid(g, element, &valid, what);
    }
    // 2 generates the subgroup; -2 = q - 2 is outside it, since -1 is a
    // non-residue for q = 3 mod 4.
    g.check_element(&int(256, &[2])).unwrap();
    assert_eq!(
        g.check_element(&sub_one(sub_one(q))),
        Err(CryptoError::InvalidElement)
    );
}

#[test]
fn modp_rejects_an_identity_k_s1() {
    // J * K_c1^t1 = 1, so K_s1 = 1: the server rejects the exchange
    // (RFC 8121 §3.2, §5.2).
    let g = group(KamGroupId::Modp2048);
    let random = provider().random;
    assert_eq!(
        g.server_share(
            random,
            &hex(DL2048_J_CANCEL),
            &hex(DL2048_KC1),
            &hex(DL2048_T1)
        )
        .unwrap_err(),
        CryptoError::InvalidElement
    );
}

fn ec_cases(id: KamGroupId, valid: &[u8], no_point_x: u8, p: &[u8]) {
    let g = group(id);
    let len = id.element_len();
    // z = 2x + parity.
    let z = |x: &[u8], parity: u8| {
        let mut out = int(len, x);
        let mut carry = parity;
        for b in out.iter_mut().rev() {
            let next = *b >> 7;
            *b = (*b << 1) | carry;
            carry = next;
        }
        out
    };
    let mut above = vec![0xff; len];
    above[0] = 0x7f;
    // x = 0 has a point on both curves (b is a square), so the integers 0
    // and 1 are elements, unlike in the MODP groups.
    g.check_element(&vec![0; len]).unwrap();
    g.check_element(&int(len, &[1])).unwrap();
    let cases: &[(&str, Vec<u8>)] = &[
        ("no point", z(&[no_point_x], 0)),
        ("no point, odd", z(&[no_point_x], 1)),
        ("x = p", z(p, 0)),
        ("x = p + 1", z(&add_one(p.to_vec()), 1)),
        ("x above the field", above),
        ("all ones", vec![0xff; len]),
        ("short", valid[1..].to_vec()),
        ("long", int(len + 1, valid)),
        ("empty", Vec::new()),
    ];
    for (what, element) in cases {
        assert_invalid(g, element, valid, what);
    }
}

#[test]
fn curves_reject_invalid_elements() {
    let p256 = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    ec_cases(KamGroupId::P256, &hex(P256_KC1), P256_NO_POINT_X, &p256);
    let mut p521 = vec![0xff; 66];
    p521[0] = 0x01;
    ec_cases(KamGroupId::P521, &hex(P521_KC1), P521_NO_POINT_X, &p521);
}

#[test]
fn curves_reject_an_identity_k_s1() {
    // J + [t1] * K_c1' is the identity (RFC 8121 §3.3).
    let g = group(KamGroupId::P256);
    let random = provider().random;
    assert_eq!(
        g.server_share(random, &hex(P256_J_CANCEL), &hex(P256_KC1), &hex(P256_T1))
            .unwrap_err(),
        CryptoError::InvalidElement
    );
}

#[test]
fn zero_divisor_fails() {
    // S_c1 * t1 + pi = 0 modulo the order: no quotient.
    let g = group(KamGroupId::P256);
    let s = KamSecret::new(hex(P256_S_C1));
    assert_eq!(
        g.client_secret(
            &s,
            &hex(P256_ZERO_DIV_PI),
            &hex(P256_ZERO_DIV_T1),
            &hex(P256_T2),
            &hex(P256_KS1)
        )
        .unwrap_err(),
        CryptoError::InvalidElement
    );
}

#[test]
fn broken_random_sources_fail() {
    for (id, len) in [
        (KamGroupId::Modp2048, 256),
        (KamGroupId::P256, 32),
        (KamGroupId::P521, 66),
    ] {
        let g = group(id);
        // Zero is never a secret; nor is anything at or above the order.
        for bytes in [vec![0; len], vec![0xff; len]] {
            assert_eq!(
                g.client_share(&Fixed(bytes)).unwrap_err(),
                CryptoError::Random,
                "{id:?}"
            );
        }
    }
    // A MODP exponent must exceed the bit length of q (RFC 8121 §3.2).
    let g = group(KamGroupId::Modp2048);
    assert_eq!(
        g.client_share(&Fixed(int(256, &[0x08, 0x00]))).unwrap_err(),
        CryptoError::Random
    );
    g.client_share(&Fixed(int(256, &[0x08, 0x01]))).unwrap();
}

#[test]
fn oversized_inputs_fail() {
    let g = group(KamGroupId::P256);
    assert_eq!(
        g.password_element(&[1; 33]).unwrap_err(),
        CryptoError::InvalidLength
    );
    let g = group(KamGroupId::Modp2048);
    assert_eq!(
        g.password_element(&[1; 257]).unwrap_err(),
        CryptoError::InvalidLength
    );
    let wrong = KamSecret::new(vec![1; 32]);
    assert_eq!(
        g.server_secret(&wrong, &hex(DL2048_KC1), &[1; 32])
            .unwrap_err(),
        CryptoError::InvalidKey
    );
}

#[test]
fn secrets_are_redacted() {
    let s = KamSecret::new(vec![0x42; 4]);
    assert_eq!(alloc::format!("{s:?}"), "KamSecret(<redacted>)");
}
