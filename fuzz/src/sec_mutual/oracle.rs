//! What the `sec_mutual` harness checks the library against: a provider
//! with a deterministic random source, the functions of RFC 8120 §12 and
//! the hashes of RFC 8121 §3 written from the RFCs, and the validity of a
//! P-256 element through another decoder.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::OnceLock;

use whitetext_security::crypto::pake::KamSecret;
use whitetext_security::crypto::rustcrypto;
use whitetext_security::crypto::{
    CryptoError, CryptoProvider, HashFunction, PublicKeyFormat, SecureRandom, SignatureAlgorithm,
};
use whitetext_security::mutual::Algorithm;

thread_local! {
    static STATE: Cell<u64> = const { Cell::new(0) };
}

/// SplitMix64 over a per-thread state the harness seeds from its input:
/// deterministic, and never stuck on one value.
#[derive(Debug)]
struct FuzzRandom;

impl SecureRandom for FuzzRandom {
    fn fill(&self, dest: &mut [u8]) -> Result<(), CryptoError> {
        STATE.with(|state| {
            for chunk in dest.chunks_mut(8) {
                let next = state.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
                state.set(next);
                let mut z = next;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
            }
        });
        Ok(())
    }
}

static RANDOM: FuzzRandom = FuzzRandom;

/// The RustCrypto provider with a random source seeded with `seed`.
pub(super) fn provider(seed: u64) -> &'static CryptoProvider {
    static PROVIDER: OnceLock<CryptoProvider> = OnceLock::new();
    STATE.with(|state| state.set(seed));
    PROVIDER.get_or_init(|| CryptoProvider {
        random: &RANDOM,
        ..*rustcrypto::provider()
    })
}

/// FNV-1a of `key`: the seed of the random source for what is cached
/// under it.
pub(super) fn fnv(key: &str) -> u64 {
    key.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// What `make` returns with the random source seeded from `key`, computed
/// once per key (up to a few thousand keys): a function of the key only,
/// so the cache changes no result, it only skips group operations.
pub(super) fn cached<T: 'static>(
    key: &str,
    make: impl FnOnce(&'static CryptoProvider) -> T,
) -> Rc<T> {
    thread_local! {
        static CACHE: RefCell<HashMap<String, Rc<dyn Any>>> = RefCell::new(HashMap::new());
    }
    let key = format!("{}:{key}", std::any::type_name::<T>());
    if let Some(value) = CACHE.with(|c| c.borrow().get(&key).cloned()) {
        return value.downcast().unwrap();
    }
    let value = Rc::new(make(provider(fnv(&key))));
    CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert(key, value.clone());
    });
    value
}

/// Values of an algorithm computed once, since every group operation
/// costs a scalar multiplication or a modular exponentiation: four `pi`,
/// their credentials `J(pi)`, and four client key shares `(S_c1, K_c1)`.
pub(super) struct Fixed {
    pub(super) pis: Vec<Vec<u8>>,
    pub(super) js: Vec<Vec<u8>>,
    pub(super) shares: Vec<(KamSecret, Vec<u8>)>,
}

/// The [`Fixed`] values of `algorithm`. This reseeds the random source:
/// call [`provider`] afterwards.
pub(super) fn fixed(algorithm: Algorithm) -> &'static Fixed {
    static CACHE: [OnceLock<Fixed>; 4] = [const { OnceLock::new() }; 4];
    let i = Algorithm::ALL.iter().position(|&a| a == algorithm).unwrap();
    CACHE[i].get_or_init(|| {
        let provider = provider(0x5eed);
        let group = provider.kam_group(algorithm.group()).unwrap();
        let hash = provider.hash(algorithm.hash()).unwrap();
        let pis: Vec<Vec<u8>> = (0..4u8)
            .map(|i| hash.hash(&[b'p', b'i', i]).as_bytes().to_vec())
            .collect();
        let js = pis
            .iter()
            .map(|pi| group.password_element(pi).unwrap())
            .collect();
        let shares = (0..4)
            .map(|_| group.client_share(provider.random).unwrap())
            .collect();
        Fixed { pis, js, shares }
    })
}

/// `VI(n)` (RFC 8120 §12.1): base 128, most significant digit first, the
/// high bit set on every digit but the last.
fn vi(n: u64, out: &mut Vec<u8>) {
    let mut digits = vec![(n & 0x7f) as u8];
    let mut rest = n >> 7;
    while rest > 0 {
        digits.push((rest & 0x7f) as u8 | 0x80);
        rest >>= 7;
    }
    out.extend(digits.iter().rev());
}

/// `t_1 = H(octet(1) | OCTETS(K_c1))` and `t_2 = H(octet(2) | OCTETS(K_c1)
/// | OCTETS(K_s1))` (RFC 8121 §3.2, §3.3).
pub(super) fn t1_t2(hash: &dyn HashFunction, kc1: &[u8], ks1: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let t1 = hash.hash(&[&[1u8][..], kc1].concat());
    let t2 = hash.hash(&[&[2u8][..], kc1, ks1].concat());
    (t1.as_bytes().to_vec(), t2.as_bytes().to_vec())
}

/// `VK_c` (tag 4) or `VK_s` (tag 3): `H(octet(tag) | OCTETS(K_c1) |
/// OCTETS(K_s1) | OCTETS(z) | VI(nc) | VS(vh))` (RFC 8120 §12.2), with
/// `VS(s) = VI(length(s)) | s`.
pub(super) fn verifier(
    hash: &dyn HashFunction,
    tag: u8,
    kc1: &[u8],
    ks1: &[u8],
    z: &[u8],
    nc: u64,
    vh: &[u8],
) -> Vec<u8> {
    let mut message = vec![tag];
    message.extend_from_slice(kc1);
    message.extend_from_slice(ks1);
    message.extend_from_slice(z);
    vi(nc, &mut message);
    vi(vh.len() as u64, &mut message);
    message.extend_from_slice(vh);
    hash.hash(&message).as_bytes().to_vec()
}

/// Whether `element` is `P(p) = 2x + (y mod 2)` of a P-256 point (RFC 8121
/// §3.3), checked by decoding the compressed SEC 1 point as an ECDSA key.
pub(super) fn p256_valid(element: &[u8]) -> bool {
    let [top, rest @ ..] = element else {
        return false;
    };
    if element.len() != 33 || *top > 1 {
        return false;
    }
    let mut sec1 = vec![0x02 | (element[32] & 1)];
    let mut carry = *top;
    for &b in rest {
        sec1.push((b >> 1) | (carry << 7));
        carry = b & 1;
    }
    rustcrypto::provider()
        .signature(SignatureAlgorithm::EcdsaP256Sha256)
        .unwrap()
        .verifying_key(PublicKeyFormat::Raw, &sec1)
        .is_ok()
}

/// The prime `q` of the 2048-bit MODP group (RFC 3526 §3, RFC 8121
/// Appendix A), big-endian.
pub(super) fn dl2048_q() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    const Q: &str = concat!(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    );
    BYTES.get_or_init(|| {
        let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
        Q.as_bytes()
            .chunks(2)
            .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
            .collect()
    })
}

/// Whether `element` has the length of the 2048-bit MODP group and lies
/// in `1 < x < q - 1` (RFC 8121 §3.2), compared as big-endian octets.
pub(super) fn dl2048_in_range(element: &[u8]) -> bool {
    let mut q_minus_one = dl2048_q().to_vec();
    q_minus_one[255] -= 1;
    let above_one = element[..element.len().saturating_sub(1)]
        .iter()
        .any(|&b| b != 0)
        || element.last().is_some_and(|&b| b > 1);
    element.len() == 256 && above_one && element < &q_minus_one[..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vi_examples() {
        // RFC 8120 §12.1: VI(0) = 00, VI(127) = 7f, VI(128) = 81 00.
        for (n, expected) in [
            (0, &[0u8][..]),
            (127, &[0x7f]),
            (128, &[0x81, 0]),
            (16383, &[0xff, 0x7f]),
        ] {
            let mut out = Vec::new();
            vi(n, &mut out);
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn random_is_deterministic() {
        let provider = provider(7);
        let mut a = [0u8; 20];
        provider.random.fill(&mut a).unwrap();
        let provider = super::provider(7);
        let mut b = [0u8; 20];
        provider.random.fill(&mut b).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0; 20]);
    }
}
