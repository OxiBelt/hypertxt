//! The support functions of RFC 8120 §12, and known answers of whole
//! exchanges computed independently (RFC 8121 has no test vectors; see
//! `crypto::rustcrypto::pake_vectors`).

use alloc::vec;
use alloc::vec::Vec;

use super::kam::{vi, vs};

fn vi_of(n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    vi(n, &mut out);
    out
}

fn vs_of(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    vs(s, &mut out);
    out
}

#[test]
fn vi_and_vs_examples_of_rfc_8120() {
    // RFC 8120 §12.1.
    assert_eq!(vi_of(0), b"\0");
    assert_eq!(vi_of(100), b"d");
    assert_eq!(vi_of(10000), b"\xce\x10");
    assert_eq!(vi_of(1_000_000), b"\xbd\x84@");
    assert_eq!(vs_of(b""), b"\0");
    assert_eq!(vs_of(b"Tea"), b"\x03Tea");
    assert_eq!(vs_of("Caf\u{e9}".as_bytes()), b"\x05Caf\xc3\xa9");
    let long = vs_of(&[b'a'; 10000]);
    assert_eq!(long.len(), 10002);
    assert_eq!(&long[..3], b"\xce\x10a");
    // VI(i) = octet(i) below 128, two octets below 16384.
    assert_eq!(vi_of(127), [0x7f]);
    assert_eq!(vi_of(128), [0x81, 0x00]);
    assert_eq!(vi_of(16383), [0xff, 0x7f]);
    assert_eq!(vi_of(16384), [0x81, 0x80, 0x00]);
    let mut max = vec![0x81];
    max.extend_from_slice(&[0xff; 8]);
    max.push(0x7f);
    assert_eq!(vi_of(u64::MAX), max);
}

#[cfg(feature = "rustcrypto")]
mod vectors {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::vec::Vec;

    use whitetext_core::encoding::BASE64;

    use super::super::kam::{self, VKC, VKS};
    use super::super::*;
    use crate::crypto::rustcrypto::pake_tests::hex;
    use crate::crypto::rustcrypto::pake_vectors::*;
    use crate::crypto::rustcrypto::provider;
    use crate::crypto::{CryptoError, CryptoProvider, SecureRandom};

    /// Cycles through fixed octets: draws known secrets, then the `sid`.
    #[derive(Debug)]
    struct Cycle(Vec<u8>);

    impl SecureRandom for Cycle {
        fn fill(&self, dest: &mut [u8]) -> Result<(), CryptoError> {
            for (d, s) in dest.iter_mut().zip(self.0.iter().cycle()) {
                *d = *s;
            }
            Ok(())
        }
    }

    pub(in super::super) fn fixed_provider(secret: &str) -> &'static CryptoProvider {
        let random: &'static Cycle = Box::leak(Box::new(Cycle(hex(secret))));
        Box::leak(Box::new(CryptoProvider {
            random,
            ..*provider()
        }))
    }

    struct Vector {
        algorithm: Algorithm,
        pi: &'static str,
        s_c1: &'static str,
        s_s1: &'static str,
        j: &'static str,
        kc1: &'static str,
        ks1: &'static str,
        z: &'static str,
        /// `vkc` and `vks` as sent (base64 or hex).
        vkc: &'static str,
        vks: &'static str,
    }

    const VECTORS: &[Vector] = &[
        Vector {
            algorithm: Algorithm::IsoKam3Dl2048Sha256,
            pi: DL2048_PI,
            s_c1: DL2048_S_C1,
            s_s1: DL2048_S_S1,
            j: DL2048_J,
            kc1: DL2048_KC1,
            ks1: DL2048_KS1,
            z: DL2048_Z,
            vkc: "kOgxm1lw+TfuOsM5h1tJKneLXG6gxtTwU5Vavwpev0s=",
            vks: "ri53he6TcDks74KIEzCOHpOsQTWIdV2X4GeoVRtR2+8=",
        },
        Vector {
            algorithm: Algorithm::IsoKam3EcP256Sha256,
            pi: P256_PI,
            s_c1: P256_S_C1,
            s_s1: P256_S_S1,
            j: P256_J,
            kc1: P256_KC1,
            ks1: P256_KS1,
            z: P256_Z,
            vkc: "b2e118271988c56693c081afcf30af3578b1d8a95b70c6358a46edb5b52df7cc",
            vks: "fabd4b7fa9bbe53c1b5447bfc0f161d8445f87d29a1941449723f24f8bb16798",
        },
        Vector {
            algorithm: Algorithm::IsoKam3EcP521Sha512,
            pi: P521_PI,
            s_c1: P521_S_C1,
            s_s1: P521_S_S1,
            j: P521_J,
            kc1: P521_KC1,
            ks1: P521_KS1,
            z: P521_Z,
            vkc: concat!(
                "648914c5949a99b948e15e2ebb3d6260f953f9d6f7a023690d94e7e24e4fc672",
                "9f4e189d06941a790a654e4f2a6b48190db9bb855f78eba3582d6e8512aa7f41",
            ),
            vks: concat!(
                "8076335998218e230e91438b790b348e2040ba7b64972706b7ffeb742555cbaa",
                "3f5513d7f58d136b865b7fd0f098400228961e8cca966145b40eb1bf8316a4dd",
            ),
        },
    ];

    const USER: &str = "user";
    const PASSWORD: &str = "pencil";
    const REALM: &[u8] = b"testrealm@example.com";
    const SCOPE: &str = "example.com";
    const VH: &[u8] = b"http://example.com:80";

    fn decode(algorithm: Algorithm, value: &str) -> Vec<u8> {
        match algorithm {
            Algorithm::IsoKam3Dl2048Sha256 | Algorithm::IsoKam3Dl4096Sha512 => {
                BASE64.decode(value.as_bytes()).unwrap()
            }
            _ => hex(value),
        }
    }

    #[test]
    fn functions_match_the_vectors() {
        for v in VECTORS {
            let a = v.algorithm;
            let hash = provider().hash(a.hash()).unwrap();
            let pi = kam::pi(hash, a, SCOPE, REALM, USER, PASSWORD).unwrap();
            assert_eq!(pi.as_bytes(), hex(v.pi), "{a}");
            let (kc1, ks1, z) = (hex(v.kc1), hex(v.ks1), hex(v.z));
            let vkc = kam::verifier(hash, VKC, &kc1, &ks1, &z, 1, VH);
            let vks = kam::verifier(hash, VKS, &kc1, &ks1, &z, 1, VH);
            assert_eq!(vkc.as_bytes(), decode(a, v.vkc), "{a}");
            assert_eq!(vks.as_bytes(), decode(a, v.vks), "{a}");
        }
    }

    /// The whole exchange with the secrets of the vectors: every message
    /// carries the independently computed values.
    #[test]
    fn exchanges_match_the_vectors() {
        let limits = Limits::default();
        let target = Target::new("http", "example.com", 80).unwrap();
        for v in VECTORS {
            let a = v.algorithm;
            let space = AuthRealm::new(a, Validation::Host, REALM)
                .with_auth_scope(SCOPE)
                .unwrap();
            let stored =
                StoredCredentials::derive(provider(), &space, &target, USER, PASSWORD).unwrap();
            assert_eq!(stored.as_bytes(), hex(v.j), "{a}");

            let client =
                Client::new(fixed_provider(v.s_c1), target.clone(), USER, PASSWORD).unwrap();
            let (kex_c1, kex) = client.key_exchange(&space).unwrap();
            assert_eq!(kex_c1.kc1, hex(v.kc1), "{a}");
            let header = kex_c1.to_credentials().unwrap().to_header_value();
            let header = header.to_str().unwrap();
            let kc1 = match a {
                Algorithm::IsoKam3Dl2048Sha256 => {
                    format!("kc1=\"{}\"", BASE64.encode(&hex(v.kc1)))
                }
                _ => format!("kc1={}", v.kc1),
            };
            assert!(header.ends_with(&kc1), "{header}");

            let config = ServerConfig::new(space.clone());
            let server = Server::new(fixed_provider(v.s_s1), target.clone(), config).unwrap();
            let (kex_s1, mut session) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
            assert_eq!(kex_s1.ks1, hex(v.ks1), "{a}");
            let challenge = kex_s1.to_challenge().unwrap();
            let MutualChallenge::KexS1(kex_s1) =
                MutualChallenge::parse(&challenge, &limits).unwrap()
            else {
                panic!("not a 401-KEX-S1");
            };

            let mut client_session = kex.finish(&kex_s1).unwrap();
            let (vfy_c, pending) = client_session.request().unwrap();
            assert_eq!(vfy_c.nc, 1);
            assert_eq!(vfy_c.vkc, decode(a, v.vkc), "{a}");
            let header = vfy_c.to_credentials().unwrap().to_header_value();
            assert!(header.to_str().unwrap().contains(v.vkc), "{a}");

            let vfy_s = server.verify(&mut session, &vfy_c).unwrap();
            assert_eq!(vfy_s.vks, decode(a, v.vks), "{a}");
            let value = vfy_s.to_header_value().unwrap();
            let vfy_s = VfyS::parse(value.as_bytes(), &limits).unwrap();
            pending.verify(&vfy_s).unwrap();
            assert_eq!(session.state(), SessionState::Authenticated);
        }
    }
}
