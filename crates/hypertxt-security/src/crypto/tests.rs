//! Known-answer tests of the constructions and the RustCrypto provider.

use super::*;

#[test]
fn constant_time_eq_compares_contents_and_lengths() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
}

#[test]
fn output_debug_hides_bytes() {
    let out = Output::new(b"secret");
    assert_eq!(alloc::format!("{out:?}"), "Output { len: 6 }");
}

#[cfg(feature = "rustcrypto")]
mod rustcrypto {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::crypto::rustcrypto::provider;

    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        s.chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    fn hash(alg: HashAlgorithm) -> &'static dyn HashFunction {
        provider().hash(alg).unwrap()
    }

    #[test]
    fn hashes_of_abc() {
        // FIPS 180-4 examples and RFC 1321 A.5.
        let cases = [
            (HashAlgorithm::Md5, "900150983cd24fb0d6963f7d28e17f72"),
            (
                HashAlgorithm::Sha1,
                "a9993e364706816aba3e25717850c26c9cd0d89d",
            ),
            (
                HashAlgorithm::Sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                HashAlgorithm::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                HashAlgorithm::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
            (
                HashAlgorithm::Sha512_256,
                "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
            ),
        ];
        for (alg, expected) in cases {
            let h = hash(alg);
            assert_eq!(h.hash(b"abc").as_bytes(), hex(expected), "{alg:?}");
            assert_eq!(h.hash(b"").as_bytes().len(), alg.output_len());
            let mut ctx = h.start();
            ctx.update(b"a");
            let fork = ctx.fork();
            ctx.update(b"bc");
            assert_eq!(ctx.finish().as_bytes(), hex(expected));
            assert_eq!(fork.finish().as_bytes(), h.hash(b"a").as_bytes());
        }
    }

    #[test]
    fn hmac_rfc4231() {
        // RFC 4231 test cases 1, 2 and 6 (a key longer than a block).
        let cases: [(Vec<u8>, &[u8], &str, &str); 3] = [
            (
                vec![0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                 daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                 9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
                 6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ),
        ];
        for (key, data, sha256, sha512) in cases {
            let k = HmacKey::new(hash(HashAlgorithm::Sha256), &key);
            assert_eq!(k.sign(&[data]).as_bytes(), hex(sha256));
            assert!(k.verify(&[&data[..3], &data[3..]], &hex(sha256)));
            assert!(!k.verify(&[data], &hex(sha256)[..16]));
            let k = HmacKey::new(hash(HashAlgorithm::Sha512), &key);
            assert_eq!(k.sign(&[data]).as_bytes(), hex(sha512));
        }
    }

    #[test]
    fn hmac_sha384_and_sha1() {
        // RFC 4231 test cases 1 and 2 (SHA-384), RFC 2202 test case 2
        // (SHA-1).
        let k = HmacKey::new(hash(HashAlgorithm::Sha384), &[0x0b; 20]);
        assert_eq!(
            k.sign(&[b"Hi There"]).as_bytes(),
            hex(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6"
            )
        );
        let k = HmacKey::new(hash(HashAlgorithm::Sha384), b"Jefe");
        assert_eq!(
            k.sign(&[b"what do ya want for nothing?"]).as_bytes(),
            hex(
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
                 8e2240ca5e69e2c78b3239ecfab21649"
            )
        );
        let k = HmacKey::new(hash(HashAlgorithm::Sha1), b"Jefe");
        assert_eq!(
            k.sign(&[b"what do ya want for nothing?"]).as_bytes(),
            hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
        );
    }

    /// HMAC against the RustCrypto `hmac` crate for every hash, over keys
    /// shorter than, equal to and longer than a block. SHA-512/256 has no
    /// published HMAC vectors.
    #[test]
    fn hmac_matches_rustcrypto_hmac() {
        use ::hmac::{KeyInit, Mac, SimpleHmac};

        fn oracle<D>(key: &[u8], msg: &[u8]) -> Vec<u8>
        where
            D: ::sha2::Digest + ::sha2::digest::block_api::BlockSizeUser + Clone,
        {
            let mut mac = <SimpleHmac<D> as KeyInit>::new_from_slice(key).unwrap();
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        let msg = b"The quick brown fox jumps over the lazy dog";
        for len in [0, 1, 20, 63, 64, 65, 127, 128, 129, 300] {
            let key: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let cases: [(HashAlgorithm, Vec<u8>); 6] = [
                (HashAlgorithm::Md5, oracle::<::md5::Md5>(&key, msg)),
                (HashAlgorithm::Sha1, oracle::<::sha1::Sha1>(&key, msg)),
                (HashAlgorithm::Sha256, oracle::<::sha2::Sha256>(&key, msg)),
                (HashAlgorithm::Sha384, oracle::<::sha2::Sha384>(&key, msg)),
                (HashAlgorithm::Sha512, oracle::<::sha2::Sha512>(&key, msg)),
                (
                    HashAlgorithm::Sha512_256,
                    oracle::<::sha2::Sha512_256>(&key, msg),
                ),
            ];
            for (alg, expected) in cases {
                let k = HmacKey::new(hash(alg), &key);
                assert_eq!(k.sign(&[msg]).as_bytes(), expected, "{alg:?} {len}");
            }
        }
    }

    #[test]
    fn hmac_md5_rfc2104() {
        // RFC 2104 Appendix test vector 2.
        let k = HmacKey::new(hash(HashAlgorithm::Md5), b"Jefe");
        assert_eq!(
            k.sign(&[b"what do ya want for nothing?"]).as_bytes(),
            hex("750c783e6ab0b503eaa86e310a5db738")
        );
    }

    #[test]
    fn hkdf_rfc5869() {
        // RFC 5869 A.1 and A.3 (empty salt and info).
        let h = hash(HashAlgorithm::Sha256);
        let ikm = vec![0x0b; 22];
        let prk = hkdf_extract(h, &hex("000102030405060708090a0b0c"), &ikm);
        assert_eq!(
            prk.as_bytes(),
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let mut okm = [0u8; 42];
        hkdf_expand(h, prk.as_bytes(), &hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )
        );
        let prk = hkdf_extract(h, b"", &ikm);
        hkdf_expand(h, prk.as_bytes(), b"", &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
                 9d201395faa4b61a96c8"
            )
        );
        assert_eq!(
            hkdf_expand(h, &prk.as_bytes()[..31], b"", &mut okm),
            Err(CryptoError::InvalidKey)
        );
        let mut too_long = vec![0u8; 255 * 32 + 1];
        assert_eq!(
            hkdf_expand(h, prk.as_bytes(), b"", &mut too_long),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn pbkdf2_vectors() {
        // RFC 6070 (HMAC-SHA1) and RFC 7914 §11 (HMAC-SHA256).
        let mut out = [0u8; 20];
        pbkdf2_hmac(
            hash(HashAlgorithm::Sha1),
            b"password",
            b"salt",
            4096,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out.to_vec(),
            hex("4b007901b765489abead49d926f721d065a429c1")
        );
        let mut out = [0u8; 25];
        pbkdf2_hmac(
            hash(HashAlgorithm::Sha1),
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out.to_vec(),
            hex("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
        );
        let mut out = [0u8; 64];
        pbkdf2_hmac(hash(HashAlgorithm::Sha256), b"passwd", b"salt", 1, &mut out).unwrap();
        assert_eq!(
            out.to_vec(),
            hex(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
                 49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
            )
        );
        assert_eq!(
            pbkdf2_hmac(hash(HashAlgorithm::Sha256), b"p", b"s", 0, &mut out),
            Err(CryptoError::InvalidLength)
        );
    }

    #[test]
    fn aes128gcm_known_answer() {
        // The GCM specification's test case 4 (AES-128, with AAD).
        let key = hex("feffe9928665731c6d6a8f9467308308");
        let nonce: [u8; 12] = hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let ciphertext = hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        );
        let tag = hex("5bc94fbc3221a5db94fae95ae7121a47");
        let aead = provider().aead(AeadAlgorithm::Aes128Gcm).unwrap();
        let k = aead.key(&key).unwrap();
        let mut buf = plaintext.clone();
        assert_eq!(k.seal(&nonce, &aad, &mut buf).unwrap().to_vec(), tag);
        assert_eq!(buf, ciphertext);
        let tag: [u8; 16] = tag.try_into().unwrap();
        k.open(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);
        let mut bad = ciphertext.clone();
        bad[0] ^= 1;
        assert_eq!(
            k.open(&nonce, &aad, &mut bad, &tag),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            k.open(&nonce, b"", &mut ciphertext.clone(), &tag),
            Err(CryptoError::Decrypt)
        );
        assert!(matches!(aead.key(&key[..15]), Err(CryptoError::InvalidKey)));
    }

    #[test]
    fn random_fills() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        provider().random.fill(&mut a).unwrap();
        provider().random.fill(&mut b).unwrap();
        assert_ne!(a, b);
    }
}
