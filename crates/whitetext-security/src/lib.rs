//! The sans-I/O HTTP security mechanisms of whitetext.
//!
//! This crate holds HTTP security mechanisms without any I/O: it builds and
//! checks field values and transforms bytes, and the caller moves them
//! between the network and its types. The mechanisms land one at a time
//! (see the
//! [roadmap](https://github.com/OxiBelt/whitetext/blob/main/docs/Roadmap.md)).
//!
//! The cryptography sits behind a provider interface, as in browntls:
//!
//! - [`crypto`]: the [`crypto::CryptoProvider`] interface (hashes, AEADs,
//!   signature algorithms, the groups of the KAM3 key exchange, random
//!   numbers), and HMAC (RFC 2104), HKDF (RFC 5869), PBKDF2 (RFC 8018)
//!   and constant-time comparison built on it;
//! - `crypto::rustcrypto` (feature `rustcrypto`, on by default): a
//!   provider built on the RustCrypto crates.
//!
//! Each mechanism is a feature that adds its module, as the
//! [architecture](https://github.com/OxiBelt/whitetext/blob/main/docs/Architecture.md)
//! records:
//!
//! - `basic` (feature `basic`): the `Basic` authentication scheme (RFC
//!   7617), with the PRECIS profiles for `charset="UTF-8"`;
//! - `bearer` (feature `bearer`): `Bearer` tokens (RFC 6750 as updated by
//!   RFC 9700), in `Authorization`, a form body or, by opt-in, the query;
//! - `digest_auth` (feature `digest-auth`): Digest access authentication
//!   (RFC 7616) with `MD5`, `SHA-256` and `SHA-512-256`, for clients and
//!   servers, with `Authentication-Info` and stateless nonces;
//! - `digest_fields` (feature `digest-fields`): `Content-Digest`,
//!   `Repr-Digest` and their `Want-*` fields (RFC 9530), and with the
//!   `unencoded-digest` feature `Unencoded-Digest` and
//!   `Want-Unencoded-Digest` (draft-ietf-httpbis-unencoded-digest-05);
//! - `ece` (feature `ece`): the `aes128gcm` encrypted content coding (RFC
//!   8188);
//! - `hoba` (feature `hoba`): HTTP Origin-Bound Authentication (RFC
//!   7486), with RSA-SHA256 and RSA-SHA1 signatures;
//! - `mutual` (feature `mutual`): Mutual authentication (RFC 8120) with
//!   the KAM3 algorithms of RFC 8121 over MODP groups and P-256 and
//!   P-521, for clients and servers;
//! - `precis` (feature `precis`): the PRECIS username and password
//!   profiles (RFC 8265, RFC 8264);
//! - `scram` (feature `scram`): SCRAM authentication (RFC 7804), with
//!   SCRAM-SHA-256 and SCRAM-SHA-1;
//! - `signatures` (feature `signatures`): HTTP Message Signatures (RFC
//!   9421), with `Signature-Input`, `Signature` and `Accept-Signature`.
//!
//! The crate needs only `alloc`.

#![no_std]

extern crate alloc;

// Every whitetext crate depends on `whitetext-core`, which holds the x86-64
// CPU baseline (docs/Maintenance.md#cpu-baseline).
use whitetext_core as _;

#[cfg(feature = "basic")]
pub mod basic;
#[cfg(feature = "bearer")]
pub mod bearer;
pub mod crypto;
#[cfg(feature = "digest-auth")]
pub mod digest_auth;
#[cfg(feature = "digest-fields")]
pub mod digest_fields;
#[cfg(feature = "ece")]
pub mod ece;
#[cfg(feature = "hoba")]
pub mod hoba;
#[cfg(feature = "mutual")]
pub mod mutual;
#[cfg(feature = "precis")]
pub mod precis;
#[cfg(feature = "scram")]
pub mod scram;
#[cfg(feature = "signatures")]
pub mod signatures;
#[cfg(test)]
mod test_keys;
#[cfg(any(feature = "basic", feature = "digest-auth", feature = "scram"))]
mod userpass;
