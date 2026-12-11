//! HTTP Origin-Bound Authentication, HOBA (RFC 7486, Experimental).
//!
//! In HOBA the client holds a key pair per web origin (and realm) instead
//! of a password, and authenticates by signing a server challenge:
//!
//! 1. the server answers `401` with `WWW-Authenticate: HOBA
//!    challenge=…, max-age=…` and optionally a `realm` ([`HobaChallenge`]);
//! 2. the client builds the to-be-signed blob of RFC 7486 §2
//!    ([`to_be_signed`]): its nonce, the algorithm number, the origin, the
//!    realm, its key identifier (`kid`) and the challenge, each preceded
//!    by its length; it signs the blob and sends `Authorization: HOBA
//!    result="kid.challenge.nonce.sig"` ([`ClientResult`]);
//! 3. the server looks up the public key registered for the `kid`, checks
//!    that the challenge is one it issued and is still fresh, and verifies
//!    the signature over the blob rebuilt with its own origin
//!    ([`IssuedChallenge::verify`]).
//!
//! The challenge is not kept by this module: the caller stores the
//! challenges it issues with the time it issued them
//! ([`IssuedChallenge`]), looks the one of a result up, and verifies the
//! result with it ([`IssuedChallenge::verify`], which consumes it and
//! documents single use and replay). A signature is valid for `max-age`
//! seconds after the challenge was sent and can be replayed within that
//! window (RFC 7486 §3, §8); a `max-age` of zero means that only one
//! signature is accepted for the challenge, within a lifetime the server
//! chooses.
//!
//! The example of RFC 7486 Appendix B, verified by the server; a client
//! signs with [`ClientResult::sign`]:
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use hypertxt_core::auth::Credentials;
//! use hypertxt_core::encoding::BASE64URL_NOPAD;
//! use hypertxt_security::crypto::rustcrypto::provider;
//! use hypertxt_security::crypto::{PublicKeyFormat, SignatureAlgorithm};
//! use hypertxt_security::hoba::{ClientResult, HobaChallenge, IssuedChallenge};
//!
//! // The key registered for the kid, an SPKI (in base64url in the RFC).
//! let spki = BASE64URL_NOPAD.decode(concat!(
//!     "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAviE8fMrGIPZN9up94M28",
//!     "6o38B99fsz5cUqYHXXJlnHIi6gGKjqLgn3P7n4snUSQswLExrkhSr0TPhRDuPH_t",
//!     "fXLKLBbh17ofB7t7shnPKxmyZ69hCLbe7pB1HvaBzTxPC2KOqskDiDBOQ6-JLHQ8",
//!     "egXB14W-641RQt0CsC5nXzo92kPCdV4NZ45MW0ws3twCIUDCH0nibIG9SorrBbCl",
//!     "DPHQZS5Dk5pgS7P5hrAr634Zn4bzXhUnm7cON2x4rv83oqB3lRqjF4T9exEMyZBS",
//!     "L26m5KbK860uSOKywI0xp4ymnHMc6Led5qfEMnJC9PEI90tIMcgdHrmdHC_vpldG",
//!     "DQIDAQAB",
//! ).as_bytes())?;
//! let rsa = provider().signature(SignatureAlgorithm::RsaPkcs1v15Sha256)?;
//! let key = rsa.verifying_key(PublicKeyFormat::SpkiDer, &spki)?;
//!
//! // The challenge the server issued at time 1000, valid for 10 seconds.
//! let challenge =
//!     HobaChallenge::with_challenge("pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=", 10)?;
//! let issued = IssuedChallenge::new(challenge, 1000);
//! let authorization = concat!(
//!     r#"HOBA result="vesscamS2Kze4FFOg3e2UyCJPhuQ6_3_gzN-k_L6t3w."#,
//!     "pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=.Pm3yUW-sW5Q.",
//!     "VD-0LGVBVEVjfq4xEd35FjnOrIqzJ2OQMx5w8E52dgVvxFD6R0ryEsHcD31ykh0i",
//!     "4YIzIHXirx7bE4x9yP-9fMBCEwnHJsYwYQhfRpmScwAz-Ih1Hn4yORTb-U66miUz",
//!     "q04ZgTHm4jAj45afU20wYpGXY2r3W-FRKc6J6Glv_zI_ROghERalxgXG-QVGZrKP",
//!     "tG0V593Yf9IPnFSpLyW6fnxscCMWUA9T-4NjMdypI-Ze4HsC9J06tRTOunQdofr9",
//!     "6ZJ2i9LE6uKSUDLCD2oeEeSEvUR--4OGtrgjzYysHZkdVSxAi7OoQBK34EUWg9kI",
//!     r#"S13qQA43m4IMExkbApqrSg""#,
//! );
//! let result = ClientResult::from_credentials(&Credentials::parse(authorization.as_bytes())?)?;
//! assert_eq!(result.kid(), "vesscamS2Kze4FFOg3e2UyCJPhuQ6_3_gzN-k_L6t3w");
//! // Verified at time 1005 against the server's own origin; a challenge
//! // with `max-age=0` would be good for one signature within 60 seconds.
//! let again = issued.verify(&result, &*key, "https://example.com:443", 1005, 60)?;
//! // RFC 7486 accepts more signatures until `max-age`; drop it for single use.
//! assert!(again.is_some());
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Algorithms
//!
//! The algorithm is not sent: both sides know it from the registered key.
//! [`Algorithm::RsaSha256`] (number 0) is mandatory and
//! [`Algorithm::RsaSha1`] (number 1) optional (RFC 7486 §7, §9.3), both
//! RSASSA-PKCS1-v1_5 through the provider's signature schemes. RSA-SHA1 is
//! weak (SHA-1 collisions) and kept only because the registry lists it.
//! RFC 7486 §7 asks for moduli of at least 2048 bits. The RustCrypto
//! provider enforces 2048-bit moduli or more when it reads a key; other
//! providers may not, and with them the key size is the caller's to check
//! when it registers a key.
//!
//! # What this module does not do
//!
//! HOBA is more than its HTTP exchange. These parts are not protocol data
//! that this module could parse or check, and are left to applications:
//!
//! - HOBA-js (RFC 7486 §4), a design pattern for JavaScript in web pages;
//! - the registration (joining) of a key, a form POSTed to
//!   `/.well-known/hoba/register` with the PEM public key, the key and
//!   device identifier types and values (§6.1), and the binding of more
//!   keys to an account (§6.2);
//! - logging out with a POST to `/.well-known/hoba/logout` (§6.3), and the
//!   session cookies that follow authentication (§1.1).
//!
//! This module gives the well-known paths ([`WELL_KNOWN_REGISTER`],
//! [`WELL_KNOWN_LOGOUT`], [`WELL_KNOWN_GETCHAL`]), reads the body of a
//! fresh challenge response ([`parse_getchal_body`], §6.4) and the
//! `Hobareg` field that ends a registration ([`Hobareg`], §6.1.1).
//!
//! RFC 7486 §6 requires TLS for everything but the authentication itself,
//! and §8.1 strongly recommends TLS for it too, since the `kid` is a
//! stable identifier; §3 also has the server check that the origin of the
//! signature is that of its TLS certificates. This phase of hypertxt has
//! no TLS: the caller passes the origin it serves, and enforcing TLS waits
//! for the TLS integration.
//!
//! # Syntax and limits
//!
//! `kid`, `nonce` and `sig` are base64url characters (`=` included), as
//! Figure 1 of RFC 7486 says; `sig` is decoded with or without padding,
//! strictly. Appendix B of RFC 7486 signs a challenge in the standard
//! base64 alphabet (with `/`), so a challenge may also hold `+` and `/`;
//! the challenges this module issues are base64url. The origin is
//! `scheme "://" host ":" port`, with the port always present (§2),
//! normalized as RFC 6454 §6.2 serializes origins (lowercase scheme and
//! host, a port without leading zeros, an IPv6 host in brackets). A
//! client result is at most [`MAX_RESULT_LEN`] octets, a challenge, `kid`
//! or nonce at most [`MAX_FIELD_LEN`], an origin or realm at most
//! [`MAX_FIELD_LEN`] and a signature at most [`MAX_SIGNATURE_LEN`] octets
//! decoded.

use alloc::string::String;
use core::fmt;

use hypertxt_core::header::HeaderName;

use crate::crypto::{CryptoError, SignatureAlgorithm};

mod result;
#[cfg(test)]
mod sign_tests;
#[cfg(test)]
mod tests;

pub use result::{ClientResult, HobaChallenge, IssuedChallenge, to_be_signed};

/// The authentication scheme name.
pub const SCHEME: &str = "HOBA";

/// `hobareg` (RFC 7486 §6.1.1, §9.6).
pub const HOBAREG: HeaderName = HeaderName::from_static("hobareg");

/// The registration URI path (RFC 7486 §6.1).
pub const WELL_KNOWN_REGISTER: &str = "/.well-known/hoba/register";
/// The logout URI path (RFC 7486 §6.3).
pub const WELL_KNOWN_LOGOUT: &str = "/.well-known/hoba/logout";
/// The URI path to POST to for a fresh challenge (RFC 7486 §6.4).
pub const WELL_KNOWN_GETCHAL: &str = "/.well-known/hoba/getchal";

/// The longest challenge, `kid`, nonce, origin or realm, in octets.
pub const MAX_FIELD_LEN: usize = 1024;
/// The longest signature, in octets: that of an 8192-bit RSA key.
pub const MAX_SIGNATURE_LEN: usize = 1024;
/// The longest client result (`kid.challenge.nonce.sig`), in octets.
pub const MAX_RESULT_LEN: usize = 8192;

/// The number of random octets of a challenge that
/// [`HobaChallenge::new`] draws: 256 bits, above the 128 of RFC 7486 §2.
const CHALLENGE_LEN: usize = 32;
/// The number of random octets of a client nonce: 128 bits, above the 64
/// that RFC 7486 §2 recommends.
const NONCE_LEN: usize = 16;

/// A HOBA signature algorithm (RFC 7486 §9.3).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// 0: RSASSA-PKCS1-v1_5 with SHA-256, mandatory (RFC 7486 §7).
    RsaSha256,
    /// 1: RSASSA-PKCS1-v1_5 with SHA-1, optional and weak.
    RsaSha1,
}

impl Algorithm {
    /// The registered number.
    pub const fn number(self) -> u8 {
        match self {
            Self::RsaSha256 => 0,
            Self::RsaSha1 => 1,
        }
    }

    /// The algorithm of a registered number.
    pub const fn from_number(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::RsaSha256),
            1 => Some(Self::RsaSha1),
            _ => None,
        }
    }

    /// The provider's signature algorithm.
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::RsaSha256 => SignatureAlgorithm::RsaPkcs1v15Sha256,
            Self::RsaSha1 => SignatureAlgorithm::RsaPkcs1v15Sha1,
        }
    }

    /// The HOBA algorithm of a provider's signature algorithm, if it has
    /// one.
    pub const fn from_signature_algorithm(algorithm: SignatureAlgorithm) -> Option<Self> {
        match algorithm {
            SignatureAlgorithm::RsaPkcs1v15Sha256 => Some(Self::RsaSha256),
            SignatureAlgorithm::RsaPkcs1v15Sha1 => Some(Self::RsaSha1),
            _ => None,
        }
    }
}

/// An error of HOBA.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A field, parameter or result does not follow RFC 7486, or a
    /// base64url value is not canonical. A server fails the
    /// authentication and a client abandons it (RFC 7486 §2).
    Malformed,
    /// A value is longer than its limit.
    TooLong,
    /// The scheme is not `HOBA`.
    NotHoba,
    /// The key's algorithm is not a HOBA algorithm.
    UnsupportedAlgorithm,
    /// The origin is not `scheme "://" host ":" port`.
    InvalidOrigin,
    /// The result's challenge is not the issued one.
    ChallengeMismatch,
    /// The challenge is older than its `max-age`.
    Expired,
    /// The signature does not verify with the key.
    InvalidSignature,
    /// A cryptographic operation failed.
    Crypto(CryptoError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("HOBA: malformed value"),
            Self::TooLong => f.write_str("HOBA: value too long"),
            Self::NotHoba => f.write_str("HOBA: not the HOBA scheme"),
            Self::UnsupportedAlgorithm => f.write_str("HOBA: unsupported signature algorithm"),
            Self::InvalidOrigin => f.write_str("HOBA: invalid origin"),
            Self::ChallengeMismatch => f.write_str("HOBA: challenge mismatch"),
            Self::Expired => f.write_str("HOBA: challenge expired"),
            Self::InvalidSignature => f.write_str("HOBA: invalid signature"),
            Self::Crypto(e) => write!(f, "HOBA: {e}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// The value of a `Hobareg` response field (RFC 7486 §6.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hobareg {
    /// `regok`: the registration has succeeded, if the response is 2xx.
    RegOk,
    /// `reginwork`: the registration is in an intermediate state.
    RegInWork,
}

impl Hobareg {
    /// Reads a field value, without regard to case. A list, or any value
    /// other than the two of the ABNF, reads as `reginwork`, as RFC 7486
    /// §6.1.1 says. Registration has succeeded only on `regok` in a 2xx
    /// response, which the caller checks.
    pub fn parse(value: &[u8]) -> Self {
        let value = hypertxt_core::field::trim_ows(value);
        if value.eq_ignore_ascii_case(b"regok") {
            Self::RegOk
        } else {
            Self::RegInWork
        }
    }

    /// The field value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegOk => "regok",
            Self::RegInWork => "reginwork",
        }
    }
}

/// Reads the body of a successful POST to [`WELL_KNOWN_GETCHAL`]: a fresh
/// challenge, whitespace ignored (RFC 7486 §6.4). Fails with
/// [`Error::Malformed`] unless what remains is a challenge, and with
/// [`Error::TooLong`] past [`MAX_FIELD_LEN`] octets.
pub fn parse_getchal_body(body: &[u8]) -> Result<String, Error> {
    let mut out = String::new();
    for &b in body.iter().filter(|b| !b.is_ascii_whitespace()) {
        // A challenge is ASCII: refuse other octets at once, so that each
        // pushed octet is one octet of `out`.
        if !b.is_ascii() {
            return Err(Error::Malformed);
        }
        if out.len() >= MAX_FIELD_LEN {
            return Err(Error::TooLong);
        }
        out.push(char::from(b));
    }
    if !is_challenge(&out) {
        return Err(Error::Malformed);
    }
    Ok(out)
}

/// `1*base64urlchars` (RFC 7486 Figure 1): digits, letters, `-`, `_`,
/// `=`.
fn is_base64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}

/// A challenge: base64url characters, or the `+` and `/` of base64 that
/// Appendix B of RFC 7486 uses.
fn is_challenge(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'+' | b'/'))
}

/// Checks a field of the result against its syntax and length.
fn check_field(s: &str, valid: fn(&str) -> bool) -> Result<(), Error> {
    if s.len() > MAX_FIELD_LEN {
        Err(Error::TooLong)
    } else if valid(s) {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

/// Normalizes an origin, `scheme "://" host ":" port` (RFC 7486 §2), as
/// the ASCII serialization of RFC 6454 §6.2 does: the scheme (of RFC 3986
/// §3.1) and the host are lowercased, and the port, always present, is a
/// decimal number up to 65535 without leading zeros. The host is a name
/// or IPv4 address of ASCII characters other than `/`, `?`, `#`, `@`,
/// `[`, `]`, `:`, spaces and controls, or an IPv6 literal in brackets
/// (hexadecimal digits, `:` and `.`). An internationalized name is passed
/// in its A-label form, as RFC 6454 §6.2 serializes it.
fn normalize_origin(origin: &str) -> Result<String, Error> {
    if origin.len() > MAX_FIELD_LEN {
        return Err(Error::TooLong);
    }
    let (scheme, rest) = origin.split_once("://").ok_or(Error::InvalidOrigin)?;
    let scheme_ok = !scheme.is_empty()
        && scheme.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_alphabetic()
                || (i > 0 && (b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')))
        });
    let (host, port) = match rest.strip_prefix('[') {
        Some(literal) => {
            let (address, port) = literal.split_once(']').ok_or(Error::InvalidOrigin)?;
            let ok = address.contains(':')
                && address
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'));
            let port = port.strip_prefix(':').ok_or(Error::InvalidOrigin)?;
            if !ok {
                return Err(Error::InvalidOrigin);
            }
            (
                rest.get(..address.len() + 2).ok_or(Error::InvalidOrigin)?,
                port,
            )
        }
        None => {
            let (host, port) = rest.split_once(':').ok_or(Error::InvalidOrigin)?;
            let ok = !host.is_empty()
                && host.bytes().all(|b| {
                    b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'@' | b'[' | b']')
                });
            if !ok {
                return Err(Error::InvalidOrigin);
            }
            (host, port)
        }
    };
    let port_ok = !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && (port.len() == 1 || !port.starts_with('0'))
        && port.parse::<u32>().is_ok_and(|p| p <= 65535);
    if !scheme_ok || !port_ok {
        return Err(Error::InvalidOrigin);
    }
    let mut out = String::with_capacity(origin.len());
    out.push_str(scheme);
    out.push_str("://");
    out.push_str(host);
    out.push(':');
    out.push_str(port);
    out.make_ascii_lowercase();
    Ok(out)
}
