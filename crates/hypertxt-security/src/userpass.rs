//! The preparation of user names and passwords that the password-based
//! authentication schemes share: `Basic` with `charset="UTF-8"` (RFC 7617
//! §2.1) and `Digest` (RFC 7616 §4).
//!
//! Both schemes cite the profiles of RFC 7613, which RFC 8265 obsoletes
//! without changing them: UsernameCasePreserved for the user name, which
//! may not hold a colon, and OpaqueString for the password. A user name
//! made of space-separated userparts, such as `Jäsøn Doe` in RFC 7616
//! §3.9.2, is the application-layer construct of RFC 8265 §3.5: each
//! userpart is enforced on its own and the parts are joined with one
//! U+0020 SPACE.

use alloc::string::String;

use zeroize::Zeroizing;

use crate::precis::{self, OpaqueString, UsernameCasePreserved};

/// Why a user name or a password cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrepareError {
    /// A PRECIS rule does not hold.
    Precis(precis::Error),
    /// The user name holds a colon (after the width mapping, which maps
    /// U+FF1A FULLWIDTH COLON to `:`).
    Colon,
}

/// Enforces UsernameCasePreserved on each space-separated userpart of
/// `input` (RFC 8265 §3.5). An empty userpart (leading, trailing or
/// doubled spaces) fails with [`precis::Error::Empty`].
pub(crate) fn enforce_username(input: &str) -> Result<String, PrepareError> {
    let mut out = String::with_capacity(input.len());
    for (i, part) in input.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let part = UsernameCasePreserved
            .enforce(part)
            .map_err(PrepareError::Precis)?;
        out.push_str(&part);
    }
    if out.contains(':') {
        return Err(PrepareError::Colon);
    }
    Ok(out)
}

/// Enforces OpaqueString on `input` (RFC 8265 §4.2).
pub(crate) fn enforce_password(input: &str) -> Result<Zeroizing<String>, PrepareError> {
    OpaqueString
        .enforce(input)
        .map(Zeroizing::new)
        .map_err(PrepareError::Precis)
}

/// Whether `bytes` holds an ASCII control character (RFC 5234 `CTL`:
/// 0x00 to 0x1F and 0x7F).
#[cfg(feature = "basic")]
pub(crate) fn has_ascii_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
}

/// Whether `text` holds a control character: an ASCII `CTL` or a C1
/// control (U+0080 to U+009F).
pub(crate) fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}
