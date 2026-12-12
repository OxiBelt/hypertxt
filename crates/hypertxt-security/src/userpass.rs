//! The preparation of user names and passwords that the password-based
//! authentication schemes share: `Basic` with `charset="UTF-8"` (RFC 7617
//! §2.1), `Digest` (RFC 7616 §4) and SCRAM (RFC 7804 §2.2).
//!
//! They cite the profiles of RFC 7613, which RFC 8265 obsoletes without
//! changing them: UsernameCasePreserved for the user name and
//! OpaqueString for the password. A user name made of space-separated
//! userparts, such as `Jäsøn Doe` in RFC 7616 §3.9.2, is the
//! `username = userpart *(1*SP userpart)` of RFC 8265 §3.1 (an
//! application-layer construct, §3.5): each userpart is enforced on its
//! own, the spaces between them are kept as received, and the name may
//! not start or end with a space. `Basic` and `Digest` also refuse a
//! colon in the user name, which their syntax reserves:
//! [`enforce_username`] adds that rule to [`enforce_userparts`].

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
    #[cfg(any(feature = "basic", feature = "digest-auth"))]
    Colon,
}

/// Enforces UsernameCasePreserved on each userpart of `input`, a
/// `username` of RFC 8265 §3.1: userparts separated by one or more
/// U+0020 SPACE, which are kept. An empty name, or one that starts or
/// ends with a space, fails with [`precis::Error::Empty`].
pub(crate) fn enforce_userparts(input: &str) -> Result<String, precis::Error> {
    if input.is_empty() || input.starts_with(' ') || input.ends_with(' ') {
        return Err(precis::Error::Empty);
    }
    let mut out = String::with_capacity(input.len());
    for (i, part) in input.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        // Between two spaces of a run of spaces.
        if part.is_empty() {
            continue;
        }
        out.push_str(&UsernameCasePreserved.enforce(part)?);
    }
    Ok(out)
}

/// [`enforce_userparts`], and no colon (after the width mapping), as
/// `Basic` and `Digest` require.
#[cfg(any(feature = "basic", feature = "digest-auth"))]
pub(crate) fn enforce_username(input: &str) -> Result<String, PrepareError> {
    let out = enforce_userparts(input).map_err(PrepareError::Precis)?;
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
#[cfg(any(feature = "basic", feature = "digest-auth"))]
pub(crate) fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}
