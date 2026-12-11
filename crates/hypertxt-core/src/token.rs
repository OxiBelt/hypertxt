//! Character classes of RFC 9110 §5.6.2.

/// Whether `byte` is a `tchar` (RFC 9110 §5.6.2).
pub const fn is_tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
    )
}

/// Whether `bytes` is a non-empty token (RFC 9110 §5.6.2).
pub fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_tchar(b))
}

/// Writes field bytes as text: printable ASCII as is, other bytes (such as
/// `obs-text`) as `\xNN` escapes.
pub(crate) fn write_escaped(f: &mut core::fmt::Formatter<'_>, bytes: &[u8]) -> core::fmt::Result {
    for run in bytes.split_inclusive(|b| !matches!(b, b' '..=b'~')) {
        let (text, last) = match run.split_last() {
            Some((&b, text)) if !matches!(b, b' '..=b'~') => (text, Some(b)),
            _ => (run, None),
        };
        // `text` is printable ASCII.
        f.write_str(core::str::from_utf8(text).unwrap_or_default())?;
        if let Some(b) = last {
            write!(f, "\\x{b:02x}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_characters() {
        assert!(is_token(b"Content-Type"));
        assert!(is_token(b"x!#$%&'*+-.^_`|~9"));
        for bad in [&b""[..], b"a b", b"a:b", b"a\"", b"(", b"\x7f", b"\x80"] {
            assert!(!is_token(bad), "{bad:?}");
        }
    }
}
