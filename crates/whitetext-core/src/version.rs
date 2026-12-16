//! HTTP versions.

use core::fmt;

/// An HTTP version.
///
/// Version 0.9 is not supported by any whitetext layer and has no value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Version {
    /// HTTP/1.0 (RFC 1945), spoken by HTTP/1.1 implementations for
    /// compatibility (RFC 9112 §2.3).
    Http10,
    /// HTTP/1.1 (RFC 9112).
    #[default]
    Http11,
    /// HTTP/2 (RFC 9113).
    Http2,
    /// HTTP/3 (RFC 9114).
    Http3,
}

impl Version {
    /// The protocol name and version as in an HTTP/1.x start line, such as
    /// `HTTP/1.1`, and `HTTP/2` and `HTTP/3` for the later versions.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn names_and_order() {
        assert_eq!(Version::default(), Version::Http11);
        assert_eq!(Version::Http10.to_string(), "HTTP/1.0");
        assert!(Version::Http10 < Version::Http11);
        assert!(Version::Http11 < Version::Http2);
    }
}
