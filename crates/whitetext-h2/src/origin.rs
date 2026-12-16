//! Origins (RFC 6454) as HTTP/2 extension frames name them, and the
//! Origin Set of a connection (RFC 8336 §2.3).
//!
//! An origin is kept in its ASCII serialization (RFC 6454 §6.2), with the
//! normalization of [`serialize`], so that two serializations of one
//! origin compare equal.

#[cfg(feature = "origin-frame")]
use std::collections::BTreeSet;

use whitetext_core::{Authority, Scheme};

#[cfg(feature = "origin-frame")]
use crate::frame::OriginFrame;

/// The ASCII serialization of the origin of `scheme` and `authority`
/// (RFC 6454 §6.2): scheme and host in lowercase, and the port unless it
/// is the scheme's default. The same as `whitetext_core::alt_svc::origin`.
pub fn serialize(scheme: &Scheme, authority: &Authority) -> String {
    let mut out = scheme.as_str().to_ascii_lowercase();
    out.push_str("://");
    out.push_str(&authority.host().to_ascii_lowercase());
    if let Some(port) = authority.port()
        && Some(port) != scheme.default_port()
    {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out
}

/// Parses the ASCII serialization of an `http` or `https` origin:
/// `scheme://host`, with an optional port other than 0, normalized like
/// [`serialize`]. `None` for anything else, such as a path, user
/// information or another scheme.
pub fn parse(bytes: &[u8]) -> Option<String> {
    let at = bytes.windows(3).position(|w| w == b"://")?;
    let scheme = Scheme::from_bytes(&bytes[..at]).ok()?;
    let name = scheme.as_str();
    if !(name.eq_ignore_ascii_case("http") || name.eq_ignore_ascii_case("https")) {
        return None;
    }
    let authority = Authority::from_bytes(&bytes[at + 3..]).ok()?;
    if authority.port() == Some(0) {
        return None;
    }
    Some(serialize(&scheme, &authority))
}

/// The Origin Set of an `h2` connection (RFC 8336 §2.3): the origins a
/// client may use the connection for, once a server sent an `ORIGIN`
/// frame.
///
/// Until then the set is uninitialized, and the client applies the
/// connection reuse rules of RFC 9113 §9.1.1. The first `ORIGIN` frame
/// the client processes initializes it with the initial origin, and every
/// processed frame adds its origins. A 421 (Misdirected Request) response
/// removes the origin of its request ([`misdirected`](Self::misdirected)).
///
/// The set holds at most [`MAX_ORIGINS`](Self::MAX_ORIGINS) origins of at
/// most [`MAX_ORIGIN_LEN`](Self::MAX_ORIGIN_LEN) octets; a server cannot
/// make it grow past that, and further origins are ignored.
#[cfg(feature = "origin-frame")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginSet {
    initial: String,
    origins: Option<BTreeSet<String>>,
}

#[cfg(feature = "origin-frame")]
impl OriginSet {
    /// The most origins a set holds, the initial origin included.
    pub const MAX_ORIGINS: usize = 128;
    /// The longest origin a set holds, in octets: `https://`, a host of
    /// 255 octets (a DNS name has at most 253) and `:65535`.
    pub const MAX_ORIGIN_LEN: usize = 8 + 255 + 6;

    /// An uninitialized set for a connection whose initial origin (§2.3)
    /// is `initial`: `https://`, the host sent in the TLS server name
    /// indication (or, without one, the server's IP address) and the
    /// server's port. `None` if `initial` is not such an origin.
    pub fn new(initial: &str) -> Option<Self> {
        let initial = parse(initial.as_bytes())?;
        if !initial.starts_with("https://") || initial.len() > Self::MAX_ORIGIN_LEN {
            return None;
        }
        Some(Self {
            initial,
            origins: None,
        })
    }

    /// The initial origin, normalized.
    pub fn initial(&self) -> &str {
        &self.initial
    }

    /// Whether an `ORIGIN` frame initialized the set.
    pub fn is_initialized(&self) -> bool {
        self.origins.is_some()
    }

    /// Processes an `ORIGIN` frame that a client received on an `h2`
    /// connection, not through a proxy (§2.2, Appendix A). A frame with a
    /// [reserved flag](OriginFrame::RESERVED_FLAGS) is ignored, and
    /// `false` returned. Otherwise the set is initialized if it was not,
    /// and the entries that parse as origins ([`parse`]) are added.
    pub fn receive(&mut self, frame: &OriginFrame<'_>) -> bool {
        if !frame.is_understood() {
            return false;
        }
        let initial = &self.initial;
        let origins = self
            .origins
            .get_or_insert_with(|| BTreeSet::from([initial.clone()]));
        for entry in frame.entries() {
            if origins.len() >= Self::MAX_ORIGINS {
                break;
            }
            if entry.len() > Self::MAX_ORIGIN_LEN {
                continue;
            }
            if let Some(origin) = parse(entry)
                && origin.len() <= Self::MAX_ORIGIN_LEN
            {
                origins.insert(origin);
            }
        }
        true
    }

    /// Removes `origin`, the origin of a request answered with 421
    /// (Misdirected Request), from an initialized set (§2.3). Whether it
    /// was in the set.
    pub fn misdirected(&mut self, origin: &str) -> bool {
        let (Some(origins), Some(origin)) = (&mut self.origins, parse(origin.as_bytes())) else {
            return false;
        };
        origins.remove(&origin)
    }

    /// Whether the set holds `origin`; `None` while it is uninitialized.
    /// A client MUST NOT consider the connection authoritative for an
    /// origin outside an initialized set (§2.4); one inside still needs a
    /// certificate valid for its host.
    pub fn contains(&self, origin: &str) -> Option<bool> {
        let origins = self.origins.as_ref()?;
        Some(parse(origin.as_bytes()).is_some_and(|o| origins.contains(&o)))
    }

    /// The origins of the set in sorted order, none while it is
    /// uninitialized.
    pub fn origins(&self) -> impl Iterator<Item = &str> {
        self.origins.iter().flatten().map(String::as_str)
    }

    /// Whether both sets are initialized and this one is a proper subset
    /// of `other`: a client SHOULD NOT send new requests on this
    /// connection then, and SHOULD close it once its requests are done
    /// (§2.4).
    pub fn is_proper_subset_of(&self, other: &Self) -> bool {
        match (&self.origins, &other.origins) {
            (Some(mine), Some(theirs)) => mine.len() < theirs.len() && mine.is_subset(theirs),
            _ => false,
        }
    }
}

#[cfg(test)]
#[path = "origin_tests.rs"]
mod tests;
