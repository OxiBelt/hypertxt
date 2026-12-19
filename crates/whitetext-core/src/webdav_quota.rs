//! Quota and size properties of WebDAV (RFC 4331), without I/O.
//!
//! Two live properties, required on collections and optional elsewhere:
//! `DAV:quota-available-bytes`, the octets that may still be allocated to
//! the resource, and `DAV:quota-used-bytes`, the octets counted against
//! that quota, members included ([`Quota`]). Both are protected: a
//! `PROPPATCH` that writes them should get 403 (Forbidden) with
//! `DAV:cannot-modify-protected-property`
//! ([`condition::CANNOT_MODIFY_PROTECTED_PROPERTY`]). `PROPFIND` with
//! `DAV:allprop` should not return them, but `DAV:propname` lists them
//! (§2). A server without a quota on a resource may leave
//! `quota-available-bytes` out (404 in the answer); RFC 4331 recommends
//! reporting the free disk space instead (§3).
//!
//! A request that would exceed a quota or the disk fails with 507
//! (Insufficient Storage) and [`QUOTA_NOT_EXCEEDED`] or
//! [`SUFFICIENT_DISK_SPACE`] in a `DAV:error` body (§6).
//!
//! [`condition::CANNOT_MODIFY_PROTECTED_PROPERTY`]:
//!     crate::webdav::condition::CANNOT_MODIFY_PROTECTED_PROPERTY

use alloc::string::ToString;

use crate::webdav::body::BodyError;
use crate::webdav::xml::{Element, Name};

/// `DAV:quota-available-bytes` (RFC 4331 §3).
pub const QUOTA_AVAILABLE_BYTES: Name = Name::dav("quota-available-bytes");
/// `DAV:quota-used-bytes` (RFC 4331 §4).
pub const QUOTA_USED_BYTES: Name = Name::dav("quota-used-bytes");
/// `DAV:quota-not-exceeded`: the request must not exceed the quota (RFC
/// 4331 §6), with 507 (Insufficient Storage).
pub const QUOTA_NOT_EXCEEDED: Name = Name::dav("quota-not-exceeded");
/// `DAV:sufficient-disk-space`: there must be enough physical space for
/// the request (RFC 4331 §6), with 507 (Insufficient Storage).
pub const SUFFICIENT_DISK_SPACE: Name = Name::dav("sufficient-disk-space");

/// The quota properties of a resource.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Quota {
    /// `DAV:quota-available-bytes`, or `None` for no limit.
    pub available: Option<u64>,
    /// `DAV:quota-used-bytes`.
    pub used: u64,
}

impl Quota {
    /// The `DAV:quota-available-bytes` property element, if there is a
    /// limit.
    pub fn available_element(&self) -> Option<Element> {
        self.available
            .map(|n| bytes_element(QUOTA_AVAILABLE_BYTES, n))
    }

    /// The `DAV:quota-used-bytes` property element.
    pub fn used_element(&self) -> Element {
        bytes_element(QUOTA_USED_BYTES, self.used)
    }

    /// Whether `more` octets fit in the available space.
    pub fn allows(&self, more: u64) -> bool {
        self.available.is_none_or(|available| more <= available)
    }
}

/// A property element holding a number of octets.
pub fn bytes_element(name: Name, bytes: u64) -> Element {
    Element::new(name).with_text(bytes.to_string())
}

/// Reads a property element holding a number of octets, such as
/// `DAV:quota-available-bytes`: decimal digits with optional whitespace
/// around them, at most `u64::MAX`.
pub fn parse_bytes(element: &Element) -> Result<u64, BodyError> {
    let text = element.text();
    let digits = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || element.elements().next().is_some()
    {
        return Err(BodyError::Invalid("bytes"));
    }
    digits.parse().map_err(|_| BodyError::Invalid("bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webdav::xml::{self, Limits};

    #[test]
    fn properties() {
        // RFC 4331 §5.
        let quota = Quota {
            available: Some(596_650),
            used: 403_350,
        };
        let available = quota.available_element().unwrap();
        assert_eq!(available.text(), "596650");
        assert_eq!(parse_bytes(&available), Ok(596_650));
        assert_eq!(parse_bytes(&quota.used_element()), Ok(403_350));
        assert!(quota.allows(596_650) && !quota.allows(596_651));
        let unlimited = Quota::default();
        assert!(unlimited.available_element().is_none() && unlimited.allows(u64::MAX));
        let parsed = xml::parse(
            b"<D:quota-used-bytes xmlns:D='DAV:'>\n 18446744073709551615 </D:quota-used-bytes>",
            &Limits::DEFAULT,
        )
        .unwrap();
        assert_eq!(parse_bytes(&parsed), Ok(u64::MAX));
        for bad in [
            "<x>18446744073709551616</x>",
            "<x>-1</x>",
            "<x>1 2</x>",
            "<x/>",
            "<x>+1</x>",
            "<x>1<y/></x>",
        ] {
            let element = xml::parse(bad.as_bytes(), &Limits::DEFAULT).unwrap();
            assert!(parse_bytes(&element).is_err(), "{bad}");
        }
    }
}
