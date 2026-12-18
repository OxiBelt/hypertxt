//! The `Unencoded-Digest` and `Want-Unencoded-Digest` fields
//! (draft-ietf-httpbis-unencoded-digest-05), and the integrity fields as a
//! group.

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::field;
use whitetext_core::header::{HeaderMap, HeaderName};

use super::{CONTENT_DIGEST, REPR_DIGEST, WANT_CONTENT_DIGEST, WANT_REPR_DIGEST};
use super::{DigestField, FieldError, WantDigest};

/// `unencoded-digest` (draft-ietf-httpbis-unencoded-digest-05 §3).
pub const UNENCODED_DIGEST: HeaderName = HeaderName::from_static("unencoded-digest");
/// `want-unencoded-digest` (draft-ietf-httpbis-unencoded-digest-05 §4).
pub const WANT_UNENCODED_DIGEST: HeaderName = HeaderName::from_static("want-unencoded-digest");

/// The content coding of RFC 8188, whose `Unencoded-Digest` would reveal
/// the digest of the plaintext (draft §7).
const AES128GCM: &str = "aes128gcm";

/// The integrity fields (draft §2, which adds `Unencoded-Digest` to the
/// two of RFC 9530): which bytes each one digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntegrityField {
    /// `Content-Digest`: the message content, after content coding (RFC
    /// 9530 §2).
    Content,
    /// `Repr-Digest`: the whole selected representation data, with its
    /// content coding (RFC 9530 §3).
    Representation,
    /// `Unencoded-Digest`: the whole selected representation data with no
    /// content coding applied (draft §3). Without a content coding, it has
    /// the value of `Repr-Digest`.
    Unencoded,
}

impl IntegrityField {
    /// Every integrity field.
    pub const ALL: [Self; 3] = [Self::Content, Self::Representation, Self::Unencoded];

    /// The field's name.
    pub const fn name(self) -> HeaderName {
        match self {
            Self::Content => CONTENT_DIGEST,
            Self::Representation => REPR_DIGEST,
            Self::Unencoded => UNENCODED_DIGEST,
        }
    }

    /// The name of the integrity preference field that asks for it
    /// (RFC 9530 §4, draft §4).
    pub const fn preference_name(self) -> HeaderName {
        match self {
            Self::Content => WANT_CONTENT_DIGEST,
            Self::Representation => WANT_REPR_DIGEST,
            Self::Unencoded => WANT_UNENCODED_DIGEST,
        }
    }

    /// The field of `headers` (or of a trailer section), parsed from all
    /// its lines: `None` when it is absent, an error when the recipient is
    /// to ignore it (RFC 9651 §4.2). The field may come in a trailer
    /// section; a recipient may then merge it into the header section
    /// (draft §3, RFC 9110 §6.5.1).
    pub fn from_headers(self, headers: &HeaderMap) -> Option<Result<DigestField, FieldError>> {
        let mut lines = headers.get_all(self.name()).peekable();
        lines.peek()?;
        Some(DigestField::parse_lines(lines))
    }

    /// The preference field of `headers` that asks for this field: `None`
    /// when absent, an error when the recipient is to ignore it.
    pub fn preference_from_headers(
        self,
        headers: &HeaderMap,
    ) -> Option<Result<WantDigest, FieldError>> {
        let mut lines = headers.get_all(self.preference_name()).peekable();
        lines.peek()?;
        Some(WantDigest::parse_lines(lines))
    }
}

/// The content codings that `Content-Encoding` in `headers` lists, in the
/// order they were applied, lowercase (coding names are case-insensitive,
/// RFC 9110 §8.4.1), without `identity`, which is no coding.
pub fn content_codings(headers: &HeaderMap) -> Vec<String> {
    let mut codings = Vec::new();
    for line in headers.get_all(HeaderName::CONTENT_ENCODING) {
        for element in field::list(line.as_bytes()) {
            let Ok(name) = core::str::from_utf8(element) else {
                // Not a token: keep a coding that cannot be undone.
                codings.push(String::from("?"));
                continue;
            };
            let name = name.to_ascii_lowercase();
            if name != "identity" {
                codings.push(name);
            }
        }
    }
    codings
}

/// Whether the representation of a message with `headers` has no content
/// coding, so that its `Unencoded-Digest` and `Repr-Digest` have the same
/// value for the same algorithm (draft §3), and a recipient can verify
/// `Unencoded-Digest` without decoding anything (draft §5).
pub fn is_unencoded(headers: &HeaderMap) -> bool {
    content_codings(headers).is_empty()
}

/// Whether a sender should leave `Unencoded-Digest` out of a message with
/// `headers`: when its content coding encrypts the representation, such as
/// `aes128gcm` (RFC 8188), the digest of the plaintext would leak
/// information about it to anyone who sees the fields, so the field SHOULD
/// be omitted unless it is itself encrypted (draft §7).
pub fn unencoded_digest_is_sensitive(headers: &HeaderMap) -> bool {
    content_codings(headers).iter().any(|c| c == AES128GCM)
}
