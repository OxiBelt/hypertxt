//! The field values: `Content-Digest` and `Repr-Digest` as received, and
//! the `Want-*` preference fields (RFC 9530 §2, §3, §4).

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;

use whitetext_core::header::HeaderValue;
use whitetext_core::sf::{BareItem, Dictionary, Key, ListEntry, ParseError};

use super::{Algorithm, Error, MAX_PREFERENCE};

/// A received field that the recipient ignores as a whole (RFC 9651
/// §2.2, §4.2): treat it as absent.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldError {
    /// The value is not a Structured Field Dictionary.
    Parse(ParseError),
    /// The member of a registered algorithm has a value the field does not
    /// allow: not a Byte Sequence in `Content-Digest` or `Repr-Digest`, not
    /// an Integer from 0 to 10 in a `Want-*` field.
    InvalidMember(Algorithm),
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => e.fmt(f),
            Self::InvalidMember(a) => write!(f, "invalid {a} member in a digest field"),
        }
    }
}

impl core::error::Error for FieldError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Parse(e) => Some(e),
            Self::InvalidMember(_) => None,
        }
    }
}

impl From<ParseError> for FieldError {
    fn from(e: ParseError) -> Self {
        Self::Parse(e)
    }
}

/// The members of `dict` whose key is a registered algorithm, with their
/// algorithm and the value `convert` makes of them; members with other
/// keys are ignored (RFC 9651 §3.2). A member that is an Inner List, or
/// whose bare item `convert` refuses, fails with
/// [`FieldError::InvalidMember`]. Dictionary keys are unique, so there is
/// at most one member per algorithm.
fn registered<T>(
    dict: &Dictionary,
    convert: impl Fn(&BareItem) -> Option<T>,
) -> Result<Vec<(Algorithm, T)>, FieldError> {
    let mut out = Vec::new();
    for (key, member) in dict.iter() {
        let Some(algorithm) = Algorithm::from_key(key.as_str()) else {
            continue;
        };
        let value = member
            .as_item()
            .and_then(|item| convert(&item.bare_item))
            .ok_or(FieldError::InvalidMember(algorithm))?;
        out.push((algorithm, value));
    }
    Ok(out)
}

/// The Dictionary key of `algorithm`. Registered keys are valid Keys, so
/// this never fails (a test checks every one).
fn key(algorithm: Algorithm) -> Option<Key> {
    Key::new(algorithm.key()).ok()
}

/// A received `Content-Digest` or `Repr-Digest` field (RFC 9530 §2, §3):
/// the digests of its registered algorithms, in field order.
///
/// Members with unregistered keys and parameters are ignored; a member of
/// a registered algorithm that is not a Byte Sequence has the whole field
/// ignored ([`FieldError::InvalidMember`]). Digests of deprecated
/// algorithms are kept, so that the caller can see them, but
/// [`DigestField::verify`] never accepts them. A digest is kept with
/// whatever length it has: one of the wrong length for its algorithm
/// fails verification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DigestField {
    entries: Vec<(Algorithm, Vec<u8>)>,
}

impl DigestField {
    /// Parses a field value. On failure, the recipient ignores the field
    /// (RFC 9651 §2.2, §4.2).
    pub fn parse(value: &[u8]) -> Result<Self, FieldError> {
        Self::from_dictionary(&Dictionary::parse(value)?)
    }

    /// Parses a field sent as several field lines, for example the values
    /// of `HeaderMap::get_all`, as their combination (RFC 9110 §5.3).
    pub fn parse_lines<I>(lines: I) -> Result<Self, FieldError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::from_dictionary(&Dictionary::parse_lines(lines)?)
    }

    /// The digests of a parsed Dictionary.
    pub fn from_dictionary(dict: &Dictionary) -> Result<Self, FieldError> {
        let entries = registered(dict, |value| value.as_byte_sequence().map(<[u8]>::to_vec))?;
        Ok(Self { entries })
    }

    /// The digest of `algorithm`, if the field has one.
    pub fn get(&self, algorithm: Algorithm) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(a, _)| *a == algorithm)
            .map(|(_, d)| d.as_slice())
    }

    /// The digests, in field order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (Algorithm, &[u8])> {
        self.entries.iter().map(|(a, d)| (*a, d.as_slice()))
    }

    /// The algorithms of the field, in field order.
    pub fn algorithms(&self) -> impl ExactSizeIterator<Item = Algorithm> + '_ {
        self.entries.iter().map(|(a, _)| *a)
    }

    /// The number of digests of registered algorithms.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the field has no digest of a registered algorithm.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether the field has a digest of a supported (Active) algorithm.
    pub fn has_supported(&self) -> bool {
        self.algorithms().any(Algorithm::is_supported)
    }
}

/// A `Want-Content-Digest` or `Want-Repr-Digest` field (RFC 9530 §4): a
/// preference from 0 to 10 for each algorithm, where 10 is the most
/// preferred and 0 means "not acceptable".
///
/// When parsing, members with unregistered keys and parameters are
/// ignored; a member of a registered algorithm that is not an Integer
/// from 0 to 10 has the whole field ignored
/// ([`FieldError::InvalidMember`]), as RFC 9651 §2.2 requires.
/// Preferences are only a hint: a sender may use another algorithm or
/// none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WantDigest {
    entries: Vec<(Algorithm, u8)>,
}

impl WantDigest {
    /// A field without preferences.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Parses a field value. On failure, the recipient ignores the field
    /// (RFC 9651 §2.2, §4.2).
    pub fn parse(value: &[u8]) -> Result<Self, FieldError> {
        Self::from_dictionary(&Dictionary::parse(value)?)
    }

    /// Parses a field sent as several field lines, as their combination
    /// (RFC 9110 §5.3).
    pub fn parse_lines<I>(lines: I) -> Result<Self, FieldError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::from_dictionary(&Dictionary::parse_lines(lines)?)
    }

    /// The preferences of a parsed Dictionary.
    pub fn from_dictionary(dict: &Dictionary) -> Result<Self, FieldError> {
        let entries = registered(dict, |value| {
            let n = value.as_integer()?;
            u8::try_from(n).ok().filter(|&p| p <= MAX_PREFERENCE)
        })?;
        Ok(Self { entries })
    }

    /// Sets the preference for `algorithm`, returning the previous one. A
    /// new algorithm is appended. Fails above [`MAX_PREFERENCE`]. A
    /// deprecated algorithm is accepted, as RFC 9530 allows, but only `0`
    /// (not acceptable) is a useful preference for it.
    pub fn insert(&mut self, algorithm: Algorithm, preference: u8) -> Result<Option<u8>, Error> {
        if preference > MAX_PREFERENCE {
            return Err(Error::InvalidPreference(preference));
        }
        match self.entries.iter_mut().find(|(a, _)| *a == algorithm) {
            Some((_, p)) => Ok(Some(core::mem::replace(p, preference))),
            None => {
                self.entries.push((algorithm, preference));
                Ok(None)
            }
        }
    }

    /// The preference for `algorithm`, if the field has one.
    pub fn get(&self, algorithm: Algorithm) -> Option<u8> {
        self.entries
            .iter()
            .find(|(a, _)| *a == algorithm)
            .map(|(_, p)| *p)
    }

    /// The preferences, in field order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (Algorithm, u8)> + '_ {
        self.entries.iter().copied()
    }

    /// The number of preferences.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are no preferences.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The supported algorithm to send: the one with the highest
    /// preference, never one with preference 0 ("not acceptable") or a
    /// deprecated one; between equal preferences, the stronger one
    /// (`sha-512`). `None` when no supported algorithm is acceptable: the
    /// sender may then use any algorithm or omit the field.
    pub fn preferred(&self) -> Option<Algorithm> {
        self.preferred_among(Algorithm::SUPPORTED)
    }

    /// As [`Self::preferred`], among `candidates` only (for example the
    /// algorithms of a provider or of a local policy). Deprecated
    /// candidates are never chosen.
    pub fn preferred_among(&self, candidates: &[Algorithm]) -> Option<Algorithm> {
        self.entries
            .iter()
            .filter(|(a, p)| *p > 0 && a.is_supported() && candidates.contains(a))
            .min_by_key(|(a, p)| (Reverse(*p), a.strength_rank()))
            .map(|(a, _)| *a)
    }

    /// The field as a Dictionary of Integers, in order.
    pub fn to_dictionary(&self) -> Dictionary {
        self.entries
            .iter()
            .filter_map(|&(a, p)| Some((key(a)?, ListEntry::from(BareItem::Integer(p.into())))))
            .collect()
    }

    /// Serializes the field value canonically (RFC 9651 §4.1). A field
    /// without preferences serializes to an empty string, which stands for
    /// an omitted field.
    pub fn serialize(&self) -> Result<String, Error> {
        Ok(self.to_dictionary().serialize()?)
    }

    /// The field value. A field without preferences fails: it is omitted
    /// instead (RFC 9651 §4.1).
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        Ok(self.to_dictionary().to_header_value()?)
    }
}

/// Builds the Dictionary of digests, used by [`super::Digests`].
pub(super) fn digest_dictionary<'a>(
    digests: impl Iterator<Item = (Algorithm, &'a [u8])>,
) -> Dictionary {
    digests
        .filter_map(|(a, d)| {
            let member = ListEntry::from(BareItem::ByteSequence(d.to_vec()));
            Some((key(a)?, member))
        })
        .collect()
}
