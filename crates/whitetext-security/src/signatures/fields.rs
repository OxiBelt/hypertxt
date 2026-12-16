//! The `Signature-Input`, `Signature` and `Accept-Signature` fields (RFC
//! 9421 §4.1, §4.2, §5.1): Dictionaries keyed by signature labels.

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::header::HeaderValue;
use whitetext_core::sf::{BareItem, Dictionary, Item, Key, ListEntry};

use super::Error;
use super::params::{SignatureParams, SignatureRequest};

/// Labels and their values, in field order; labels are unique.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Labeled<T>(Vec<(Key, T)>);

impl<T> Default for Labeled<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Labeled<T> {
    /// The members of a Dictionary, at most `max_labels` of them, each
    /// converted.
    fn parse_lines<I>(
        lines: I,
        max_labels: usize,
        mut convert: impl FnMut(&ListEntry) -> Result<T, Error>,
    ) -> Result<Self, Error>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let dict = Dictionary::parse_lines(lines)?;
        if dict.len() > max_labels {
            return Err(Error::TooManyLabels);
        }
        dict.iter()
            .map(|(label, member)| Ok((label.clone(), convert(member)?)))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn get(&self, label: &str) -> Option<&T> {
        self.0.iter().find(|(k, _)| k == label).map(|(_, v)| v)
    }

    fn insert(&mut self, label: Key, value: T) -> Option<T> {
        match self.0.iter_mut().find(|(k, _)| *k == label) {
            Some((_, v)) => Some(core::mem::replace(v, value)),
            None => {
                self.0.push((label, value));
                None
            }
        }
    }

    fn serialize(&self, convert: impl Fn(&T) -> ListEntry) -> Result<String, Error> {
        let dict: Dictionary = self
            .0
            .iter()
            .map(|(label, value)| (label.clone(), convert(value)))
            .collect();
        Ok(dict.serialize()?)
    }

    fn to_header_value(&self, convert: impl Fn(&T) -> ListEntry) -> Result<HeaderValue, Error> {
        let value = self.serialize(convert)?;
        if value.is_empty() {
            return Err(Error::InvalidField("a field without labels is omitted"));
        }
        HeaderValue::from_vec(value.into_bytes())
            .map_err(|_| Error::InvalidField("not a field value"))
    }
}

macro_rules! labeled_field {
    ($(#[$doc:meta])* $name:ident, $value:ty, $value_ref:ty, $get:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name(Labeled<$value>);

        impl $name {
            /// A field without labels.
            pub fn new() -> Self {
                Self::default()
            }

            /// The value of `label`.
            pub fn get(&self, label: &str) -> Option<$value_ref> {
                self.0.get(label).map($get)
            }

            /// Sets the value of `label`; a label already present keeps its
            /// place and its previous value is returned.
            pub fn insert(&mut self, label: Key, value: $value) -> Option<$value> {
                self.0.insert(label, value)
            }

            /// The labels, in order.
            pub fn labels(&self) -> impl ExactSizeIterator<Item = &Key> {
                self.0 .0.iter().map(|(k, _)| k)
            }

            /// The labels and their values, in order.
            pub fn iter(&self) -> impl ExactSizeIterator<Item = (&Key, &$value)> {
                self.0 .0.iter().map(|(k, v)| (k, v))
            }

            /// The number of labels.
            pub fn len(&self) -> usize {
                self.0 .0.len()
            }

            /// Whether there are no labels.
            pub fn is_empty(&self) -> bool {
                self.0 .0.is_empty()
            }
        }
    };
}

labeled_field! {
    /// A `Signature-Input` field (RFC 9421 §4.1): the parameters of each
    /// signature, by label.
    SignatureInputField, SignatureParams, &SignatureParams, |v| v
}

labeled_field! {
    /// A `Signature` field (RFC 9421 §4.2): each signature, by label.
    SignatureField, Vec<u8>, &[u8], Vec::as_slice
}

labeled_field! {
    /// An `Accept-Signature` field (RFC 9421 §5.1): the requested
    /// signatures, by label.
    AcceptSignatureField, SignatureRequest, &SignatureRequest, |v| v
}

/// The Inner List of a member, which must be one.
fn inner_list(member: &ListEntry) -> Result<&whitetext_core::sf::InnerList, Error> {
    member
        .as_inner_list()
        .ok_or(Error::InvalidField("member is not an Inner List"))
}

/// The signature parameters of a `Signature-Input` member, with at most
/// `max_components` components.
pub(super) fn params_of(
    member: &ListEntry,
    max_components: usize,
) -> Result<SignatureParams, Error> {
    SignatureParams::from_inner_list(inner_list(member)?, max_components)
}

/// The signature of a `Signature` member: a Byte Sequence, whose
/// parameters are ignored.
pub(super) fn signature_of(member: &ListEntry) -> Result<&[u8], Error> {
    member
        .as_item()
        .and_then(|item| item.bare_item.as_byte_sequence())
        .ok_or(Error::InvalidField("member is not a Byte Sequence"))
}

impl SignatureInputField {
    /// Parses the field from its lines (several `Signature-Input` lines
    /// are one Dictionary, RFC 9421 §4.1). A label repeated within the
    /// field keeps its last value, as RFC 9651 §4.2.2 parses Dictionaries.
    /// Fails with more than `max_labels` labels or a member with more
    /// than `max_components` components (see
    /// [`Config`](super::Config)).
    pub fn parse_lines<I>(lines: I, max_labels: usize, max_components: usize) -> Result<Self, Error>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Labeled::parse_lines(lines, max_labels, |member| {
            params_of(member, max_components)
        })
        .map(Self)
    }

    /// The field value.
    pub fn serialize(&self) -> Result<String, Error> {
        self.0.serialize(|p| p.to_inner_list().into())
    }

    /// The field value as a header value; fails without labels.
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        self.0.to_header_value(|p| p.to_inner_list().into())
    }
}

impl SignatureField {
    /// Parses the field from its lines. Each member must be a Byte
    /// Sequence; its parameters are ignored. Fails with more than
    /// `max_labels` labels.
    pub fn parse_lines<I>(lines: I, max_labels: usize) -> Result<Self, Error>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Labeled::parse_lines(lines, max_labels, |member| {
            signature_of(member).map(<[u8]>::to_vec)
        })
        .map(Self)
    }

    /// The field value.
    pub fn serialize(&self) -> Result<String, Error> {
        self.0.serialize(|v| signature_entry(v))
    }

    /// The field value as a header value; fails without labels.
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        self.0.to_header_value(|v| signature_entry(v))
    }
}

fn signature_entry(value: &[u8]) -> ListEntry {
    Item::new(BareItem::ByteSequence(value.to_vec())).into()
}

impl AcceptSignatureField {
    /// Parses the field from its lines. Fails with more than `max_labels`
    /// labels or a member with more than `max_components` components.
    pub fn parse_lines<I>(lines: I, max_labels: usize, max_components: usize) -> Result<Self, Error>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Labeled::parse_lines(lines, max_labels, |member| {
            SignatureRequest::from_inner_list(inner_list(member)?, max_components)
        })
        .map(Self)
    }

    /// The field value.
    pub fn serialize(&self) -> Result<String, Error> {
        self.0.serialize(|r| r.to_inner_list().into())
    }

    /// The field value as a header value; fails without labels.
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        self.0.to_header_value(|r| r.to_inner_list().into())
    }
}
