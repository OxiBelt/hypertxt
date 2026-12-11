//! The signature base (RFC 9421 §2.5) and the configuration it uses.

use alloc::string::String;
use alloc::vec::Vec;

use super::component::SIGNATURE_PARAMS;
use super::message::Message;
use super::params::SignatureParams;
use super::{Error, value};

/// The top-level type of a Structured Field (RFC 9651 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StructuredType {
    /// An Item.
    Item,
    /// A List.
    List,
    /// A Dictionary.
    Dictionary,
}

/// The fields defined as Structured Fields that [`Config`] knows without
/// being told, from the "Hypertext Transfer Protocol (HTTP) Field Name
/// Registry".
const KNOWN: &[(&str, StructuredType)] = &[
    ("accept-ch", StructuredType::List),
    ("accept-signature", StructuredType::Dictionary),
    ("cache-status", StructuredType::List),
    ("cdn-cache-control", StructuredType::Dictionary),
    ("client-cert", StructuredType::Item),
    ("client-cert-chain", StructuredType::List),
    ("content-digest", StructuredType::Dictionary),
    ("priority", StructuredType::Dictionary),
    ("proxy-status", StructuredType::List),
    ("repr-digest", StructuredType::Dictionary),
    ("signature", StructuredType::Dictionary),
    ("signature-input", StructuredType::Dictionary),
    ("want-content-digest", StructuredType::Dictionary),
    ("want-repr-digest", StructuredType::Dictionary),
];

/// What signing and verifying need besides the message: the types of
/// Structured Fields, for `sf` and `key`, and the bounds on the work.
#[derive(Clone, Debug)]
pub struct Config {
    structured: Vec<(String, StructuredType)>,
    max_labels: usize,
    max_components: usize,
    max_base_len: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Config {
    /// The default number of labels in a field.
    pub const DEFAULT_MAX_LABELS: usize = 16;
    /// The default number of covered components in a signature.
    pub const DEFAULT_MAX_COMPONENTS: usize = 64;
    /// The default length of a signature base, in bytes (64 KiB).
    pub const DEFAULT_MAX_BASE_LEN: usize = 64 * 1024;

    /// The defaults: the built-in Structured Fields and the default
    /// bounds.
    pub fn new() -> Self {
        Self {
            structured: Vec::new(),
            max_labels: Self::DEFAULT_MAX_LABELS,
            max_components: Self::DEFAULT_MAX_COMPONENTS,
            max_base_len: Self::DEFAULT_MAX_BASE_LEN,
        }
    }

    /// Declares the field `name` a Structured Field of type `ty`, for the
    /// `sf` and `key` parameters (RFC 9421 §2.1.1, §2.1.2). It takes the
    /// place of a built-in type. Without a type, `sf` fails and `key`
    /// reads the field as a Dictionary.
    pub fn with_structured_field(mut self, name: &str, ty: StructuredType) -> Self {
        let name = name.to_ascii_lowercase();
        self.structured.retain(|(n, _)| *n != name);
        self.structured.push((name, ty));
        self
    }

    /// Sets the largest number of labels of a `Signature-Input`,
    /// `Signature` or `Accept-Signature` field.
    pub fn with_max_labels(mut self, max: usize) -> Self {
        self.max_labels = max;
        self
    }

    /// Sets the largest number of covered components of a signature.
    pub fn with_max_components(mut self, max: usize) -> Self {
        self.max_components = max;
        self
    }

    /// Sets the largest length of a signature base, in bytes.
    pub fn with_max_base_len(mut self, max: usize) -> Self {
        self.max_base_len = max;
        self
    }

    /// The largest number of labels of a field.
    pub fn max_labels(&self) -> usize {
        self.max_labels
    }

    /// The largest number of covered components of a signature.
    pub fn max_components(&self) -> usize {
        self.max_components
    }

    /// The largest length of a signature base, in bytes.
    pub fn max_base_len(&self) -> usize {
        self.max_base_len
    }

    /// The Structured Field type of the field `name` (lowercase), if
    /// known.
    pub fn structured_type(&self, name: &str) -> Option<StructuredType> {
        self.structured
            .iter()
            .find(|(n, _)| n == name)
            .map(|&(_, t)| t)
            .or_else(|| KNOWN.iter().find(|(n, _)| *n == name).map(|&(_, t)| t))
    }
}

/// Creates the signature base of `params` over `message` (RFC 9421 §2.5),
/// without a final newline.
///
/// Every covered component is checked and must have a value in the
/// message; the first error fails the creation. The base is ASCII, at
/// most [`Config::max_base_len`] bytes long.
pub fn signature_base(
    message: &Message<'_>,
    params: &SignatureParams,
    config: &Config,
) -> Result<String, Error> {
    let components = params.components();
    if components.len() > config.max_components() {
        return Err(Error::TooManyComponents);
    }
    let max = config.max_base_len();
    let mut out = String::new();
    for (i, id) in components.iter().enumerate() {
        // Step 2.1: each identifier once; equality ignores the order of
        // the parameters. At most `max_components` squared comparisons.
        if components.get(..i).is_some_and(|seen| seen.contains(id)) {
            return Err(Error::DuplicateComponent(id.describe()));
        }
        let resolved = id.resolve()?;
        out.push_str(&id.serialize()?);
        out.push_str(": ");
        value::append(&mut out, message, id, resolved, config)?;
        out.push('\n');
        if out.len() > max {
            return Err(Error::BaseTooLong);
        }
    }
    out.push('"');
    out.push_str(SIGNATURE_PARAMS);
    out.push_str("\": ");
    out.push_str(&params.serialize()?);
    if out.len() > max {
        return Err(Error::BaseTooLong);
    }
    // Step 4: component values were checked; this is the last guard.
    if !out.is_ascii() {
        return Err(Error::InvalidParams("signature base is not ASCII"));
    }
    Ok(out)
}
