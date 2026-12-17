//! The `Upload-Limit` field (§5.1).

use core::fmt;

use crate::sf::{BareItem, Dictionary, Item, Key, ListEntry};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// The limits a server applies to an upload (§5.1), from its
/// `Upload-Limit` field.
///
/// Each limit is optional. [`parse`](Self::parse) checks the types and
/// ranges of §5.1.1 to §5.1.5 and the combined ranges (`min-size` at most
/// `max-size`; `min-append-size` at most `max-append-size` and
/// `max-size`): a violation makes the whole field invalid, and the
/// recipient ignores it (§5.1). Members with unknown keys and all
/// parameters are ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Limits {
    /// `max-size`: the largest representation, in bytes; above zero.
    pub max_size: Option<u64>,
    /// `min-size`: the smallest representation the server offers
    /// resumption for, in bytes.
    pub min_size: Option<u64>,
    /// `max-append-size`: the largest content of one creation or append
    /// request, in bytes; above zero.
    pub max_append_size: Option<u64>,
    /// `min-append-size`: the smallest content of one creation or append
    /// request, except one without content or one that completes the
    /// upload, in bytes.
    pub min_append_size: Option<u64>,
    /// `max-age`: the remaining lifetime of the upload resource, in
    /// seconds from the response's generation.
    pub max_age: Option<u64>,
}

/// An `Upload-Limit` field that the recipient ignores (or treats the
/// message as malformed, §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidLimits {
    /// The value is not a Structured Field Dictionary.
    Syntax,
    /// The member with this key has the wrong type or is out of range.
    Member(&'static str),
    /// Two members specify an invalid combined range.
    Range,
}

impl fmt::Display for InvalidLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str("Upload-Limit is not a Dictionary"),
            Self::Member(key) => write!(f, "invalid {key} in Upload-Limit"),
            Self::Range => f.write_str("inconsistent limits in Upload-Limit"),
        }
    }
}

impl core::error::Error for InvalidLimits {}

/// The keys of §5.1.1 to §5.1.5, with whether zero is allowed.
const KEYS: [(&str, bool); 5] = [
    ("max-size", false),
    ("min-size", true),
    ("max-append-size", false),
    ("min-append-size", true),
    ("max-age", true),
];

impl Limits {
    /// No limits.
    pub const fn none() -> Self {
        Self {
            max_size: None,
            min_size: None,
            max_append_size: None,
            min_append_size: None,
            max_age: None,
        }
    }

    /// Whether no limit is set.
    pub fn is_empty(&self) -> bool {
        *self == Self::none()
    }

    /// Parses the field's Dictionary.
    pub fn from_dictionary(dict: &Dictionary) -> Result<Self, InvalidLimits> {
        let mut values = [None; 5];
        for (slot, (key, zero_allowed)) in values.iter_mut().zip(KEYS) {
            let Some(member) = dict.get(key) else {
                continue;
            };
            let n = member
                .as_item()
                .and_then(|item| item.bare_item.as_integer())
                .and_then(|n| u64::try_from(n).ok())
                .filter(|&n| zero_allowed || n > 0)
                .ok_or(InvalidLimits::Member(key))?;
            *slot = Some(n);
        }
        let [
            max_size,
            min_size,
            max_append_size,
            min_append_size,
            max_age,
        ] = values;
        let limits = Self {
            max_size,
            min_size,
            max_append_size,
            min_append_size,
            max_age,
        };
        if limits.is_consistent() {
            Ok(limits)
        } else {
            Err(InvalidLimits::Range)
        }
    }

    /// Parses a field value.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidLimits> {
        Self::from_dictionary(&Dictionary::parse(value).map_err(|_| InvalidLimits::Syntax)?)
    }

    /// The `Upload-Limit` field of `headers`, from all its lines: `None`
    /// when absent, an error when it is to be ignored.
    pub fn from_headers(headers: &HeaderMap) -> Option<Result<Self, InvalidLimits>> {
        let mut lines = headers.get_all(HeaderName::UPLOAD_LIMIT).peekable();
        lines.peek()?;
        Some(
            Dictionary::parse_lines(lines)
                .map_err(|_| InvalidLimits::Syntax)
                .and_then(|dict| Self::from_dictionary(&dict)),
        )
    }

    /// Whether the limits obey the ranges of §5.1 (a sender's own limits
    /// must, for [`to_header_value`](Self::to_header_value)).
    pub fn is_consistent(&self) -> bool {
        let at_most = |small: Option<u64>, large: Option<u64>| match (small, large) {
            (Some(small), Some(large)) => small <= large,
            _ => true,
        };
        self.max_size != Some(0)
            && self.max_append_size != Some(0)
            && at_most(self.min_size, self.max_size)
            && at_most(self.min_append_size, self.max_append_size)
            && at_most(self.min_append_size, self.max_size)
            && [
                self.max_size,
                self.min_size,
                self.max_append_size,
                self.min_append_size,
                self.max_age,
            ]
            .into_iter()
            .flatten()
            .all(|n| n <= crate::sf::MAX_INTEGER as u64)
    }

    /// The field's Dictionary, or `None` without limits.
    pub fn to_dictionary(&self) -> Option<Dictionary> {
        let values = [
            self.max_size,
            self.min_size,
            self.max_append_size,
            self.min_append_size,
            self.max_age,
        ];
        let mut dict = Dictionary::new();
        for ((key, _), value) in KEYS.into_iter().zip(values) {
            if let (Some(n), Ok(key)) = (value, Key::new(key)) {
                let n = i64::try_from(n).unwrap_or(crate::sf::MAX_INTEGER);
                dict.insert(key, ListEntry::Item(Item::new(BareItem::Integer(n))));
            }
        }
        (!dict.is_empty()).then_some(dict)
    }

    /// The field value for the responses of upload creation, appending
    /// and offset retrieval, or `None` without limits (the field is then
    /// omitted, §6.2, §7.2). `None` too if the limits are not
    /// [consistent](Self::is_consistent).
    pub fn to_header_value(&self) -> Option<HeaderValue> {
        if !self.is_consistent() {
            return None;
        }
        self.to_dictionary()?.to_header_value().ok()
    }

    /// The field value for an `OPTIONS` response of a resource that
    /// creates upload resources (§5.2): the field's presence signals
    /// support, so without limits it is `min-size=0`.
    pub fn options_header_value(&self) -> HeaderValue {
        self.to_header_value()
            .unwrap_or(HeaderValue::from_static("min-size=0"))
    }

    /// Whether a representation of `length` bytes is within `max-size`.
    pub fn allows_length(&self, length: u64) -> bool {
        self.max_size.is_none_or(|max| length <= max)
    }

    /// Whether the server offers resumption for a representation of
    /// `length` bytes, or of unknown length, given `min-size` (§5.1.2).
    pub fn offers_resumption(&self, length: Option<u64>) -> bool {
        match (self.min_size, length) {
            (None | Some(0), _) => true,
            (Some(min), Some(length)) => length >= min,
            (Some(_), None) => false,
        }
    }

    /// Whether one creation or append request may carry `size` bytes of
    /// content: within `max-append-size`, and at least `min-append-size`
    /// unless the request has no content or `completes` the upload
    /// (§5.1.3, §5.1.4).
    pub fn allows_append(&self, size: u64, completes: bool) -> bool {
        let below_max = self.max_append_size.is_none_or(|max| size <= max);
        let above_min =
            size == 0 || completes || self.min_append_size.is_none_or(|min| size >= min);
        below_max && above_min
    }

    /// The content size of the next request for a client that has
    /// `remaining` bytes to send (or an unknown amount, `None`): at most
    /// `max-append-size`. With consistent limits that is never below
    /// `min-append-size` except for the rest of the representation, which
    /// the request that completes the upload may send whatever its size.
    pub fn next_append_size(&self, remaining: Option<u64>) -> Option<u64> {
        match (self.max_append_size, remaining) {
            (Some(max), Some(remaining)) => Some(remaining.min(max)),
            (Some(max), None) => Some(max),
            (None, remaining) => remaining,
        }
    }

    /// Whether these limits, received later in an upload, still allow
    /// what the earlier ones did (§5.3): `max-size` and `max-append-size`
    /// did not decrease, `min-size` and `min-append-size` did not increase.
    /// A client that can no longer finish within the limits stops and
    /// cancels the upload.
    pub fn is_relaxation_of(&self, earlier: &Self) -> bool {
        let not_lower = |now: Option<u64>, before: Option<u64>| match (now, before) {
            (_, None) => true,
            (None, Some(_)) => true,
            (Some(now), Some(before)) => now >= before,
        };
        let not_higher = |now: Option<u64>, before: Option<u64>| match (now, before) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(now), Some(before)) => now <= before,
        };
        not_lower(self.max_size, earlier.max_size)
            && not_lower(self.max_append_size, earlier.max_append_size)
            && not_higher(self.min_size, earlier.min_size)
            && not_higher(self.min_append_size, earlier.min_append_size)
    }
}
