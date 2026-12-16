//! Extensible priorities (RFC 9218): the priority parameters of a
//! response and the `Priority` field that carries them.
//!
//! A client states how important a response is to it with an urgency from
//! 0 (most urgent) to 7 (background) and whether it can use the response
//! incrementally, in the `Priority` request field (§5) or, in HTTP/2, the
//! `PRIORITY_UPDATE` frame (§7). The parameters are a Structured Field
//! Dictionary (RFC 9651 §3.2):
//!
//! ```
//! use whitetext_core::priority::{Priority, PriorityParams};
//!
//! let params = PriorityParams::parse(b"u=5, i")?;
//! assert_eq!(params.or_default(), Priority::new(5, true).unwrap());
//! assert_eq!(Priority::new(0, false).unwrap().serialize(), "u=0");
//! # Ok::<(), whitetext_core::sf::ParseError>(())
//! ```
//!
//! A server combines the two signals: a parameter missing from a request
//! takes its default (§4), while a parameter missing from a response leaves
//! the client's value (§8). [`PriorityParams`] keeps which parameters were
//! present, so both rules can be applied.

use alloc::string::String;

use crate::sf::{BareItem, Dictionary, ParseError};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// The priority of a response (RFC 9218 §4): its urgency and whether it is
/// used incrementally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Priority {
    /// From 0, the most urgent, to 7, background tasks (§4.1). Default 3.
    urgency: u8,
    /// Whether the client uses the response as it arrives (§4.2). Default
    /// false.
    pub incremental: bool,
}

impl Priority {
    /// The default urgency (§4.1).
    pub const DEFAULT_URGENCY: u8 = 3;
    /// The lowest urgency, for background tasks (§4.1).
    pub const MAX_URGENCY: u8 = 7;
    /// Urgency 3, not incremental: what a request without priority
    /// parameters asks for (§4).
    pub const DEFAULT: Self = Self {
        urgency: Self::DEFAULT_URGENCY,
        incremental: false,
    };

    /// A priority, or `None` if `urgency` is above 7.
    pub const fn new(urgency: u8, incremental: bool) -> Option<Self> {
        if urgency > Self::MAX_URGENCY {
            return None;
        }
        Some(Self {
            urgency,
            incremental,
        })
    }

    /// The urgency, from 0 (most urgent) to 7.
    pub const fn urgency(&self) -> u8 {
        self.urgency
    }

    /// The priority a request asks for with its `Priority` fields: the
    /// defaults for parameters that are missing, and for all of them when
    /// the field is absent or does not parse (RFC 9651 §4.2 has the field
    /// ignored then).
    pub fn of_request(headers: &HeaderMap) -> Self {
        PriorityParams::from_headers(headers)
            .unwrap_or_default()
            .or_default()
    }

    /// The parameters as a `Priority` field value or `PRIORITY_UPDATE`
    /// payload (§5, §7), the defaults left out: `"u=5, i"`, or an empty
    /// string for the default priority.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        if self.urgency != Self::DEFAULT_URGENCY {
            out.push_str("u=");
            out.push(char::from(b'0' + self.urgency));
        }
        if self.incremental {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push('i');
        }
        out
    }

    /// The `Priority` field value, or `None` for the default priority,
    /// which needs no field.
    pub fn to_header_value(&self) -> Option<HeaderValue> {
        let value = self.serialize();
        if value.is_empty() {
            return None;
        }
        HeaderValue::try_from(value).ok()
    }
}

impl Default for Priority {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Priority parameters as received, each `None` when absent or ignored:
/// unknown parameters and values out of range or of another type are
/// ignored (RFC 9218 §4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PriorityParams {
    /// The urgency (`u`), from 0 to 7.
    pub urgency: Option<u8>,
    /// The incremental flag (`i`).
    pub incremental: Option<bool>,
}

impl PriorityParams {
    /// Parses a `Priority` field value or `PRIORITY_UPDATE` payload. An
    /// error means the Dictionary does not parse (RFC 9651 §4.2).
    pub fn parse(value: &[u8]) -> Result<Self, ParseError> {
        Ok(Self::from_dictionary(&Dictionary::parse(value)?))
    }

    /// Parses a `Priority` field sent as several field lines.
    pub fn parse_lines<I>(lines: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Ok(Self::from_dictionary(&Dictionary::parse_lines(lines)?))
    }

    /// The parameters of the `Priority` fields of `headers`, or `None`
    /// when there is none or they do not parse.
    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let mut lines = headers.get_all(HeaderName::PRIORITY).peekable();
        lines.peek()?;
        Self::parse_lines(lines.map(HeaderValue::as_bytes)).ok()
    }

    fn from_dictionary(dict: &Dictionary) -> Self {
        let bare = |key| {
            dict.get(key)
                .and_then(|m| m.as_item())
                .map(|i| &i.bare_item)
        };
        let urgency = match bare("u") {
            Some(&BareItem::Integer(u)) => {
                u8::try_from(u).ok().filter(|&u| u <= Priority::MAX_URGENCY)
            }
            _ => None,
        };
        let incremental = match bare("i") {
            Some(&BareItem::Boolean(i)) => Some(i),
            _ => None,
        };
        Self {
            urgency,
            incremental,
        }
    }

    /// The priority of a request or `PRIORITY_UPDATE` with these
    /// parameters: missing ones take their defaults (§4, §7).
    pub fn or_default(self) -> Priority {
        self.over(Priority::DEFAULT)
    }

    /// `base` with the parameters that are present replacing its own: how
    /// the parameters of a response refine the client's priority (§8).
    pub fn over(self, base: Priority) -> Priority {
        Priority {
            urgency: self.urgency.unwrap_or(base.urgency),
            incremental: self.incremental.unwrap_or(base.incremental),
        }
    }
}

impl From<Priority> for PriorityParams {
    fn from(p: Priority) -> Self {
        Self {
            urgency: Some(p.urgency),
            incremental: Some(p.incremental),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(value: &str) -> PriorityParams {
        PriorityParams::parse(value.as_bytes()).unwrap()
    }

    #[test]
    fn rfc_9218_examples() {
        // §4.1, §4.2.
        assert_eq!(params("u=0").or_default(), Priority::new(0, false).unwrap());
        assert_eq!(
            params("u=5, i").or_default(),
            Priority::new(5, true).unwrap()
        );
        // §8: the response refines urgency and keeps incremental.
        let client = params("u=5, i").or_default();
        assert_eq!(params("u=1").over(client), Priority::new(1, true).unwrap());
    }

    #[test]
    fn unknown_out_of_range_and_mistyped_parameters_are_ignored() {
        for value in [
            "", "x=1", "u=8", "u=-1", "u=1.0", "u=\"1\"", "u=(1)", "i=1", "i=?2",
        ] {
            let parsed = PriorityParams::parse(value.as_bytes());
            if let Ok(parsed) = parsed {
                assert_eq!(parsed.or_default(), Priority::DEFAULT, "{value}");
            }
        }
        assert_eq!(
            params("x=1, u=2;p=1, i=?0, y").or_default(),
            Priority::new(2, false).unwrap()
        );
        // A later duplicate key wins (RFC 9651 §4.2.2).
        assert_eq!(params("u=1, u=6").urgency, Some(6));
        assert_eq!(params("i, i=?0").incremental, Some(false));
    }

    #[test]
    fn invalid_dictionaries_are_errors() {
        for value in ["u=", "u=1,", "U=1", "u=1;", "\u{e9}"] {
            assert!(PriorityParams::parse(value.as_bytes()).is_err(), "{value}");
        }
    }

    #[test]
    fn serialization_leaves_defaults_out() {
        assert_eq!(Priority::DEFAULT.serialize(), "");
        assert_eq!(Priority::DEFAULT.to_header_value(), None);
        assert_eq!(Priority::new(3, true).unwrap().serialize(), "i");
        assert_eq!(Priority::new(7, true).unwrap().serialize(), "u=7, i");
        assert_eq!(Priority::new(8, false), None);
        for u in 0..=7 {
            for i in [false, true] {
                let p = Priority::new(u, i).unwrap();
                assert_eq!(params(&p.serialize()).or_default(), p);
            }
        }
    }

    #[test]
    fn request_fields() {
        let mut headers = HeaderMap::new();
        assert_eq!(Priority::of_request(&headers), Priority::DEFAULT);
        assert_eq!(PriorityParams::from_headers(&headers), None);
        headers.append(HeaderName::PRIORITY, HeaderValue::from_static("u=1"));
        headers.append(HeaderName::PRIORITY, HeaderValue::from_static("i"));
        assert_eq!(
            Priority::of_request(&headers),
            Priority::new(1, true).unwrap()
        );
        headers.append(HeaderName::PRIORITY, HeaderValue::from_static("u=("));
        // The whole field is ignored once it does not parse.
        assert_eq!(Priority::of_request(&headers), Priority::DEFAULT);
    }
}
