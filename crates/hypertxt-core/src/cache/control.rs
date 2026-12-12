//! `Cache-Control` (RFC 9111 §5.2).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::field::{self, Cursor, InvalidField};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// A cache directive: a name in lowercase and an optional argument (a
/// token or the content of a quoted string).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Directive {
    name: String,
    argument: Option<Vec<u8>>,
}

impl Directive {
    /// A directive, if `name` is a token. The argument is written as a
    /// token when it is one and as a quoted string otherwise.
    pub fn new(name: &str, argument: Option<&[u8]>) -> Result<Self, InvalidField> {
        if !field::is_token(name.as_bytes()) {
            return Err(InvalidField);
        }
        if let Some(argument) = argument
            && !argument.iter().all(|&b| field::is_quoted_pair_char(b))
        {
            return Err(InvalidField);
        }
        Ok(Self {
            name: name.to_ascii_lowercase(),
            argument: argument.map(<[u8]>::to_vec),
        })
    }

    /// The name, in lowercase.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The argument, unquoted.
    pub fn argument(&self) -> Option<&[u8]> {
        self.argument.as_deref()
    }
}

impl Directive {
    /// Appends the directive as it is sent.
    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.name.as_bytes());
        if let Some(argument) = &self.argument {
            out.push(b'=');
            // `new` and `parse` keep only arguments that can be written.
            // The field-name lists of `no-cache` and `private` are quoted
            // even when they are tokens (§5.2.2.4, §5.2.2.7).
            let written = if matches!(self.name.as_str(), "no-cache" | "private") {
                field::write_quoted(argument, out)
            } else {
                field::write_token_or_quoted(argument, out)
            };
            debug_assert!(written.is_ok());
        }
    }
}

/// The directive as text; an argument with bytes that are not UTF-8
/// (`obs-text`) shows them replaced, unlike
/// [`CacheControl::to_header_value`].
impl fmt::Display for Directive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = Vec::new();
        self.write_to(&mut out);
        f.write_str(&String::from_utf8_lossy(&out))
    }
}

/// The field names that a qualified `no-cache` or `private` directive
/// lists (§5.2.2.4, §5.2.2.7), or the whole response for an unqualified
/// one (or one whose argument is not a list of field names).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FieldNames {
    /// The whole response.
    All,
    /// Only these header fields.
    Listed(Vec<HeaderName>),
}

/// The directives of a `Cache-Control` (RFC 9111 §5.2), in order.
///
/// Directive names are case-insensitive and directives that this module
/// does not know are kept, so that a cache can act on extensions
/// (§5.2.3). When a directive appears more than once, the accessors use
/// the first (§4.2.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CacheControl(Vec<Directive>);

impl CacheControl {
    /// No directives.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a `Cache-Control` value.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        Self::parse_lines([bytes])
    }

    /// Parses the field lines of a `Cache-Control` as one list.
    pub fn parse_lines<'a>(
        lines: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, InvalidField> {
        let mut directives = Vec::new();
        for line in lines {
            let mut cursor = Cursor::new(field::trim_ows(line));
            loop {
                while cursor.list_separator() {}
                if cursor.is_empty() {
                    break;
                }
                let name = cursor.token().ok_or(InvalidField)?;
                let argument = if cursor.eat(b'=') {
                    Some(cursor.token_or_quoted()?.ok_or(InvalidField)?.into_owned())
                } else {
                    None
                };
                directives.push(Directive {
                    name: name.to_ascii_lowercase(),
                    argument,
                });
                cursor.skip_ows();
                if !cursor.is_empty() && cursor.peek() != Some(b',') {
                    return Err(InvalidField);
                }
            }
        }
        Ok(Self(directives))
    }

    /// The `Cache-Control` of `headers`, empty without the field.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, InvalidField> {
        Self::parse_lines(
            headers
                .get_all(HeaderName::CACHE_CONTROL)
                .map(HeaderValue::as_bytes),
        )
    }

    /// This list with `directive` added at the end.
    pub fn with(mut self, directive: Directive) -> Self {
        self.0.push(directive);
        self
    }

    /// The directives, in order.
    pub fn directives(&self) -> &[Directive] {
        &self.0
    }

    /// Whether there are no directives.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The first directive named `name` (without regard to case).
    pub fn get(&self, name: &str) -> Option<&Directive> {
        self.0.iter().find(|d| d.name.eq_ignore_ascii_case(name))
    }

    /// Whether a directive named `name` is present.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// The `delta-seconds` argument of the directive `name`: `None`
    /// without the directive, `Some(Err(_))` if its argument is missing or
    /// not `delta-seconds` (quoted or not, §5.2).
    pub fn seconds(&self, name: &str) -> Option<Result<u64, InvalidField>> {
        let directive = self.get(name)?;
        Some(
            directive
                .argument
                .as_deref()
                .ok_or(InvalidField)
                .and_then(super::parse_delta_seconds),
        )
    }

    /// The `max-age` (§5.2.1.1, §5.2.2.1).
    pub fn max_age(&self) -> Option<Result<u64, InvalidField>> {
        self.seconds("max-age")
    }

    /// The `s-maxage` (§5.2.2.10).
    pub fn s_maxage(&self) -> Option<Result<u64, InvalidField>> {
        self.seconds("s-maxage")
    }

    /// The `min-fresh` (§5.2.1.3).
    pub fn min_fresh(&self) -> Option<Result<u64, InvalidField>> {
        self.seconds("min-fresh")
    }

    /// The `max-stale` (§5.2.1.2): `Some(Ok(None))` without an argument
    /// (any staleness).
    pub fn max_stale(&self) -> Option<Result<Option<u64>, InvalidField>> {
        let directive = self.get("max-stale")?;
        Some(match &directive.argument {
            None => Ok(None),
            Some(argument) => super::parse_delta_seconds(argument).map(Some),
        })
    }

    /// The `no-cache` (§5.2.1.4, §5.2.2.4).
    pub fn no_cache(&self) -> Option<FieldNames> {
        self.field_names("no-cache")
    }

    /// The `private` (§5.2.2.7).
    pub fn private(&self) -> Option<FieldNames> {
        self.field_names("private")
    }

    fn field_names(&self, name: &str) -> Option<FieldNames> {
        let directive = self.get(name)?;
        let Some(argument) = &directive.argument else {
            return Some(FieldNames::All);
        };
        let names: Result<Vec<_>, _> = field::list(argument).map(HeaderName::from_bytes).collect();
        Some(match names {
            Ok(names) if !names.is_empty() => FieldNames::Listed(names),
            // An argument that names no field restricts everything.
            _ => FieldNames::All,
        })
    }

    /// The directives as a field value, which parses to an equal list.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut out = Vec::new();
        for (i, directive) in self.0.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            directive.write_to(&mut out);
        }
        // Directives are tokens and arguments hold no NUL, CR or LF.
        HeaderValue::from_vec(out).unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}

/// The directives as text, like
/// [`to_header_value`](CacheControl::to_header_value) but with bytes that
/// are not UTF-8 replaced.
impl fmt::Display for CacheControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(self.to_header_value().as_bytes()))
    }
}
