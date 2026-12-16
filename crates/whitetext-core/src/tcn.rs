//! Transparent content negotiation in HTTP (RFC 2295): the request and
//! response fields and the responses of a transparently negotiated
//! resource.
//!
//! A negotiable resource has a list of variants, each a resource of its
//! own. A user agent that supports transparent negotiation says so with
//! `Negotiate`; the server answers with a *list response* (`TCN: list`
//! and the variant list in `Alternates`), from which the user agent picks
//! and fetches a variant, or, when `Negotiate` allows it and the server
//! can pick the best variant itself, with a *choice response* (`TCN:
//! choice`) that carries that variant (RFC 2295 §4.3, §10).
//!
//! RFC 2295 is Experimental, and defines no remote variant selection
//! algorithm; whitetext does not run one. [`VariantList`] builds list and
//! choice responses from the variant list in [`Alternates`], and
//! [`Negotiate`] tells which of them the request allows (§12.1).
//! Feature negotiation (§6) describes variants by the features they need
//! ([`FeatureList`]) and user agents by the features they have
//! ([`FeatureSet`], and [`AcceptFeatures`] for what a request tells of
//! them).
//!
//! ```
//! use whitetext_core::tcn::{
//!     Alternates, Negotiate, ResponseType, Tcn, VariantDescription, VariantList,
//! };
//! use whitetext_core::{HeaderValue, StatusCode};
//!
//! let negotiate = Negotiate::parse(b"trans, vlist").unwrap();
//! assert!(negotiate.requires_list_response());
//!
//! let paper = VariantDescription::new("paper.1", 900)
//!     .unwrap()
//!     .with_type("text/html")
//!     .unwrap();
//! let alternates = Alternates::new(vec![paper]);
//! let variants = VariantList::new(
//!     alternates.to_header_value(),
//!     "1234",
//!     HeaderValue::from_static("negotiate, accept"),
//! )
//! .unwrap();
//! let head = variants
//!     .list(StatusCode::MULTIPLE_CHOICES, Some(b"\"blah\""))
//!     .unwrap();
//! let tcn = Tcn::from_headers(&head.headers).unwrap().unwrap();
//! assert_eq!(tcn.response_type(), Some(ResponseType::List));
//! assert_eq!(head.headers.get("etag").unwrap().as_bytes(), b"\"blah;1234\"");
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::syntax::{quoted_end, split_list, trim_ows};
use crate::token::is_token;
use crate::{HeaderMap, HeaderName, HeaderValue};

mod accept;
mod alternates;
mod feature;
mod response;

pub use accept::{AcceptFeatures, FeatureExpr};
pub use alternates::{Alternates, VariantDescription};
pub use feature::{FeatureElement, FeatureList, FeatureSet, FeatureTag, Predicate, TagValue};
pub use response::{
    ResponseType, ServerOverride, Tcn, VariantList, VariantVary, split_structured, structured_etag,
    variant_also_negotiates,
};

/// A field value of RFC 2295 that is not valid, or a response that
/// cannot be built from the values given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTcn;

impl fmt::Display for InvalidTcn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid transparent content negotiation field")
    }
}

impl core::error::Error for InvalidTcn {}

/// The version of a remote variant selection algorithm (`rvsa-version`,
/// RFC 2295 §7.1): `major.minor`, each one to four digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RvsaVersion {
    /// The major version.
    pub major: u16,
    /// The minor version.
    pub minor: u16,
}

impl RvsaVersion {
    /// Reads `major.minor`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidTcn> {
        let dot = bytes.iter().position(|&b| b == b'.').ok_or(InvalidTcn)?;
        Ok(Self {
            major: version_part(&bytes[..dot])?,
            minor: version_part(&bytes[dot + 1..])?,
        })
    }

    /// Whether a request or variant list that lists `self` allows the
    /// algorithm `algorithm`: the same major version and the same or a
    /// higher minor version, which §7.1 requires to be compatible.
    pub fn allows(self, algorithm: RvsaVersion) -> bool {
        self.major == algorithm.major && self.minor <= algorithm.minor
    }
}

impl fmt::Display for RvsaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// `1*4DIGIT`.
fn version_part(bytes: &[u8]) -> Result<u16, InvalidTcn> {
    if bytes.is_empty() || bytes.len() > 4 || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(InvalidTcn);
    }
    Ok(bytes.iter().fold(0, |n, d| n * 10 + u16::from(d - b'0')))
}

/// An extension of a list field (`negotiate-extension`, `tcn-extension`
/// and the like): a name, compared without regard to case and kept in
/// lowercase, and an optional value, a token or a quoted-string as
/// written.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Extension {
    name: String,
    value: Option<String>,
}

impl Extension {
    /// An extension; `name` must be a token, and `value` a token or a
    /// quoted-string with its quotes.
    pub fn new(name: &str, value: Option<&str>) -> Result<Self, InvalidTcn> {
        let valid_value = value.is_none_or(|value| is_value(value.as_bytes()));
        if !is_token(name.as_bytes()) || !valid_value {
            return Err(InvalidTcn);
        }
        Ok(Self {
            name: name.to_ascii_lowercase(),
            value: value.map(String::from),
        })
    }

    /// The name, in lowercase.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value, raw as written (a quoted-string keeps its quotes and
    /// escapes).
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// Reads `token [ "=" ( token / quoted-string ) ]`, with optional
    /// whitespace around `=` as RFC 2295 examples write it.
    fn parse(item: &[u8]) -> Result<Self, InvalidTcn> {
        let (name, value) = match item.iter().position(|&b| b == b'=') {
            Some(eq) => (trim_ows(&item[..eq]), Some(trim_ows(&item[eq + 1..]))),
            None => (item, None),
        };
        let name = core::str::from_utf8(name).map_err(|_| InvalidTcn)?;
        let value = value
            .map(core::str::from_utf8)
            .transpose()
            .map_err(|_| InvalidTcn)?;
        Self::new(name, value)
    }

    fn write(&self, out: &mut String) {
        out.push_str(&self.name);
        if let Some(value) = &self.value {
            out.push('=');
            out.push_str(value);
        }
    }

    /// Whether the value, if any, is a token (`negotiate-extension`).
    fn has_token_value(&self) -> bool {
        self.value
            .as_deref()
            .is_none_or(|value| is_token(value.as_bytes()))
    }
}

/// Whether `bytes` is a token or a quoted-string.
fn is_value(bytes: &[u8]) -> bool {
    is_token(bytes) || (bytes.first() == Some(&b'"') && quoted_end(bytes) == Some(bytes.len()))
}

/// A directive of `Negotiate` (RFC 2295 §8.4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Directive {
    /// `trans`: the user agent supports transparent negotiation.
    Trans,
    /// `vlist`: responses must carry the variant list; implies `trans`.
    Vlist,
    /// `guess-small`: the server may guess the best variant and send it
    /// when that is not much larger than a list response; implies
    /// `vlist`.
    GuessSmall,
    /// A remote variant selection algorithm the server and proxies may
    /// run, or a compatible later one; implies `trans`.
    Rvsa(RvsaVersion),
    /// `*`: any remote variant selection algorithm, standard or not;
    /// implies `trans`.
    Any,
    /// Another directive (`negotiate-extension`, a token value only),
    /// which servers ignore when they do not know it.
    Extension(Extension),
}

impl Directive {
    fn parse(item: &[u8]) -> Result<Self, InvalidTcn> {
        if item == b"*" {
            return Ok(Self::Any);
        }
        if let Ok(version) = RvsaVersion::parse(item) {
            return Ok(Self::Rvsa(version));
        }
        let extension = Extension::parse(item)?;
        if !extension.has_token_value() {
            return Err(InvalidTcn);
        }
        Ok(match (extension.name(), extension.value()) {
            ("trans", None) => Self::Trans,
            ("vlist", None) => Self::Vlist,
            ("guess-small", None) => Self::GuessSmall,
            _ => Self::Extension(extension),
        })
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Trans => out.push_str("trans"),
            Self::Vlist => out.push_str("vlist"),
            Self::GuessSmall => out.push_str("guess-small"),
            Self::Rvsa(version) => out.push_str(&alloc::format!("{version}")),
            Self::Any => out.push('*'),
            Self::Extension(extension) => extension.write(out),
        }
    }
}

/// The `Negotiate` request field (RFC 2295 §8.4): the directives of the
/// user agent for any content negotiation the request starts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Negotiate {
    directives: Vec<Directive>,
}

impl Negotiate {
    /// A field with `directives`, of which there must be at least one;
    /// an extension's value must be a token, and an extension must not
    /// read as another directive (`trans`, `*` or `1.0`, for example).
    pub fn new(directives: Vec<Directive>) -> Result<Self, InvalidTcn> {
        let valid = directives.iter().all(|directive| match directive {
            Directive::Extension(extension) => {
                extension.has_token_value()
                    && (extension.value().is_some()
                        || !matches!(
                            Directive::parse(extension.name().as_bytes()),
                            Ok(parsed) if parsed != *directive
                        ))
            }
            _ => true,
        });
        if directives.is_empty() || !valid {
            return Err(InvalidTcn);
        }
        Ok(Self { directives })
    }

    /// Parses one field value (`1#negotiate-directive`).
    pub fn parse(value: &[u8]) -> Result<Self, InvalidTcn> {
        let mut directives = Vec::new();
        push_directives(value, &mut directives)?;
        Self::new(directives)
    }

    /// Reads every `Negotiate` line of `headers` as one list: `Ok(None)`
    /// when there is none, or only empty ones.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidTcn> {
        let mut directives = Vec::new();
        for value in headers.get_all(HeaderName::NEGOTIATE) {
            push_directives(value.as_bytes(), &mut directives)?;
        }
        if directives.is_empty() {
            return Ok(None);
        }
        Self::new(directives).map(Some)
    }

    /// The directives, in order.
    pub fn directives(&self) -> &[Directive] {
        &self.directives
    }

    fn has(&self, wanted: impl Fn(&Directive) -> bool) -> bool {
        self.directives.iter().any(wanted)
    }

    /// Whether the user agent supports transparent negotiation for this
    /// request: any directive but an extension implies `trans`.
    pub fn is_transparent(&self) -> bool {
        self.has(|d| !matches!(d, Directive::Extension(_)))
    }

    /// Whether every list, choice or adhoc response must carry the
    /// variant list in `Alternates` (`vlist` or `guess-small`, §12.1),
    /// except for a server-side override.
    pub fn wants_variant_list(&self) -> bool {
        self.has(|d| matches!(d, Directive::Vlist | Directive::GuessSmall))
    }

    /// Whether the server may guess the best variant with its own
    /// algorithm and send it if the response is small (`guess-small`).
    pub fn allows_guess_small(&self) -> bool {
        self.has(|d| matches!(d, Directive::GuessSmall))
    }

    /// Whether the server may run the remote variant selection algorithm
    /// `algorithm` (a listed compatible version, or `*`).
    pub fn allows_rvsa(&self, algorithm: RvsaVersion) -> bool {
        self.has(|d| match d {
            Directive::Rvsa(version) => version.allows(algorithm),
            Directive::Any => true,
            _ => false,
        })
    }

    /// Whether any directive lets the server choose a variant on the
    /// user agent's behalf (`guess-small`, an algorithm version or `*`).
    pub fn allows_choice(&self) -> bool {
        self.has(|d| {
            matches!(
                d,
                Directive::GuessSmall | Directive::Rvsa(_) | Directive::Any
            )
        })
    }

    /// Whether the request leaves the server nothing but a list response
    /// (§12.1): the user agent negotiates transparently but allows no
    /// choice, and the server performs no server-side override.
    ///
    /// `false` does not make a choice response allowed: a server that
    /// runs none of the algorithms this field allows (see
    /// [`allows_rvsa`](Self::allows_rvsa) and
    /// [`allows_guess_small`](Self::allows_guess_small)) must still send
    /// a list response. whitetext runs no algorithm itself.
    pub fn requires_list_response(&self) -> bool {
        self.is_transparent() && !self.allows_choice()
    }

    /// The field value.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut value = String::new();
        for (i, directive) in self.directives.iter().enumerate() {
            if i > 0 {
                value.push_str(", ");
            }
            directive.write(&mut value);
        }
        header_value(value)
    }
}

fn push_directives(value: &[u8], directives: &mut Vec<Directive>) -> Result<(), InvalidTcn> {
    for item in split_list(value).ok_or(InvalidTcn)? {
        let item = trim_ows(item);
        if !item.is_empty() {
            directives.push(Directive::parse(item)?);
        }
    }
    Ok(())
}

/// Whether `text` is a URI reference as RFC 2295 carries it: not empty,
/// only URI characters (RFC 3986 §2), so it fits a field value and a
/// quoted string unchanged.
pub(crate) fn is_uri_reference(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b))
}

/// Whether `text` names a neighboring variant (RFC 2295 §2.2) relative
/// to the request URI: one path segment, other than `.` and `..`, with
/// no scheme and no fragment, and an optional query. Its URL up to the
/// last slash is then that of the negotiable resource.
pub(crate) fn is_neighbor(text: &str) -> bool {
    let segment = text.split('?').next().unwrap_or_default();
    is_uri_reference(text)
        && !matches!(segment, "" | "." | "..")
        && !segment.contains(['/', ':'])
        && !text.contains('#')
}

/// A field value from text built of checked parts.
pub(crate) fn header_value(value: String) -> HeaderValue {
    HeaderValue::from_vec(value.into_bytes())
        .unwrap_or_else(|_| unreachable!("checked parts make a valid field value"))
}

#[cfg(test)]
mod tests;
