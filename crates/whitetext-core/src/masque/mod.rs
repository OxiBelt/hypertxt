//! What proxying TCP (draft-ietf-httpbis-connect-tcp), UDP (RFC 9298)
//! and IP (RFC 9484) in HTTP share: the rules of their URI Templates, the
//! forms of their requests and responses, targets and registered names.

#[cfg(any(feature = "connect-udp", feature = "connect-tcp"))]
mod target;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::capsule;
use crate::field;
use crate::header::{HeaderMap, HeaderName};
use crate::message::{RequestHead, ResponseHead};
use crate::method::Method;
use crate::status::StatusCode;
use crate::uri::{Authority, Scheme, Uri};
use crate::uri_template::{UriTemplate, Variables};
use crate::version::Version;

#[cfg(any(feature = "connect-udp", feature = "connect-tcp"))]
pub use target::{Target, TargetError, TargetHost};

/// The longest expansion of a template.
const MAX_EXPANSION: usize = 8 * 1024;

/// A proxy's URI Template, checked against the rules that RFC 9298 §2 and
/// RFC 9484 §3 share: level 3 or lower, absolute with a scheme, an
/// authority and a path that starts with `/`, variables only in the path
/// and the query, only ASCII from 0x21 to 0x7E, and none of the `+`, `#`,
/// `.`, `/` and `;` operators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProxyTemplate {
    template: UriTemplate,
    scheme: Scheme,
    authority: Authority,
    /// The path and query part, from the first `/` after the authority.
    parts: Vec<Part>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Literal(String),
    /// `{a,b}`: values of unreserved characters and percent-encodings,
    /// separated by commas.
    Simple(Vec<String>),
    /// `{?a,b}` or `{&a,b}`: `name=value` pairs after `?` or `&`.
    Query(char, Vec<String>),
}

impl ProxyTemplate {
    /// Parses and checks a template.
    pub(crate) fn parse(template: &str) -> Result<Self, InvalidTemplate> {
        if !template.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(InvalidTemplate("characters outside 0x21-0x7E"));
        }
        let parsed = UriTemplate::parse(template).map_err(|_| InvalidTemplate("not a template"))?;
        let (scheme, rest) = template
            .split_once("://")
            .ok_or(InvalidTemplate("not in absolute form"))?;
        let scheme =
            Scheme::from_bytes(scheme.as_bytes()).map_err(|_| InvalidTemplate("invalid scheme"))?;
        let slash = rest.find('/').ok_or(InvalidTemplate("no path"))?;
        let (authority, path) = rest.split_at(slash);
        if authority.is_empty() || authority.contains(['{', '?', '#']) {
            return Err(InvalidTemplate("invalid authority"));
        }
        let authority = Authority::from_bytes(authority.as_bytes())
            .map_err(|_| InvalidTemplate("invalid authority"))?;
        let parts = parse_parts(path)?;
        Ok(Self {
            template: parsed,
            scheme,
            authority,
            parts,
        })
    }

    pub(crate) fn as_str(&self) -> &str {
        self.template.as_str()
    }

    pub(crate) fn scheme(&self) -> &Scheme {
        &self.scheme
    }

    pub(crate) fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Whether the template uses the variable `name`.
    pub(crate) fn has_variable(&self, name: &str) -> bool {
        self.template.variable_names().any(|n| n == name)
    }

    /// The template expanded with `vars`, as a URI.
    pub(crate) fn expand(&self, vars: &Variables) -> Result<Uri, InvalidTemplate> {
        let uri = self
            .template
            .expand_with_limit(vars, MAX_EXPANSION)
            .map_err(|_| InvalidTemplate("expansion failed"))?;
        Uri::from_bytes(uri.as_bytes()).map_err(|_| InvalidTemplate("expansion is not a URI"))
    }

    /// The raw (percent-encoded) values of the template's variables in a
    /// request whose path and query are `path_and_query`, or `None` when
    /// it does not match; undefined variables are missing. Values may hold
    /// an unencoded `*` only when `wildcard` (RFC 9484 §4.6).
    ///
    /// A value ends at the first character that cannot be in one, or at
    /// the first occurrence of the literal that follows its expression,
    /// whichever comes first: a value that contains that literal, such as
    /// `a-b` before a `-` literal, does not match. Templates that put a
    /// `/` (which no value holds unencoded) between expressions have no
    /// such values.
    pub(crate) fn match_variables(
        &self,
        path_and_query: &str,
        wildcard: bool,
    ) -> Option<BTreeMap<String, String>> {
        let mut vars = BTreeMap::new();
        let mut rest = path_and_query;
        for (i, part) in self.parts.iter().enumerate() {
            match part {
                Part::Literal(literal) => {
                    rest = rest.strip_prefix(literal.as_str())?;
                }
                Part::Simple(names) => {
                    let mut end = value_len(rest, true, wildcard);
                    // The value stops where the next literal starts.
                    if let Some(Part::Literal(next)) = self.parts.get(i + 1)
                        && let Some(at) = rest[..end].find(next.as_str())
                    {
                        end = at;
                    }
                    let (values, tail) = rest.split_at(end);
                    rest = tail;
                    let values: Vec<&str> = values.split(',').collect();
                    if values.len() > names.len() {
                        return None;
                    }
                    for (name, value) in names.iter().zip(values) {
                        insert(&mut vars, name, value)?;
                    }
                }
                Part::Query(first, names) => {
                    let mut lead = *first;
                    while let Some(pair) = rest.strip_prefix(lead) {
                        let Some((name, after)) = pair.split_once('=') else {
                            break;
                        };
                        if !names.iter().any(|n| n == name) || vars.contains_key(name) {
                            break;
                        }
                        let end = value_len(after, false, wildcard);
                        insert(&mut vars, name, &after[..end])?;
                        rest = &after[end..];
                        lead = '&';
                    }
                }
            }
        }
        rest.is_empty().then_some(vars)
    }
}

/// Records a value, refusing a variable that appears twice with
/// different values.
fn insert(vars: &mut BTreeMap<String, String>, name: &str, value: &str) -> Option<()> {
    match vars.get(name) {
        Some(seen) if seen != value => None,
        Some(_) => Some(()),
        None => {
            vars.insert(String::from(name), String::from(value));
            Some(())
        }
    }
}

/// The length of the expanded value at the start of `s`: unreserved
/// characters, percent-encodings, `*` when `wildcard` (the wildcard of RFC
/// 9484 §4.6, which its examples write unencoded), and commas when
/// `commas` (between the values of a simple expression).
fn value_len(s: &str, commas: bool, wildcard: bool) -> usize {
    s.bytes()
        .position(|b| {
            !(is_unreserved(b) || b == b'%' || wildcard && b == b'*' || commas && b == b',')
        })
        .unwrap_or(s.len())
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Splits the path and query of a template into literals and
/// expressions, refusing what §2 does not allow.
fn parse_parts(mut path: &str) -> Result<Vec<Part>, InvalidTemplate> {
    let mut parts = Vec::new();
    while !path.is_empty() {
        let Some(start) = path.find('{') else {
            parts.push(literal(path)?);
            break;
        };
        if start > 0 {
            parts.push(literal(&path[..start])?);
        }
        // The template parsed, so every expression is closed.
        let end = path[start..]
            .find('}')
            .ok_or(InvalidTemplate("not a template"))?
            + start;
        let expression = &path[start + 1..end];
        let (operator, list) = match expression.as_bytes().first() {
            Some(b'?' | b'&') => (expression.chars().next(), &expression[1..]),
            Some(b'+' | b'#' | b'.' | b'/' | b';') => {
                return Err(InvalidTemplate("operator not allowed"));
            }
            _ => (None, expression),
        };
        if list.contains([':', '*']) {
            return Err(InvalidTemplate("level 4 modifier"));
        }
        let names = list.split(',').map(String::from).collect();
        parts.push(match operator {
            Some(op) => Part::Query(op, names),
            None => Part::Simple(names),
        });
        path = &path[end + 1..];
    }
    Ok(parts)
}

fn literal(text: &str) -> Result<Part, InvalidTemplate> {
    if text.contains('#') {
        return Err(InvalidTemplate("fragment"));
    }
    Ok(Part::Literal(String::from(text)))
}

/// Why a URI Template is not a valid proxy template (RFC 9298 §2, RFC
/// 9484 §3), or could not be expanded to a URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTemplate(pub(crate) &'static str);

impl InvalidTemplate {
    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for InvalidTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid proxy URI template: {}", self.0)
    }
}

impl core::error::Error for InvalidTemplate {}

/// Whether `head` asks for the upgrade token `token`, valid or not: an
/// extended `CONNECT` with it as `:protocol`, or an HTTP/1.1 request with
/// it in `Upgrade`.
pub(crate) fn is_upgrade(head: &RequestHead, token: &str) -> bool {
    head.protocol
        .as_ref()
        .is_some_and(|p| p.as_str().eq_ignore_ascii_case(token))
        || head.version == Version::Http11
            && head.headers.get_all(HeaderName::UPGRADE).any(|value| {
                field::list(value.as_bytes()).any(|t| t.eq_ignore_ascii_case(token.as_bytes()))
            })
}

/// Whether a request for `token` has the HTTP/1.1 form (RFC 9298 §3.2,
/// RFC 9484 §4.2) or the HTTP/2 form (§3.4, §4.4), without content fields
/// (RFC 9297 §3.2).
pub(crate) fn is_valid_request(head: &RequestHead, token: &str) -> bool {
    let valid = match head.version {
        Version::Http11 => {
            head.method == Method::GET
                && head.protocol.is_none()
                && head.headers.get_all(HeaderName::HOST).count() == 1
                && only_token(&head.headers, token)
                && lists_upgrade(&head.headers)
        }
        Version::Http2 => {
            head.method == Method::CONNECT
                && head
                    .protocol
                    .as_ref()
                    .is_some_and(|p| p.as_str().eq_ignore_ascii_case(token))
                && head.authority.is_some()
                && head.scheme.is_some()
                && head.path.as_ref().is_some_and(|p| !p.as_str().is_empty())
        }
        _ => false,
    };
    valid && capsule::check_request(head).is_ok()
}

/// Whether a response accepts a request for `token` (RFC 9298 §3.3,
/// §3.5, RFC 9484 §4.3, §4.5).
pub(crate) fn is_success(head: &ResponseHead, version: Version, token: &str) -> bool {
    let status = match version {
        Version::Http11 => {
            head.status == StatusCode::SWITCHING_PROTOCOLS
                && only_token(&head.headers, token)
                && lists_upgrade(&head.headers)
        }
        Version::Http2 | Version::Http3 => head.status.is_success(),
        // HTTP/1.0 has no upgrades, and a 2xx there opens no tunnel.
        _ => false,
    };
    status && capsule::check_response(head).is_ok()
}

/// Whether `Connection` lists `upgrade`.
fn lists_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(HeaderName::CONNECTION)
        .any(|value| field::list(value.as_bytes()).any(|o| o.eq_ignore_ascii_case(b"upgrade")))
}

/// Whether there is a single `Upgrade` field holding only `token`.
fn only_token(headers: &HeaderMap, token: &str) -> bool {
    let mut fields = headers.get_all(HeaderName::UPGRADE);
    let (Some(value), None) = (fields.next(), fields.next()) else {
        return false;
    };
    let mut tokens = field::list(value.as_bytes());
    tokens
        .next()
        .is_some_and(|t| t.eq_ignore_ascii_case(token.as_bytes()))
        && tokens.next().is_none()
}

/// A byte of a registered name: unreserved characters and
/// sub-delimiters (RFC 3986 §3.2.2), without percent-encodings since the
/// value is decoded.
pub(crate) fn is_reg_name(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
}
