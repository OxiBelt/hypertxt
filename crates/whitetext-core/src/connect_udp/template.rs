//! The URI Templates of UDP proxies (RFC 9298 §2).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use super::{Target, TargetError};
use crate::uri::{Authority, Scheme, Uri};
use crate::uri_template::{UriTemplate, Variables};

/// The path of the default template (§2), for clients that know only the
/// proxy's host and port.
pub const DEFAULT_PATH: &str = "/.well-known/masque/udp/{target_host}/{target_port}/";

/// The longest expansion of a template.
const MAX_EXPANSION: usize = 8 * 1024;

/// A UDP proxy's URI Template (§2), checked against every requirement of
/// §2: level 3 or lower, absolute with a scheme, an authority and a path
/// that starts with `/`, variables only in the path and the query,
/// `target_host` and `target_port` among them, only ASCII from 0x21 to
/// 0x7E, and none of the `+`, `#`, `.`, `/` and `;` operators.
///
/// A client [`expand`](Self::expand)s it to the URI of its request; a
/// proxy [`match_target`](Self::match_target)es the path and query of a
/// request against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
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

impl Template {
    /// Parses and checks a template (§2).
    pub fn parse(template: &str) -> Result<Self, InvalidTemplate> {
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
        let names: Vec<&str> = parsed.variable_names().collect();
        if !names.contains(&"target_host") || !names.contains(&"target_port") {
            return Err(InvalidTemplate("no target_host or target_port"));
        }
        Ok(Self {
            template: parsed,
            scheme,
            authority,
            parts,
        })
    }

    /// The default template of a proxy (§2): [`DEFAULT_PATH`] at `scheme`
    /// and `authority`.
    pub fn default_for(scheme: &Scheme, authority: &Authority) -> Result<Self, InvalidTemplate> {
        Self::parse(&alloc::format!(
            "{}://{}{DEFAULT_PATH}",
            scheme.as_str(),
            authority.as_str()
        ))
    }

    /// The template as given.
    pub fn as_str(&self) -> &str {
        self.template.as_str()
    }

    /// The scheme of the proxy.
    pub fn scheme(&self) -> &Scheme {
        &self.scheme
    }

    /// The authority of the proxy.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// The URI of a request for `target` (§3): the template expanded with
    /// `target_host` (an IPv6 address without brackets, its colons
    /// percent-encoded) and `target_port`. Other variables of the template
    /// stay undefined.
    pub fn expand(&self, target: &Target) -> Result<Uri, InvalidTemplate> {
        self.expand_with(target, &Variables::new())
    }

    /// Like [`expand`](Self::expand), with values for the template's other
    /// variables in `extra`; its `target_host` and `target_port` are
    /// ignored.
    pub fn expand_with(&self, target: &Target, extra: &Variables) -> Result<Uri, InvalidTemplate> {
        let mut vars = extra.clone();
        vars.set("target_host", target.host.to_variable());
        vars.set("target_port", target.port.to_string());
        let uri = self
            .template
            .expand_with_limit(&vars, MAX_EXPANSION)
            .map_err(|_| InvalidTemplate("expansion failed"))?;
        Uri::from_bytes(uri.as_bytes()).map_err(|_| InvalidTemplate("expansion is not a URI"))
    }

    /// The target of a request whose path and query are `path_and_query`
    /// (§3.1): the values of `target_host` and `target_port` where the
    /// request matches the template, percent-decoded and checked. Fails
    /// with [`TargetError::NoMatch`] when the request does not match.
    pub fn match_target(&self, path_and_query: &str) -> Result<Target, TargetError> {
        let vars = self.match_variables(path_and_query)?;
        let host = vars.get("target_host").ok_or(TargetError::InvalidHost)?;
        let port = vars.get("target_port").ok_or(TargetError::InvalidPort)?;
        Target::from_variables(host, port)
    }

    /// The raw (percent-encoded) values of every variable of the template
    /// in a request whose path and query are `path_and_query`; undefined
    /// variables are missing.
    pub fn match_variables(
        &self,
        path_and_query: &str,
    ) -> Result<BTreeMap<String, String>, TargetError> {
        let mut vars = BTreeMap::new();
        let mut rest = path_and_query;
        for (i, part) in self.parts.iter().enumerate() {
            match part {
                Part::Literal(literal) => {
                    rest = rest
                        .strip_prefix(literal.as_str())
                        .ok_or(TargetError::NoMatch)?;
                }
                Part::Simple(names) => {
                    let mut end = value_len(rest, true);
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
                        return Err(TargetError::NoMatch);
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
                        let end = value_len(after, false);
                        insert(&mut vars, name, &after[..end])?;
                        rest = &after[end..];
                        lead = '&';
                    }
                }
            }
        }
        if !rest.is_empty() {
            return Err(TargetError::NoMatch);
        }
        Ok(vars)
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for Template {
    type Err = InvalidTemplate;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Records a value, refusing a variable that appears twice with
/// different values.
fn insert(vars: &mut BTreeMap<String, String>, name: &str, value: &str) -> Result<(), TargetError> {
    match vars.get(name) {
        Some(seen) if seen != value => Err(TargetError::NoMatch),
        Some(_) => Ok(()),
        None => {
            vars.insert(String::from(name), String::from(value));
            Ok(())
        }
    }
}

/// The length of the expanded value at the start of `s`: unreserved
/// characters and percent-encodings, and commas when `commas` (between
/// the values of a simple expression).
fn value_len(s: &str, commas: bool) -> usize {
    s.bytes()
        .position(|b| !(is_unreserved(b) || b == b'%' || commas && b == b','))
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

/// Why a URI Template is not a valid UDP proxy template (§2), or could
/// not be expanded to a URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTemplate(&'static str);

impl InvalidTemplate {
    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for InvalidTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid UDP proxy URI template: {}", self.0)
    }
}

impl core::error::Error for InvalidTemplate {}
