//! URI Templates (RFC 6570), all four levels.
//!
//! A template is a URI with expressions in braces, which expansion replaces
//! with variable values, encoded as the expression's operator asks:
//!
//! ```
//! use whitetext_core::uri_template::{UriTemplate, Value, Variables};
//!
//! let template = UriTemplate::parse("/search{?q,lang}{#section}")?;
//! let mut vars = Variables::new();
//! vars.set("q", "caf\u{e9} au lait");
//! vars.set("lang", Value::list(["fr", "en"]));
//! assert_eq!(template.expand(&vars)?, "/search?q=caf%C3%A9%20au%20lait&lang=fr,en");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`UriTemplate::parse`] refuses a template that does not match the
//! RFC 6570 §2 grammar, so expansion fails only for a prefix modifier on a
//! list or map value, which §2.4.1 does not allow. Parsing and expansion
//! take time linear in the template and the output; the output of a prefix
//! is at most 9,999 characters per variable, and the output as a whole is
//! as long as the values make it, which
//! [`UriTemplate::expand_with_limit`] bounds.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// A parsed URI Template.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UriTemplate {
    source: String,
    parts: Vec<Part>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Part {
    /// A literal, already encoded for output (§3.1).
    Literal(String),
    Expression(Operator, Vec<VarSpec>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct VarSpec {
    name: String,
    modifier: Modifier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Modifier {
    None,
    /// `:n`, 1 to 9,999 characters (§2.4.1).
    Prefix(usize),
    /// `*` (§2.4.2).
    Explode,
}

/// An expression operator (§2.2) with its expansion behaviour (Appendix A).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Operator {
    Simple,
    Reserved,
    Fragment,
    Label,
    Path,
    PathParam,
    Query,
    QueryContinuation,
}

impl Operator {
    /// The `first`, `sep`, `named`, `ifemp` and `allow` (reserved) columns
    /// of the Appendix A table.
    fn behaviour(self) -> (&'static str, char, bool, &'static str, bool) {
        match self {
            Self::Simple => ("", ',', false, "", false),
            Self::Reserved => ("", ',', false, "", true),
            Self::Fragment => ("#", ',', false, "", true),
            Self::Label => (".", '.', false, "", false),
            Self::Path => ("/", '/', false, "", false),
            Self::PathParam => (";", ';', true, "", false),
            Self::Query => ("?", '&', true, "=", false),
            Self::QueryContinuation => ("&", '&', true, "=", false),
        }
    }
}

/// A variable value (§2.3): a string, a list or an associative array.
/// An empty list or map is undefined, as is a variable without a value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Value {
    /// A string.
    String(String),
    /// A list of strings.
    List(Vec<String>),
    /// An associative array, in order.
    Map(Vec<(String, String)>),
}

impl Value {
    /// A list value.
    pub fn list<S: Into<String>>(items: impl IntoIterator<Item = S>) -> Self {
        Self::List(items.into_iter().map(Into::into).collect())
    }

    /// An associative array value, in the given order.
    pub fn map<K: Into<String>, V: Into<String>>(pairs: impl IntoIterator<Item = (K, V)>) -> Self {
        Self::Map(
            pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }

    fn is_defined(&self) -> bool {
        match self {
            Self::String(_) => true,
            Self::List(l) => !l.is_empty(),
            Self::Map(m) => !m.is_empty(),
        }
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::String(s.into())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

/// The variables of an expansion, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Variables(BTreeMap<String, Value>);

impl Variables {
    /// No variables.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets variable `name`.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<Value>) -> &mut Self {
        self.0.insert(name.into(), value.into());
        self
    }

    /// The value of `name`.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    /// Removes variable `name`, which becomes undefined.
    pub fn remove(&mut self, name: &str) -> Option<Value> {
        self.0.remove(name)
    }
}

impl<K: Into<String>, V: Into<Value>> FromIterator<(K, V)> for Variables {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self(
            iter.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

impl UriTemplate {
    /// Parses a template (RFC 6570 §2).
    pub fn parse(template: &str) -> Result<Self, ParseError> {
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut rest = template;
        while let Some(c) = rest.chars().next() {
            let offset = template.len() - rest.len();
            match c {
                '{' => {
                    let Some(end) = rest.find('}') else {
                        return Err(ParseError::new(offset, "unterminated expression"));
                    };
                    if !literal.is_empty() {
                        parts.push(Part::Literal(core::mem::take(&mut literal)));
                    }
                    parts.push(expression(&rest[1..end], offset + 1)?);
                    rest = &rest[end + 1..];
                    continue;
                }
                '%' => {
                    let triplet = rest.get(..3).filter(|t| is_pct_triplet(t.as_bytes()));
                    let Some(triplet) = triplet else {
                        return Err(ParseError::new(offset, "invalid percent-encoding"));
                    };
                    literal.push_str(triplet);
                    rest = &rest[3..];
                    continue;
                }
                c if c.is_ascii() => {
                    if !is_literal_ascii(c as u8) {
                        return Err(ParseError::new(
                            offset,
                            "character not allowed in a literal",
                        ));
                    }
                    literal.push(c);
                }
                c if is_ucschar(c) || is_iprivate(c) => pct_encode_char(&mut literal, c),
                _ => {
                    return Err(ParseError::new(
                        offset,
                        "character not allowed in a literal",
                    ));
                }
            }
            rest = &rest[c.len_utf8()..];
        }
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Ok(Self {
            source: template.into(),
            parts,
        })
    }

    /// The template as given.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// The names of the variables the template uses, in order of first use.
    pub fn variable_names(&self) -> impl Iterator<Item = &str> {
        let mut seen = BTreeSet::new();
        self.parts
            .iter()
            .filter_map(|p| match p {
                Part::Expression(_, vars) => Some(vars),
                Part::Literal(_) => None,
            })
            .flatten()
            .filter_map(move |v| seen.insert(v.name.as_str()).then_some(v.name.as_str()))
    }

    /// Expands the template (RFC 6570 §3). The output is as long as the
    /// values make it; use [`UriTemplate::expand_with_limit`] for a template
    /// or values from a peer.
    pub fn expand(&self, vars: &Variables) -> Result<String, ExpandError> {
        self.expand_with_limit(vars, usize::MAX)
    }

    /// Expands the template, failing once the output would exceed
    /// `max_len` bytes. A short template can expand a long value many times
    /// (`{a}{a}{a}`), so a peer's template is best expanded with a limit.
    pub fn expand_with_limit(
        &self,
        vars: &Variables,
        max_len: usize,
    ) -> Result<String, ExpandError> {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Literal(s) => out.push_str(s),
                Part::Expression(op, specs) => {
                    expand_expression(&mut out, *op, specs, vars, max_len)?;
                }
            }
            if out.len() > max_len {
                return Err(ExpandError("expansion exceeds the length limit"));
            }
        }
        Ok(out)
    }
}

impl fmt::Display for UriTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

impl core::str::FromStr for UriTemplate {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        Self::parse(s)
    }
}

/// Parses the inside of an expression (§2.2 to §2.4).
fn expression(body: &str, offset: usize) -> Result<Part, ParseError> {
    let (op, list, mut offset) = match body.chars().next() {
        Some('+') => (Operator::Reserved, &body[1..], offset + 1),
        Some('#') => (Operator::Fragment, &body[1..], offset + 1),
        Some('.') => (Operator::Label, &body[1..], offset + 1),
        Some('/') => (Operator::Path, &body[1..], offset + 1),
        Some(';') => (Operator::PathParam, &body[1..], offset + 1),
        Some('?') => (Operator::Query, &body[1..], offset + 1),
        Some('&') => (Operator::QueryContinuation, &body[1..], offset + 1),
        Some('=' | ',' | '!' | '@' | '|') => {
            return Err(ParseError::new(offset, "reserved operator"));
        }
        _ => (Operator::Simple, body, offset),
    };
    let mut specs = Vec::new();
    for spec in list.split(',') {
        specs.push(varspec(spec, offset)?);
        offset += spec.len() + 1;
    }
    Ok(Part::Expression(op, specs))
}

/// Parses a `varspec` (§2.3, §2.4).
fn varspec(spec: &str, offset: usize) -> Result<VarSpec, ParseError> {
    let (name, modifier) = if let Some(name) = spec.strip_suffix('*') {
        (name, Modifier::Explode)
    } else if let Some((name, max)) = spec.split_once(':') {
        let len = max.parse::<usize>().ok().filter(|n| (1..=9999).contains(n));
        match len {
            Some(n) if !max.starts_with('0') && max.bytes().all(|b| b.is_ascii_digit()) => {
                (name, Modifier::Prefix(n))
            }
            _ => {
                return Err(ParseError::new(
                    offset + name.len() + 1,
                    "invalid prefix length",
                ));
            }
        }
    } else {
        (spec, Modifier::None)
    };
    if !is_varname(name.as_bytes()) {
        return Err(ParseError::new(offset, "invalid variable name"));
    }
    Ok(VarSpec {
        name: name.into(),
        modifier,
    })
}

/// Whether `name` is a `varname`: `varchar *( ["."] varchar )`, with
/// `varchar = ALPHA / DIGIT / "_" / pct-encoded`.
fn is_varname(name: &[u8]) -> bool {
    let mut i = 0;
    let mut after_dot = true;
    while let Some(&b) = name.get(i) {
        match b {
            b'%' if name.get(i..i + 3).is_some_and(is_pct_triplet) => {
                i += 3;
                after_dot = false;
                continue;
            }
            b'.' if !after_dot => after_dot = true,
            b if b.is_ascii_alphanumeric() || b == b'_' => after_dot = false,
            _ => return false,
        }
        i += 1;
    }
    !name.is_empty() && !after_dot
}

fn is_pct_triplet(t: &[u8]) -> bool {
    matches!(t, [b'%', h, l] if h.is_ascii_hexdigit() && l.is_ascii_hexdigit())
}

/// Whether `b` is an ASCII `literals` character (§2.1). The apostrophe,
/// a URI sub-delimiter that the §2.1 grammar leaves out (RFC Errata 6937),
/// is allowed, as the uritemplate-test suite expects.
const fn is_literal_ascii(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x24 | 0x26..=0x3b | 0x3d | 0x3f..=0x5b | 0x5d | 0x5f | 0x61..=0x7a | 0x7e)
}

/// `ucschar` (RFC 3987 §2.2).
fn is_ucschar(c: char) -> bool {
    matches!(c,
        '\u{a0}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{ffef}'
        | '\u{10000}'..='\u{1fffd}' | '\u{20000}'..='\u{2fffd}' | '\u{30000}'..='\u{3fffd}'
        | '\u{40000}'..='\u{4fffd}' | '\u{50000}'..='\u{5fffd}' | '\u{60000}'..='\u{6fffd}'
        | '\u{70000}'..='\u{7fffd}' | '\u{80000}'..='\u{8fffd}' | '\u{90000}'..='\u{9fffd}'
        | '\u{a0000}'..='\u{afffd}' | '\u{b0000}'..='\u{bfffd}' | '\u{c0000}'..='\u{cfffd}'
        | '\u{d0000}'..='\u{dfffd}' | '\u{e1000}'..='\u{efffd}')
}

/// `iprivate` (RFC 3987 §2.2).
fn is_iprivate(c: char) -> bool {
    matches!(c, '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..='\u{ffffd}' | '\u{100000}'..='\u{10fffd}')
}

const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

const fn is_reserved(b: u8) -> bool {
    matches!(
        b,
        b':' | b'/'
            | b'?'
            | b'#'
            | b'['
            | b']'
            | b'@'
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

fn push_pct(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(HEX[usize::from(b >> 4)]));
    out.push(char::from(HEX[usize::from(b & 0xf)]));
}

fn pct_encode_char(out: &mut String, c: char) {
    let mut buf = [0; 4];
    for &b in c.encode_utf8(&mut buf).as_bytes() {
        push_pct(out, b);
    }
}

/// Appends `value`, encoded as §3.2.1 says: unreserved characters as they
/// are, and with `allow_reserved` also reserved characters and existing
/// percent-encoded triplets; every other octet of the UTF-8 encoding
/// percent-encoded.
fn encode(out: &mut String, value: &str, allow_reserved: bool) {
    let bytes = value.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if is_unreserved(b) || (allow_reserved && is_reserved(b)) {
            out.push(char::from(b));
        } else if allow_reserved && bytes.get(i..i + 3).is_some_and(is_pct_triplet) {
            out.push_str(&value[i..i + 3]);
            i += 3;
            continue;
        } else {
            push_pct(out, b);
        }
        i += 1;
    }
}

/// The first `n` characters of `s` (§2.4.1).
fn prefix(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// Expands one expression (§3.2.1 and Appendix A).
fn expand_expression(
    out: &mut String,
    op: Operator,
    specs: &[VarSpec],
    vars: &Variables,
    max_len: usize,
) -> Result<(), ExpandError> {
    let (first, sep, named, ifemp, allow) = op.behaviour();
    let mut first_var = true;
    for spec in specs {
        // Checked per variable, so that the output overshoots the limit by
        // at most one encoded value before the expansion stops.
        if out.len() > max_len {
            return Err(ExpandError("expansion exceeds the length limit"));
        }
        let Some(value) = vars.get(&spec.name).filter(|v| v.is_defined()) else {
            continue;
        };
        out.push_str(if first_var { first } else { "" });
        if !first_var {
            out.push(sep);
        }
        first_var = false;
        match (value, spec.modifier) {
            (Value::String(s), modifier) => {
                if named {
                    out.push_str(&spec.name);
                    if s.is_empty() {
                        out.push_str(ifemp);
                        continue;
                    }
                    out.push('=');
                }
                let s = match modifier {
                    Modifier::Prefix(n) => prefix(s, n),
                    _ => s,
                };
                encode(out, s, allow);
            }
            (_, Modifier::Prefix(_)) => {
                return Err(ExpandError(
                    "prefix modifier on a list or associative array",
                ));
            }
            (Value::List(items), Modifier::None) => {
                if named {
                    out.push_str(&spec.name);
                    out.push('=');
                }
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    encode(out, item, allow);
                }
            }
            (Value::Map(pairs), Modifier::None) => {
                if named {
                    out.push_str(&spec.name);
                    out.push('=');
                }
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    encode(out, k, allow);
                    out.push(',');
                    encode(out, v, allow);
                }
            }
            (Value::List(items), Modifier::Explode) => {
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(sep);
                    }
                    if named {
                        out.push_str(&spec.name);
                        if item.is_empty() {
                            out.push_str(ifemp);
                            continue;
                        }
                        out.push('=');
                    }
                    encode(out, item, allow);
                }
            }
            (Value::Map(pairs), Modifier::Explode) => {
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(sep);
                    }
                    encode(out, k, allow);
                    if named && v.is_empty() {
                        out.push_str(ifemp);
                        continue;
                    }
                    out.push('=');
                    encode(out, v, allow);
                }
            }
        }
    }
    Ok(())
}

/// A template that does not match the RFC 6570 grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    offset: usize,
    reason: &'static str,
}

impl ParseError {
    fn new(offset: usize, reason: &'static str) -> Self {
        Self { offset, reason }
    }

    /// The byte offset in the template at which parsing failed.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// What was wrong, in a few words.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid URI template: {} at offset {}",
            self.reason, self.offset
        )
    }
}

impl core::error::Error for ParseError {}

/// An expansion that RFC 6570 does not define.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpandError(&'static str);

impl fmt::Display for ExpandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot expand URI template: {}", self.0)
    }
}

impl core::error::Error for ExpandError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operators_and_modifiers() {
        let vars: Variables = [
            ("var", Value::from("value")),
            ("hello", Value::from("Hello World!")),
            ("path", Value::from("/foo/bar")),
            ("empty", Value::from("")),
            ("list", Value::list(["red", "green", "blue"])),
            (
                "keys",
                Value::map([("semi", ";"), ("dot", "."), ("comma", ",")]),
            ),
            ("nothing", Value::list::<&str>([])),
        ]
        .into_iter()
        .collect();
        for (template, expected) in [
            ("{var:3}", "val"),
            ("{+path:6}/here", "/foo/b/here"),
            ("{#hello}", "#Hello%20World!"),
            ("{.list*}", ".red.green.blue"),
            ("{/list*,path:4}", "/red/green/blue/%2Ffoo"),
            ("{;keys*}", ";semi=%3B;dot=.;comma=%2C"),
            ("{;empty}", ";empty"),
            ("{?empty}", "?empty="),
            ("{&keys}", "&keys=semi,%3B,dot,.,comma,%2C"),
            ("x{?nothing,undef}y", "xy"),
            ("caf\u{e9}%2F{var}", "caf%C3%A9%2Fvalue"),
            ("{+var}%25", "value%25"),
        ] {
            let t = UriTemplate::parse(template).unwrap();
            assert_eq!(t.expand(&vars).unwrap(), expected, "{template}");
        }
        assert!(
            UriTemplate::parse("{list:1}")
                .unwrap()
                .expand(&vars)
                .is_err()
        );
        let mut with_empty = vars.clone();
        with_empty.set("keys", Value::map([("a", ""), ("b", "1")]));
        for (template, expected) in [
            ("{;keys*}", ";a;b=1"),
            ("{?keys*}", "?a=&b=1"),
            ("{keys*}", "a=,b=1"),
        ] {
            let t = UriTemplate::parse(template).unwrap();
            assert_eq!(t.expand(&with_empty).unwrap(), expected, "{template}");
        }
        let t = UriTemplate::parse("{var}{var}{var}").unwrap();
        assert_eq!(t.expand_with_limit(&vars, 15).unwrap(), "valuevaluevalue");
        assert!(t.expand_with_limit(&vars, 14).is_err());
        let t = UriTemplate::parse("/{a}{?b,a}{&c.d}").unwrap();
        let names: Vec<&str> = t.variable_names().collect();
        assert_eq!(names, ["a", "b", "c.d"]);
    }

    #[test]
    fn rejects_invalid_templates() {
        for bad in [
            "{",
            "}",
            "{}",
            "{,}",
            "{a,}",
            "{a b}",
            "{a:0}",
            "{a:10000}",
            "{a:1*}",
            "{a*:1}",
            "{.}",
            "{a..b}",
            "{a.}",
            "{%zz}",
            "{=a}",
            "{|a}",
            "%",
            "%4",
            "a b",
            "<",
            "\"",
            "\\",
            "^",
            "`",
            "|",
            "\u{7f}",
            "\u{fffe}",
        ] {
            assert!(UriTemplate::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(UriTemplate::parse("ab{c d}").unwrap_err().offset(), 3);
        assert!(UriTemplate::parse("{a%20b,_9.x:9999,y*}").is_ok());
    }
}
