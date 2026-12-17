//! Running a `DAV:basicsearch` query over candidate resources.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use super::basic::{BasicSearch, Compare, Expr, Literal, OrderKey};
use crate::date::HttpDate;
use crate::webdav::xml::{Element, Name, XML_NAMESPACE};

/// A truth value of three-valued logic (RFC 5323 §5.5.1, Appendix A).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Truth {
    /// TRUE: the resource matches.
    True,
    /// FALSE.
    False,
    /// UNKNOWN: a property is undefined or cannot be compared.
    Unknown,
}

impl Truth {
    fn from_bool(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }

    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

/// The query uses something the evaluator or the candidate does not
/// support; a server answers 422 (Unprocessable Entity) (RFC 5323
/// §5.5.2, §5.11, §5.18).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsupported(pub Name);

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported search operator {}", self.0)
    }
}

impl core::error::Error for Unsupported {}

/// A resource that a query is evaluated against.
pub trait Candidate {
    /// The property element `name` with its value, or `None` when it is
    /// not defined (NULL, §5.5.3). An `xml:lang` attribute on it gives the
    /// language of the value.
    fn property(&self, name: &Name) -> Option<Element>;

    /// Whether the resource is a collection (`DAV:is-collection`).
    fn is_collection(&self) -> bool;

    /// Whether the content holds `phrase` (`DAV:contains`), or `None` if
    /// content search is not supported.
    fn contains(&self, phrase: &str) -> Option<bool> {
        let _ = phrase;
        None
    }

    /// The relevance score of the last `DAV:contains`, from 0 to 10000
    /// (§5.16.1), if any.
    fn score(&self) -> Option<u16> {
        None
    }
}

impl BasicSearch {
    /// Checks that the query uses only what [`evaluate`](Self::evaluate)
    /// and [`sort`](Self::sort) support, before any candidate is read:
    /// no unknown operator and no `DAV:typed-literal`. `DAV:contains`
    /// depends on the candidates, which report it as they are evaluated.
    pub fn check(&self) -> Result<(), Unsupported> {
        match &self.condition {
            Some(condition) => check(condition),
            None => Ok(()),
        }
    }

    /// Whether `candidate` matches the condition: TRUE when there is no
    /// condition. A resource is in the result only for TRUE (§5.5.1).
    pub fn evaluate<C: Candidate + ?Sized>(&self, candidate: &C) -> Result<Truth, Unsupported> {
        match &self.condition {
            Some(condition) => evaluate(condition, candidate),
            None => Ok(Truth::True),
        }
    }

    /// Sorts matching candidates by `DAV:orderby` (§5.6): the first order
    /// is the most significant, undefined values come before defined ones
    /// in ascending order, and properties compare as in `DAV:lt`; values
    /// that cannot be compared that way (malformed, or with element
    /// content) come after the others, in the order of their text. The
    /// sort is stable and reads each property once.
    pub fn sort<C: Candidate>(&self, candidates: &mut [C]) {
        if self.order_by.is_empty() {
            return;
        }
        candidates.sort_by_cached_key(|candidate| {
            self.order_by
                .iter()
                .map(|order| SortKey {
                    key: match &order.key {
                        OrderKey::Score => Key::Score(candidate.score()),
                        OrderKey::Property(name) => match candidate.property(name) {
                            None => Key::Null,
                            Some(value) => key(name, &value, order.caseless.unwrap_or(false)),
                        },
                    },
                    descending: order.descending,
                })
                .collect::<Vec<_>>()
        });
    }
}

/// A value of one `DAV:order`, totally ordered.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Null,
    Score(Option<u16>),
    Integer(u64),
    Date(i64),
    Text(String),
    Other(String),
}

#[derive(PartialEq, Eq)]
struct SortKey {
    key: Key,
    descending: bool,
}

impl PartialOrd for SortKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SortKey {
    fn cmp(&self, other: &Self) -> Ordering {
        let ordering = self.key.cmp(&other.key);
        if self.descending {
            ordering.reverse()
        } else {
            ordering
        }
    }
}

/// The sort key of a value of `property`.
fn key(property: &Name, value: &Element, caseless: bool) -> Key {
    let Some(text) = simple_text(value) else {
        return Key::Other(value.text());
    };
    match kind(property) {
        Kind::Integer => integer(&text).map_or(Key::Other(text), Key::Integer),
        Kind::Date => date(&text).map_or(Key::Other(text), Key::Date),
        Kind::Text if caseless => Key::Text(text.chars().flat_map(char::to_lowercase).collect()),
        Kind::Text => Key::Text(text),
    }
}

fn check(expr: &Expr) -> Result<(), Unsupported> {
    match expr {
        Expr::And(operands) | Expr::Or(operands) => operands.iter().try_for_each(check),
        Expr::Not(operand) => check(operand),
        Expr::Compare {
            literal: Literal::Typed(..),
            ..
        } => Err(Unsupported(Name::dav("typed-literal"))),
        Expr::Unknown(name) => Err(Unsupported(name.clone())),
        _ => Ok(()),
    }
}

fn evaluate<C: Candidate + ?Sized>(expr: &Expr, candidate: &C) -> Result<Truth, Unsupported> {
    Ok(match expr {
        Expr::And(operands) => {
            let mut result = Truth::True;
            for operand in operands {
                match evaluate(operand, candidate)? {
                    Truth::False => return Ok(Truth::False),
                    Truth::Unknown => result = Truth::Unknown,
                    Truth::True => {}
                }
            }
            result
        }
        Expr::Or(operands) => {
            let mut result = Truth::False;
            for operand in operands {
                match evaluate(operand, candidate)? {
                    Truth::True => return Ok(Truth::True),
                    Truth::Unknown => result = Truth::Unknown,
                    Truth::False => {}
                }
            }
            result
        }
        Expr::Not(operand) => evaluate(operand, candidate)?.not(),
        Expr::Compare {
            op,
            property,
            literal,
            caseless,
        } => {
            let Literal::Text(text) = literal else {
                return Err(Unsupported(Name::dav("typed-literal")));
            };
            let Some(value) = candidate.property(property) else {
                return Ok(Truth::Unknown);
            };
            match compare_literal(property, &value, text, caseless.unwrap_or(false)) {
                None => Truth::Unknown,
                Some(ordering) => Truth::from_bool(match op {
                    Compare::Eq => ordering == Ordering::Equal,
                    Compare::Lt => ordering == Ordering::Less,
                    Compare::Lte => ordering != Ordering::Greater,
                    Compare::Gt => ordering == Ordering::Greater,
                    Compare::Gte => ordering != Ordering::Less,
                }),
            }
        }
        Expr::IsCollection => Truth::from_bool(candidate.is_collection()),
        Expr::IsDefined(property) => Truth::from_bool(candidate.property(property).is_some()),
        Expr::LanguageDefined(property) => match candidate.property(property) {
            None => Truth::Unknown,
            Some(value) => Truth::from_bool(language(&value).is_some()),
        },
        Expr::LanguageMatches(property, wanted) => match candidate.property(property) {
            None => Truth::Unknown,
            Some(value) => match language(&value) {
                None => Truth::Unknown,
                Some(lang) => Truth::from_bool(language_matches(lang, wanted)),
            },
        },
        Expr::Like {
            property,
            pattern,
            caseless,
        } => match candidate.property(property).as_ref().and_then(simple_text) {
            None => Truth::Unknown,
            Some(text) => match like(&text, pattern, caseless.unwrap_or(false)) {
                Some(matched) => Truth::from_bool(matched),
                None => Truth::Unknown,
            },
        },
        Expr::Contains(phrase) => match candidate.contains(phrase) {
            Some(found) => Truth::from_bool(found),
            None => return Err(Unsupported(Name::dav("contains"))),
        },
        Expr::Unknown(name) => return Err(Unsupported(name.clone())),
    })
}

/// The text of a property with simple content, or `None` for mixed or
/// element content, which comparisons treat as UNKNOWN (§5.5.4).
fn simple_text(element: &Element) -> Option<String> {
    if element.elements().next().is_some() {
        return None;
    }
    Some(element.text())
}

/// The `xml:lang` of a property value.
fn language(element: &Element) -> Option<&str> {
    element
        .attribute(&Name::new(XML_NAMESPACE, "lang"))
        .filter(|lang| !lang.is_empty())
}

/// Whether `lang` is `wanted` or a sublanguage of it, without regard to
/// ASCII case (XPath 1.0 `lang()`, RFC 5323 §5.12.2).
fn language_matches(lang: &str, wanted: &str) -> bool {
    let (lang, wanted) = (lang.as_bytes(), wanted.as_bytes());
    lang.len() >= wanted.len()
        && lang[..wanted.len()].eq_ignore_ascii_case(wanted)
        && (lang.len() == wanted.len() || lang[wanted.len()] == b'-')
}

/// How the value of `property` compares with the text of a
/// `DAV:literal` (§5.10): as an unsigned integer for
/// `DAV:getcontentlength`, as a date for `DAV:creationdate` and
/// `DAV:getlastmodified`, as text otherwise. `None` when they cannot be
/// compared.
fn compare_literal(
    property: &Name,
    value: &Element,
    literal: &str,
    caseless: bool,
) -> Option<Ordering> {
    let text = simple_text(value)?;
    match kind(property) {
        Kind::Integer => Some(integer(&text)?.cmp(&integer(literal)?)),
        Kind::Date => Some(date(&text)?.cmp(&rfc3339(literal)?)),
        Kind::Text => Some(compare_text(&text, literal, caseless)),
    }
}

enum Kind {
    Integer,
    Date,
    Text,
}

fn kind(property: &Name) -> Kind {
    if property.is_dav("getcontentlength") {
        Kind::Integer
    } else if property.is_dav("creationdate") || property.is_dav("getlastmodified") {
        Kind::Date
    } else {
        Kind::Text
    }
}

fn integer(text: &str) -> Option<u64> {
    let text = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A date property value: RFC 3339 (`DAV:creationdate`) or an HTTP-date
/// (`DAV:getlastmodified`), in seconds since the epoch.
fn date(text: &str) -> Option<i64> {
    let text = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    rfc3339(text).or_else(|| HttpDate::parse(text.as_bytes()).ok().map(|d| d.unix_secs()))
}

/// Parses an RFC 3339 `date-time` (the form of `DAV:creationdate`, RFC
/// 4918 §15.1) into seconds since the epoch; fractions of a second are
/// ignored.
pub(super) fn rfc3339(text: &str) -> Option<i64> {
    let b = text
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
        .as_bytes();
    let num = |range: core::ops::Range<usize>| -> Option<i64> {
        let digits = b.get(range)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(
            digits
                .iter()
                .fold(0i64, |n, d| n * 10 + i64::from(d - b'0')),
        )
    };
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || day < 1 || day > crate::date::days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let offset = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if i + 6 == b.len() && b[i + 3] == b':' => {
            let (h, m) = (num(i + 1..i + 3)?, num(i + 4..i + 6)?);
            if h > 23 || m > 59 {
                return None;
            }
            let offset = h * 3600 + m * 60;
            if *sign == b'+' { offset } else { -offset }
        }
        _ => return None,
    };
    let days = crate::date::days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

fn compare_text(a: &str, b: &str, caseless: bool) -> Ordering {
    if caseless {
        a.chars()
            .flat_map(char::to_lowercase)
            .cmp(b.chars().flat_map(char::to_lowercase))
    } else {
        a.cmp(b)
    }
}

/// A `DAV:like` pattern element (§5.15.1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Token {
    One,
    Any,
    Char(char),
}

/// Whether `text` matches the `DAV:like` `pattern` (§5.15.1), or `None`
/// for a malformed pattern (a `\` not followed by `_`, `%` or `\`).
/// Matching takes time proportional to the product of the lengths at
/// most, whatever the pattern.
fn like(text: &str, pattern: &str, caseless: bool) -> Option<bool> {
    let fold = |c: char| -> char {
        if caseless {
            c.to_lowercase().next().unwrap_or(c)
        } else {
            c
        }
    };
    let mut tokens = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        tokens.push(match c {
            '_' => Token::One,
            '%' => Token::Any,
            '\\' => match chars.next()? {
                c @ ('_' | '%' | '\\') => Token::Char(c),
                _ => return None,
            },
            c => Token::Char(fold(c)),
        });
    }
    let text: Vec<char> = text.chars().map(fold).collect();
    // Greedy matching with backtracking to the last `%` only.
    let (mut t, mut p) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match tokens.get(p) {
            Some(Token::One) => {
                t += 1;
                p += 1;
            }
            Some(Token::Char(c)) if *c == text[t] => {
                t += 1;
                p += 1;
            }
            Some(Token::Any) => {
                star = Some((p, t));
                p += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return Some(false),
            },
        }
    }
    Some(tokens[p..].iter().all(|token| *token == Token::Any))
}

#[cfg(test)]
pub(super) fn like_for_tests(text: &str, pattern: &str, caseless: bool) -> Option<bool> {
    like(text, pattern, caseless)
}
