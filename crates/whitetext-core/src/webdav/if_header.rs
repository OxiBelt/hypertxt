//! The `If` request header field (RFC 4918 §10.4).
//!
//! `If` makes a request conditional on the state tokens, such as lock
//! tokens, and entity tags of resources, and submits the state tokens it
//! names (§10.4.1). Its value is a sequence of lists in parentheses: the
//! header is true when any list is true, and a list is true when all its
//! conditions are. Untagged lists apply to the request target; tagged
//! lists apply to the resource named by the preceding `<...>` tag.
//!
//! A server that looks state up asynchronously first collects the state
//! of each resource that [`IfHeader::groups`] names, then evaluates the
//! field against what it collected.
//!
//! ```
//! use core::convert::Infallible;
//! use whitetext_core::webdav::{IfHeader, IfResolver, SimpleRef};
//!
//! let value =
//!     br#"(<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2> ["etag"]) (Not <DAV:no-lock>)"#;
//! let header = IfHeader::parse(value).unwrap();
//!
//! struct Unlocked;
//! impl IfResolver for Unlocked {
//!     type Error = Infallible;
//!     fn has_entity_tag(
//!         &mut self,
//!         _: Option<&SimpleRef>,
//!         tag: &[u8],
//!     ) -> Result<bool, Infallible> {
//!         Ok(tag == br#""etag""#)
//!     }
//!     fn has_state_token(
//!         &mut self,
//!         _: Option<&SimpleRef>,
//!         _: &str,
//!     ) -> Result<bool, Infallible> {
//!         Ok(false)
//!     }
//! }
//! // The first list is false, but `Not <DAV:no-lock>` is always true.
//! assert_eq!(header.evaluate(&mut Unlocked), Ok(true));
//! assert_eq!(header.state_tokens().count(), 2);
//! assert_eq!(header.to_string().as_bytes(), &value[..]);
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::header::{SimpleRef, parse_coded_url};
use super::value::InvalidValue;

/// A valid `If` field value (RFC 4918 §10.4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfHeader {
    groups: Vec<IfGroup>,
}

/// The lists of an `If` field that apply to one resource: the untagged
/// lists, or the lists after one resource tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfGroup {
    /// The resource tag, or `None` for the untagged lists, which apply to
    /// the request target.
    pub resource: Option<SimpleRef>,
    /// The lists, at least one, each of at least one condition: all
    /// conditions of a list must hold.
    pub lists: Vec<Vec<IfCondition>>,
}

/// One condition of an `If` list (RFC 4918 §10.4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfCondition {
    /// Whether the condition is negated with `Not`.
    pub negated: bool,
    /// The state the resource must have, or must not have if negated.
    pub state: IfState,
}

/// What a condition tests (RFC 4918 §10.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfState {
    /// A state token, such as a lock token: an absolute URI, given here
    /// without `<` and `>`.
    Token(String),
    /// An entity tag as written between `[` and `]`, with its quotes and
    /// any `W/` prefix. Its syntax is that of RFC 9110 §8.8.3, which
    /// allows no spaces or backslash escapes, rather than the quoted
    /// string of RFC 2616 that RFC 4918 refers to.
    EntityTag(Vec<u8>),
}

/// The state of the resources an `If` field names, which
/// [`IfHeader::evaluate`] asks for. `resource` is a group's resource tag,
/// or `None` for the request target. An error, such as a failed storage
/// lookup, stops the evaluation; a server answers it with 500 (Internal
/// Server Error) rather than 412.
///
/// A server resolves a tag that is a path against the request's scheme
/// and authority. A tag that names no resource of the server, or one that
/// is not mapped, names a resource without any state: both methods
/// return `false` (RFC 4918 §10.4.4).
pub trait IfResolver {
    /// The error of a lookup.
    type Error;

    /// Whether the resource's current entity tag matches `entity_tag`,
    /// with the strong or the weak comparison (RFC 9110 §8.8.3.2).
    /// `entity_tag` is the tag as written, such as `W/"x"`.
    fn has_entity_tag(
        &mut self,
        resource: Option<&SimpleRef>,
        entity_tag: &[u8],
    ) -> Result<bool, Self::Error>;

    /// Whether `token` is a state token of the resource. A lock token
    /// matches every resource in the scope of its lock.
    fn has_state_token(
        &mut self,
        resource: Option<&SimpleRef>,
        token: &str,
    ) -> Result<bool, Self::Error>;
}

impl IfHeader {
    /// Parses an `If` field value.
    ///
    /// A request carries at most one `If` field line (RFC 4918 §10.4.2):
    /// a server refuses a request with more than one, and with an `If`
    /// value this refuses, with 400 (Bad Request). Untagged and tagged
    /// lists cannot be mixed. `Not` is compared without regard to case.
    /// Only spaces and tabs separate the parts: a field whose line breaks
    /// (`obs-fold`) were not replaced by spaces is refused.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidValue> {
        let mut parser = Parser {
            input: value,
            pos: 0,
        };
        let mut groups: Vec<IfGroup> = Vec::new();
        parser.skip_ows();
        if parser.peek() == Some(b'(') {
            groups.push(IfGroup {
                resource: None,
                lists: Vec::new(),
            });
        }
        loop {
            parser.skip_ows();
            match (parser.peek(), groups.last_mut()) {
                (None, _) => break,
                // A tag, first or after the lists of the previous tag.
                (Some(b'<'), last) if last.as_ref().is_none_or(|g| g.resource.is_some()) => {
                    if last.is_some_and(|g| g.lists.is_empty()) {
                        return Err(InvalidValue);
                    }
                    let tag = parser.delimited(b'<', b'>')?;
                    groups.push(IfGroup {
                        resource: Some(SimpleRef::parse(&tag[1..tag.len() - 1])?),
                        lists: Vec::new(),
                    });
                }
                (Some(b'('), Some(group)) => group.lists.push(parser.list()?),
                _ => return Err(InvalidValue),
            }
        }
        if groups.is_empty() || groups.iter().any(|g| g.lists.is_empty()) {
            return Err(InvalidValue);
        }
        Ok(Self { groups })
    }

    /// Builds an `If` field from its groups: one untagged group, or one
    /// or more tagged groups, each with at least one list of at least one
    /// condition. State tokens must be absolute URIs and entity tags valid
    /// as in [`IfState::EntityTag`], without `obs-text`, which cannot be
    /// written as text.
    pub fn new(groups: Vec<IfGroup>) -> Result<Self, InvalidValue> {
        let header = Self { groups };
        // What reads back as the same value is valid.
        let text = alloc::format!("{header}");
        if Self::parse(text.as_bytes()).as_ref() != Ok(&header) {
            return Err(InvalidValue);
        }
        Ok(header)
    }

    /// The groups, in the order of the field: one untagged group, or one
    /// group for each resource tag.
    pub fn groups(&self) -> &[IfGroup] {
        &self.groups
    }

    /// Whether the lists are tagged with resources.
    pub fn is_tagged(&self) -> bool {
        self.groups[0].resource.is_some()
    }

    /// The state tokens the request submits (RFC 4918 §10.4.1), in order,
    /// with the resource tag of their list: every token in the field,
    /// whether negated or not, and whatever the field evaluates to.
    pub fn state_tokens(&self) -> impl Iterator<Item = (Option<&SimpleRef>, &str)> {
        self.groups.iter().flat_map(|group| {
            group
                .lists
                .iter()
                .flatten()
                .filter_map(move |c| match &c.state {
                    IfState::Token(token) => Some((group.resource.as_ref(), token.as_str())),
                    IfState::EntityTag(_) => None,
                })
        })
    }

    /// Whether the field is true (RFC 4918 §10.4.3): whether any list has
    /// all its conditions true. A server answers a false `If` with 412
    /// (Precondition Failed).
    ///
    /// Lists are evaluated in order, and a list stops at its first false
    /// condition, so `resolver` is not asked about every condition.
    pub fn evaluate<R: IfResolver + ?Sized>(&self, resolver: &mut R) -> Result<bool, R::Error> {
        for group in &self.groups {
            let resource = group.resource.as_ref();
            'lists: for list in &group.lists {
                for condition in list {
                    let holds = match &condition.state {
                        IfState::Token(token) => resolver.has_state_token(resource, token)?,
                        IfState::EntityTag(tag) => resolver.has_entity_tag(resource, tag)?,
                    };
                    if holds == condition.negated {
                        continue 'lists;
                    }
                }
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl fmt::Display for IfHeader {
    /// Writes the field value, with single spaces between its parts.
    /// Entity tags with `obs-text` are written lossily.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut space = |f: &mut fmt::Formatter<'_>| {
            let was_first = core::mem::replace(&mut first, false);
            if was_first { Ok(()) } else { f.write_str(" ") }
        };
        for group in &self.groups {
            if let Some(resource) = &group.resource {
                space(f)?;
                write!(f, "<{resource}>")?;
            }
            for list in &group.lists {
                space(f)?;
                f.write_str("(")?;
                for (i, condition) in list.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" ")?;
                    }
                    if condition.negated {
                        f.write_str("Not ")?;
                    }
                    match &condition.state {
                        IfState::Token(token) => write!(f, "<{token}>")?,
                        IfState::EntityTag(tag) => {
                            write!(f, "[{}]", String::from_utf8_lossy(tag))?;
                        }
                    }
                }
                f.write_str(")")?;
            }
        }
        Ok(())
    }
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    /// The bytes between `open`, at the current position, and the next
    /// `close`, both included in what is consumed.
    fn delimited(&mut self, open: u8, close: u8) -> Result<&'a [u8], InvalidValue> {
        let rest = &self.input[self.pos..];
        if rest.first() != Some(&open) {
            return Err(InvalidValue);
        }
        let end = rest.iter().position(|&b| b == close).ok_or(InvalidValue)?;
        self.pos += end + 1;
        Ok(&rest[..=end])
    }

    /// A `List`, from `(` to `)`.
    fn list(&mut self) -> Result<Vec<IfCondition>, InvalidValue> {
        self.pos += 1; // `(`
        let mut conditions = Vec::new();
        loop {
            self.skip_ows();
            match self.peek() {
                Some(b')') if !conditions.is_empty() => {
                    self.pos += 1;
                    return Ok(conditions);
                }
                Some(_) => conditions.push(self.condition()?),
                None => return Err(InvalidValue),
            }
        }
    }

    /// A `Condition`.
    fn condition(&mut self) -> Result<IfCondition, InvalidValue> {
        let rest = &self.input[self.pos..];
        let negated = rest
            .get(..3)
            .is_some_and(|word| word.eq_ignore_ascii_case(b"Not"));
        if negated {
            self.pos += 3;
            self.skip_ows();
        }
        let state = match self.peek() {
            Some(b'<') => {
                let coded_url = self.delimited(b'<', b'>')?;
                IfState::Token(parse_coded_url(coded_url)?)
            }
            Some(b'[') => {
                let tag = self.entity_tag()?;
                if self.peek() != Some(b']') {
                    return Err(InvalidValue);
                }
                self.pos += 1;
                IfState::EntityTag(tag.into())
            }
            _ => return Err(InvalidValue),
        };
        Ok(IfCondition { negated, state })
    }

    /// An `entity-tag` after `[` (RFC 9110 §8.8.3), without whitespace.
    fn entity_tag(&mut self) -> Result<&'a [u8], InvalidValue> {
        self.pos += 1; // `[`
        let start = self.pos;
        if self.input[self.pos..].starts_with(b"W/") {
            self.pos += 2;
        }
        if self.peek() != Some(b'"') {
            return Err(InvalidValue);
        }
        self.pos += 1;
        loop {
            match self.peek() {
                Some(b'"') => break,
                Some(b) if b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80 => {
                    self.pos += 1;
                }
                _ => return Err(InvalidValue),
            }
        }
        self.pos += 1;
        Ok(&self.input[start..self.pos])
    }
}

#[cfg(test)]
mod tests;
