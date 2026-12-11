//! The `If` request header field (RFC 4918 §10.4).
//!
//! `If` makes a request conditional on the state tokens, such as lock
//! tokens, and entity tags of resources, and submits the state tokens it
//! names (§10.4.1). Its value is a sequence of lists in parentheses: the
//! header is true when any list is true, and a list is true when all its
//! conditions are. Untagged lists apply to the request target; tagged
//! lists apply to the resource named by the preceding `<...>` tag.
//!
//! ```
//! use hypertxt_core::webdav::{IfHeader, IfResolver, SimpleRef};
//!
//! let header = IfHeader::parse(
//!     br#"(<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2> ["etag"]) (Not <DAV:no-lock>)"#,
//! )
//! .unwrap();
//!
//! struct Unlocked;
//! impl IfResolver for Unlocked {
//!     fn has_entity_tag(&mut self, _: Option<&SimpleRef>, tag: &[u8]) -> bool {
//!         tag == br#""etag""#
//!     }
//!     fn has_state_token(&mut self, _: Option<&SimpleRef>, _: &str) -> bool {
//!         false
//!     }
//! }
//! // The first list is false, but `Not <DAV:no-lock>` is always true.
//! assert!(header.evaluate(&mut Unlocked));
//! assert_eq!(header.state_tokens().count(), 2);
//! ```

use alloc::string::String;
use alloc::vec::Vec;

use super::header::{SimpleRef, parse_coded_url};
use super::value::InvalidValue;

/// A parsed `If` field value (RFC 4918 §10.4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfHeader {
    lists: Vec<IfList>,
}

/// One `List` of an `If` field: conditions that must all hold for one
/// resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfList {
    /// The resource tag that applies to this list, or `None` for an
    /// untagged list, which applies to the request target.
    pub resource: Option<SimpleRef>,
    /// The conditions, at least one.
    pub conditions: Vec<IfCondition>,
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
/// [`IfHeader::evaluate`] asks for. `resource` is a list's resource tag,
/// or `None` for the request target.
///
/// A server resolves a tag that is a path against the request's scheme
/// and authority. A tag that names no resource of the server, or one that
/// is not mapped, names a resource without any state: both methods
/// return `false` (RFC 4918 §10.4.4).
pub trait IfResolver {
    /// Whether the resource's current entity tag matches `entity_tag`,
    /// with the strong or the weak comparison (RFC 9110 §8.8.3.2).
    /// `entity_tag` is the tag as written, such as `W/"x"`.
    fn has_entity_tag(&mut self, resource: Option<&SimpleRef>, entity_tag: &[u8]) -> bool;

    /// Whether `token` is a state token of the resource. A lock token
    /// matches every resource in the scope of its lock.
    fn has_state_token(&mut self, resource: Option<&SimpleRef>, token: &str) -> bool;
}

impl IfHeader {
    /// Parses an `If` field value.
    ///
    /// A request carries at most one `If` field line (RFC 4918 §10.4.2):
    /// a server refuses a request with more than one, and with an `If`
    /// value this refuses, with 400 (Bad Request). Untagged and tagged
    /// lists cannot be mixed. `Not` is compared without regard to case.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidValue> {
        let mut parser = Parser {
            input: value,
            pos: 0,
        };
        let mut lists = Vec::new();
        parser.skip_ows();
        let tagged = parser.peek() == Some(b'<');
        let mut resource = None;
        let mut needs_list = false;
        loop {
            parser.skip_ows();
            match parser.peek() {
                None => break,
                Some(b'<') if tagged && !needs_list => {
                    let tag = parser.delimited(b'<', b'>')?;
                    resource = Some(SimpleRef::parse(&tag[1..tag.len() - 1])?);
                    needs_list = true;
                }
                Some(b'(') => {
                    lists.push(IfList {
                        resource: resource.clone(),
                        conditions: parser.list()?,
                    });
                    needs_list = false;
                }
                _ => return Err(InvalidValue),
            }
        }
        if lists.is_empty() || needs_list {
            return Err(InvalidValue);
        }
        Ok(Self { lists })
    }

    /// The lists, in the order of the field.
    pub fn lists(&self) -> &[IfList] {
        &self.lists
    }

    /// Whether the lists are tagged with resources.
    pub fn is_tagged(&self) -> bool {
        self.lists[0].resource.is_some()
    }

    /// The state tokens the request submits (RFC 4918 §10.4.1), in order,
    /// with the resource tag of their list: every token in the field,
    /// whether negated or not, and whatever the field evaluates to.
    pub fn state_tokens(&self) -> impl Iterator<Item = (Option<&SimpleRef>, &str)> {
        self.lists.iter().flat_map(|list| {
            list.conditions.iter().filter_map(move |c| match &c.state {
                IfState::Token(token) => Some((list.resource.as_ref(), token.as_str())),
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
    pub fn evaluate<R: IfResolver + ?Sized>(&self, resolver: &mut R) -> bool {
        self.lists.iter().any(|list| {
            let resource = list.resource.as_ref();
            list.conditions.iter().all(|condition| {
                let holds = match &condition.state {
                    IfState::Token(token) => resolver.has_state_token(resource, token),
                    IfState::EntityTag(tag) => resolver.has_entity_tag(resource, tag),
                };
                holds != condition.negated
            })
        })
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
