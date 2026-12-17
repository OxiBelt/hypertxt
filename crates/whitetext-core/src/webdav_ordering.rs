//! Ordered collections (RFC 3648), without I/O.
//!
//! A collection can keep its members in an order that clients maintain:
//! its protected `DAV:ordering-type` property names the semantics of the
//! order (an absolute URI, [`CUSTOM`] when they are not advertised, or
//! [`UNORDERED`]). A client asks for an ordered collection with the
//! `Ordering-Type` field on `MKCOL` ([`parse_ordering_type`]), places a new
//! member with the `Position` field on `PUT`, `COPY`, `MOVE` or `MKCOL`
//! ([`Position`]), and reorders members or changes the ordering type with
//! `ORDERPATCH` ([`OrderPatch`]). `PROPFIND` lists the members of an
//! ordered collection in its order.
//!
//! [`Ordering`] is the order of one collection as a server keeps it: new
//! members go at the end unless positioned, removed members leave the
//! others in place, and an `ORDERPATCH` applies all its instructions in
//! document order or none (§7). Servers advertise the extension with the
//! [`ORDERED_COLLECTIONS`] compliance class (§10.1).

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use crate::uri::Reference;
use crate::webdav::body::{BodyError, expect, href, required, single, text_element, value_text};
use crate::webdav::xml::{Element, Limits, Name, Node};
use crate::webdav::{ComplianceClass, InvalidValue, is_segment};

mod ordering;

pub use ordering::{Ordering, PositionError};

/// `ordered-collections`, the compliance class of resources that support
/// ordering (RFC 3648 §10.1).
pub const ORDERED_COLLECTIONS: ComplianceClass =
    ComplianceClass::Token(Cow::Borrowed("ordered-collections"));
/// `DAV:ordering-type` (RFC 3648 §4.1.1), a protected property of
/// collections.
pub const ORDERING_TYPE: Name = Name::dav("ordering-type");
/// `DAV:custom`: the collection is ordered, with semantics not advertised.
pub const CUSTOM: &str = "DAV:custom";
/// `DAV:unordered`: the collection is not ordered.
pub const UNORDERED: &str = "DAV:unordered";

/// `DAV:ordered-collections-supported` (RFC 3648 §5.1).
pub const ORDERED_COLLECTIONS_SUPPORTED: Name = Name::dav("ordered-collections-supported");
/// `DAV:ordering-type-set`, a postcondition (RFC 3648 §5.1, §7).
pub const ORDERING_TYPE_SET: Name = Name::dav("ordering-type-set");
/// `DAV:collection-must-be-ordered` (RFC 3648 §6.1), typically with 409
/// (Conflict).
pub const COLLECTION_MUST_BE_ORDERED: Name = Name::dav("collection-must-be-ordered");
/// `DAV:segment-must-identify-member` (RFC 3648 §6.1).
pub const SEGMENT_MUST_IDENTIFY_MEMBER: Name = Name::dav("segment-must-identify-member");
/// `DAV:position-set`, a postcondition (RFC 3648 §6.1).
pub const POSITION_SET: Name = Name::dav("position-set");
/// `DAV:ordering-modified`, a postcondition (RFC 3648 §7).
pub const ORDERING_MODIFIED: Name = Name::dav("ordering-modified");

/// Whether an ordering type URI means an ordered collection: anything
/// but [`UNORDERED`], whose scheme compares without regard to case (RFC
/// 3986 §6.2.2.1), so `dav:unordered` is unordered too.
pub fn is_ordered(ordering_type: &str) -> bool {
    !same_ordering_type(ordering_type, UNORDERED)
}

/// Whether two ordering type URIs are the same: equal but for the case
/// of their schemes.
pub fn same_ordering_type(a: &str, b: &str) -> bool {
    match (a.split_once(':'), b.split_once(':')) {
        (Some((scheme_a, rest_a)), Some((scheme_b, rest_b))) => {
            scheme_a.eq_ignore_ascii_case(scheme_b) && rest_a == rest_b
        }
        _ => a == b,
    }
}

/// Parses an `Ordering-Type` field value (RFC 3648 §5.1): an absolute
/// URI, such as [`CUSTOM`] or [`UNORDERED`]. A `DAV:` scheme in another
/// case is written as `DAV:`, so the result compares equal to the
/// constants.
pub fn parse_ordering_type(value: &[u8]) -> Result<String, InvalidValue> {
    let value = value.trim_ascii();
    let uri = Reference::parse(value).map_err(|_| InvalidValue)?;
    if !uri.is_absolute() {
        return Err(InvalidValue);
    }
    // An absolute URI is ASCII.
    core::str::from_utf8(value)
        .map(normalize_dav_scheme)
        .map_err(|_| InvalidValue)
}

/// `uri`, with a `DAV:` scheme in any case written `DAV:`.
fn normalize_dav_scheme(uri: &str) -> String {
    match uri.split_once(':') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("DAV") => alloc::format!("DAV:{rest}"),
        _ => String::from(uri),
    }
}

/// `segment` with the hexadecimal digits of its percent-encodings in
/// uppercase, the normal form of RFC 3986 §6.2.2.1, so that segments
/// compare byte for byte. [`Position`] and [`OrderPatch`] segments are
/// read in this form; a server applies it to the segments it records in
/// an [`Ordering`], such as one taken from a request URI as sent.
pub fn normalize_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut hex = 0;
    for c in segment.chars() {
        if hex > 0 && c.is_ascii_hexdigit() {
            hex -= 1;
            out.push(c.to_ascii_uppercase());
            continue;
        }
        hex = 0;
        if c == '%' {
            hex = 2;
        }
        out.push(c);
    }
    out
}

/// The `DAV:ordering-type` property value for `uri`.
pub fn ordering_type_element(uri: &str) -> Element {
    Element::new(ORDERING_TYPE).with_child(href(uri))
}

/// Reads a `DAV:ordering-type` element: its URI, which must be absolute
/// (RFC 3648 §4.1.1), normalized as by [`parse_ordering_type`].
pub fn ordering_type(element: &Element) -> Result<String, BodyError> {
    expect(element, "ordering-type")?;
    let uri = value_text(required(element, "href")?);
    parse_ordering_type(uri.as_bytes()).map_err(|_| BodyError::Invalid("ordering-type"))
}

/// Where to put a collection member (RFC 3648 §6.1, §7): the `Position`
/// field and the `DAV:position` element. Segments are path segments of
/// the collection's members, percent-encoded as in their URIs. The
/// readers write the hexadecimal digits of percent-encodings in
/// uppercase (RFC 3986 §6.2.2.1), and [`Ordering`] compares segments
/// byte for byte, so a server keeps its members' segments in that form
/// too (as [`crate::uri::percent::encode`] writes them).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Position {
    /// At the beginning.
    First,
    /// At the end.
    Last,
    /// Just before the member with this segment.
    Before(String),
    /// Just after the member with this segment.
    After(String),
}

impl Position {
    /// Parses a `Position` field value: `first`, `last`, or `before` or
    /// `after`, whitespace and a segment (keywords without regard to
    /// case, as in the ABNF of RFC 2616 that RFC 3648 uses).
    pub fn parse(value: &[u8]) -> Result<Self, InvalidValue> {
        let value = value.trim_ascii();
        if value.eq_ignore_ascii_case(b"first") {
            return Ok(Self::First);
        }
        if value.eq_ignore_ascii_case(b"last") {
            return Ok(Self::Last);
        }
        let split = value
            .iter()
            .position(|&b| b == b' ' || b == b'\t')
            .ok_or(InvalidValue)?;
        let (keyword, segment) = value.split_at(split);
        let segment = core::str::from_utf8(segment.trim_ascii_start()).map_err(|_| InvalidValue)?;
        if !is_segment(segment) {
            return Err(InvalidValue);
        }
        let segment = normalize_segment(segment);
        if keyword.eq_ignore_ascii_case(b"before") {
            Ok(Self::Before(segment))
        } else if keyword.eq_ignore_ascii_case(b"after") {
            Ok(Self::After(segment))
        } else {
            Err(InvalidValue)
        }
    }

    /// The field value. The segment is written as it is: one that is not
    /// a path segment (see [`is_segment`]) makes a value that does not
    /// parse.
    pub fn to_value(&self) -> String {
        match self {
            Self::First => String::from("first"),
            Self::Last => String::from("last"),
            Self::Before(segment) => alloc::format!("before {segment}"),
            Self::After(segment) => alloc::format!("after {segment}"),
        }
    }

    /// Reads a `DAV:position` element: exactly one of `DAV:first`,
    /// `DAV:last`, `DAV:before` and `DAV:after`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "position")?;
        let mut found = None;
        for child in element.elements() {
            let position = match &child.name {
                n if n.is_dav("first") => Self::First,
                n if n.is_dav("last") => Self::Last,
                n if n.is_dav("before") => Self::Before(segment(child)?),
                n if n.is_dav("after") => Self::After(segment(child)?),
                _ => continue,
            };
            if found.replace(position).is_some() {
                return Err(BodyError::Invalid("position"));
            }
        }
        found.ok_or(BodyError::Invalid("position"))
    }

    /// The `DAV:position` element.
    pub fn to_element(&self) -> Element {
        let inner = match self {
            Self::First => Element::new(Name::dav("first")),
            Self::Last => Element::new(Name::dav("last")),
            Self::Before(s) => {
                Element::new(Name::dav("before")).with_child(text_element("segment", s.as_str()))
            }
            Self::After(s) => {
                Element::new(Name::dav("after")).with_child(text_element("segment", s.as_str()))
            }
        };
        Element::new(Name::dav("position")).with_child(inner)
    }
}

/// The `DAV:segment` of `element`, checked as a path segment.
fn segment(element: &Element) -> Result<String, BodyError> {
    let segment = value_text(required(element, "segment")?);
    if !is_segment(&segment) {
        return Err(BodyError::Invalid("segment"));
    }
    Ok(normalize_segment(&segment))
}

/// One `DAV:order-member` instruction of `ORDERPATCH`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrderMember {
    /// The member to move.
    pub segment: String,
    /// Where to.
    pub position: Position,
}

/// An `ORDERPATCH` request body (RFC 3648 §7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderPatch {
    /// The new ordering type, if it changes.
    pub ordering_type: Option<String>,
    /// The members to move, in the order to apply the moves.
    pub members: Vec<OrderMember>,
}

impl OrderPatch {
    /// Parses a `DAV:orderpatch` request body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&crate::webdav::body::parse_root(
            body,
            limits,
            "orderpatch",
        )?)
    }

    /// Reads a `DAV:orderpatch` element: an optional
    /// `DAV:ordering-type` and `DAV:order-member`s in document order.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "orderpatch")?;
        let ordering_type = single(element, "ordering-type")?
            .map(ordering_type)
            .transpose()?;
        let mut members = Vec::new();
        for member in element.elements().filter(|e| e.name.is_dav("order-member")) {
            members.push(OrderMember {
                segment: segment(member)?,
                position: Position::from_element(required(member, "position")?)?,
            });
        }
        Ok(Self {
            ordering_type,
            members,
        })
    }

    /// The `DAV:orderpatch` element.
    pub fn to_element(&self) -> Element {
        let mut root = Element::new(Name::dav("orderpatch"));
        if let Some(uri) = &self.ordering_type {
            root = root.with_child(ordering_type_element(uri));
        }
        for member in &self.members {
            let entry = Element::new(Name::dav("order-member"))
                .with_child(text_element("segment", member.segment.as_str()))
                .with_child(member.position.to_element());
            root.children.push(Node::Element(entry));
        }
        root
    }
}

#[cfg(test)]
mod tests;
