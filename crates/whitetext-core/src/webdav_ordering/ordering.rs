//! The order of one collection, as a server keeps it.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{OrderPatch, Position, UNORDERED, is_ordered};

/// The ordering type and order of the members of one collection (RFC
/// 3648 §4): each internal member's segment appears once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ordering {
    /// The `DAV:ordering-type` URI.
    pub ordering_type: String,
    /// The members' segments, in order.
    pub members: Vec<String>,
}

/// Why a member could not be positioned (RFC 3648 §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PositionError {
    /// The collection is not ordered:
    /// [`COLLECTION_MUST_BE_ORDERED`](super::COLLECTION_MUST_BE_ORDERED),
    /// with 409 (Conflict).
    CollectionMustBeOrdered,
    /// The segment of `before` or `after` is not another member:
    /// [`SEGMENT_MUST_IDENTIFY_MEMBER`](super::SEGMENT_MUST_IDENTIFY_MEMBER),
    /// with 403 (Forbidden).
    SegmentMustIdentifyMember,
    /// The member to move is not in the collection (`ORDERPATCH` only),
    /// with 404 (Not Found).
    NotAMember,
}

impl fmt::Display for PositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CollectionMustBeOrdered => "the collection is not ordered",
            Self::SegmentMustIdentifyMember => "the segment does not identify another member",
            Self::NotAMember => "not a member of the collection",
        })
    }
}

impl core::error::Error for PositionError {}

impl Ordering {
    /// An unordered collection without members.
    pub fn unordered() -> Self {
        Self::new(UNORDERED)
    }

    /// A collection without members with the ordering type `uri`.
    pub fn new(uri: &str) -> Self {
        Self {
            ordering_type: String::from(uri),
            members: Vec::new(),
        }
    }

    /// Whether the collection is ordered.
    pub fn is_ordered(&self) -> bool {
        is_ordered(&self.ordering_type)
    }

    /// Records that `segment` was added to the collection or replaced
    /// (by `PUT`, `COPY`, `MOVE`, `MKCOL`), at `position` if the request
    /// had a `Position` field (RFC 3648 §6.1). Without one, a new member
    /// goes at the end and a replaced one keeps its place. Fails without
    /// a change when the position cannot be applied.
    pub fn add(&mut self, segment: &str, position: Option<&Position>) -> Result<(), PositionError> {
        let Some(position) = position else {
            if !self.members.iter().any(|m| m == segment) {
                self.members.push(String::from(segment));
            }
            return Ok(());
        };
        if !self.is_ordered() {
            return Err(PositionError::CollectionMustBeOrdered);
        }
        let index = self.target(segment, position)?;
        self.place(segment, index);
        Ok(())
    }

    /// Records that `segment` left the collection; the others keep their
    /// order.
    pub fn remove(&mut self, segment: &str) {
        self.members.retain(|m| m != segment);
    }

    /// Makes the members those of `actual`: members no longer there are
    /// removed, and new ones appended in the order of `actual`. For a
    /// server whose storage can change without it.
    pub fn sync<S: AsRef<str>>(&mut self, actual: &[S]) {
        self.members
            .retain(|m| actual.iter().any(|a| a.as_ref() == m.as_str()));
        for segment in actual {
            let segment = segment.as_ref();
            if !self.members.iter().any(|m| m == segment) {
                self.members.push(String::from(segment));
            }
        }
    }

    /// Applies an `ORDERPATCH` request (RFC 3648 §7): the ordering type,
    /// then the moves in document order, all or none. When the ordering
    /// type changes, the members the request moved come first, in the
    /// resulting order, and the others follow in their previous order.
    ///
    /// On failure the ordering is unchanged and the error lists each
    /// instruction that failed: `None` for the collection itself (a
    /// move in a collection that ends up unordered), or the segment of
    /// the member that could not be moved.
    pub fn apply(
        &mut self,
        patch: &OrderPatch,
    ) -> Result<(), Vec<(Option<String>, PositionError)>> {
        let mut next = self.clone();
        let mut errors = Vec::new();
        let type_changed = patch
            .ordering_type
            .as_ref()
            .is_some_and(|t| *t != self.ordering_type);
        if let Some(uri) = &patch.ordering_type {
            next.ordering_type.clone_from(uri);
        }
        if !next.is_ordered() && !patch.members.is_empty() {
            errors.push((None, PositionError::CollectionMustBeOrdered));
            return Err(errors);
        }
        for member in &patch.members {
            if !next.members.contains(&member.segment) {
                errors.push((Some(member.segment.clone()), PositionError::NotAMember));
                continue;
            }
            match next.target(&member.segment, &member.position) {
                Ok(index) => next.place(&member.segment, index),
                Err(error) => errors.push((Some(member.segment.clone()), error)),
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        if type_changed && next.is_ordered() {
            let moved = |m: &String| patch.members.iter().any(|o| o.segment == *m);
            let (mut first, rest): (Vec<String>, Vec<String>) =
                next.members.into_iter().partition(moved);
            first.extend(rest);
            next.members = first;
        }
        *self = next;
        Ok(())
    }

    /// The index of `segment` in the order, if it is a member.
    pub fn index(&self, segment: &str) -> Option<usize> {
        self.members.iter().position(|m| m == segment)
    }

    /// Sorts `items`, such as the responses of a `PROPFIND` listing, in
    /// the order of the collection by the segment `key` returns. Items
    /// whose segment is not a member keep their relative order after the
    /// members.
    pub fn sort_by_order<T>(&self, items: &mut [T], key: impl Fn(&T) -> &str) {
        items.sort_by_key(|item| self.index(key(item)).unwrap_or(usize::MAX));
    }

    /// Where `segment` goes for `position`, counted in the order without
    /// `segment`.
    fn target(&self, segment: &str, position: &Position) -> Result<usize, PositionError> {
        let others = || self.members.iter().filter(|m| *m != segment);
        let find = |other: &str| {
            if other == segment {
                return None;
            }
            others().position(|m| m == other)
        };
        match position {
            Position::First => Ok(0),
            Position::Last => Ok(others().count()),
            Position::Before(other) => find(other).ok_or(PositionError::SegmentMustIdentifyMember),
            Position::After(other) => find(other)
                .map(|i| i + 1)
                .ok_or(PositionError::SegmentMustIdentifyMember),
        }
    }

    /// Moves or inserts `segment` at `index` of the order without it.
    fn place(&mut self, segment: &str, index: usize) {
        self.remove(segment);
        let index = index.min(self.members.len());
        self.members.insert(index, String::from(segment));
    }
}
