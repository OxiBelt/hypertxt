//! The order of one collection, as a server keeps it.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{OrderPatch, Position, UNORDERED, is_ordered, same_ordering_type};

/// The ordering type and order of the members of one collection (RFC
/// 3648 §4): each internal member's segment appears once. Segments compare
/// byte for byte, so keep them in the form of
/// [`normalize_segment`](super::normalize_segment). With a segment listed
/// twice the order is malformed, and what the methods do with it is
/// unspecified (they never panic).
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
        let wanted: BTreeSet<&str> = actual.iter().map(AsRef::as_ref).collect();
        self.members.retain(|m| wanted.contains(m.as_str()));
        let mut seen: BTreeSet<&str> = self.members.iter().map(String::as_str).collect();
        let added: Vec<String> = actual
            .iter()
            .map(AsRef::as_ref)
            .filter(|segment| seen.insert(segment))
            .map(String::from)
            .collect();
        self.members.extend(added);
    }

    /// Applies an `ORDERPATCH` request (RFC 3648 §7): the ordering type,
    /// then the moves in document order, all or none. When the ordering
    /// type changes, the members whose position the request specified
    /// come first, in the resulting order, and the others follow in their
    /// previous order (§7). A member counts as specified when the request
    /// moves it or places another member before or after it, so a
    /// relative move keeps its meaning.
    ///
    /// On failure the ordering is unchanged and the error lists each
    /// instruction that failed: `None` for the collection itself (a
    /// move in a collection that ends up unordered), or the segment of
    /// the member that could not be moved.
    ///
    /// The work grows as `(n + m) log n` for `n` members and `m` moves.
    pub fn apply(
        &mut self,
        patch: &OrderPatch,
    ) -> Result<(), Vec<(Option<String>, PositionError)>> {
        let ordering_type = patch.ordering_type.as_ref().unwrap_or(&self.ordering_type);
        let type_changed = !same_ordering_type(ordering_type, &self.ordering_type);
        if !is_ordered(ordering_type) && !patch.members.is_empty() {
            return Err(alloc::vec![(None, PositionError::CollectionMustBeOrdered)]);
        }
        let mut chain = Chain::new(&self.members);
        let mut errors = Vec::new();
        for member in &patch.members {
            let Some(&moved) = chain.index.get(member.segment.as_str()) else {
                errors.push((Some(member.segment.clone()), PositionError::NotAMember));
                continue;
            };
            let anchor = match &member.position {
                Position::Before(other) | Position::After(other) => {
                    match chain.index.get(other.as_str()).copied() {
                        Some(anchor) if anchor != moved => Some(anchor),
                        _ => {
                            errors.push((
                                Some(member.segment.clone()),
                                PositionError::SegmentMustIdentifyMember,
                            ));
                            continue;
                        }
                    }
                }
                Position::First | Position::Last => None,
            };
            chain.unlink(moved);
            let before = match (&member.position, anchor) {
                (Position::First, _) => chain.head,
                (Position::Before(_), Some(anchor)) => Some(anchor),
                (Position::After(_), Some(anchor)) => chain.next[anchor],
                _ => None,
            };
            chain.insert_before(moved, before);
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut order: Vec<usize> = chain.iter().collect();
        if type_changed && is_ordered(ordering_type) {
            let mut specified = BTreeSet::new();
            for member in &patch.members {
                specified.insert(member.segment.as_str());
                if let Position::Before(other) | Position::After(other) = &member.position {
                    specified.insert(other.as_str());
                }
            }
            let (mut first, rest): (Vec<usize>, Vec<usize>) = order
                .into_iter()
                .partition(|&i| specified.contains(self.members[i].as_str()));
            first.extend(rest);
            order = first;
        }
        let mut members: Vec<Option<String>> = self.members.drain(..).map(Some).collect();
        self.members = order
            .into_iter()
            .filter_map(|i| members[i].take())
            .collect();
        if let Some(uri) = &patch.ordering_type {
            self.ordering_type.clone_from(uri);
        }
        Ok(())
    }

    /// The index of `segment` in the order, if it is a member. This scans
    /// the members; [`sort_by_order`](Self::sort_by_order) sorts without
    /// a scan per item.
    pub fn index(&self, segment: &str) -> Option<usize> {
        self.members.iter().position(|m| m == segment)
    }

    /// Sorts `items`, such as the responses of a `PROPFIND` listing, in
    /// the order of the collection by the segment `key` returns. Items
    /// whose segment is not a member keep their relative order after the
    /// members: when sorting a whole `Depth: 1` listing, the collection's
    /// own response goes last, which RFC 3648 §8 allows (it orders
    /// members only). The work grows as `k log k + n log n` for `k` items
    /// and `n` members.
    pub fn sort_by_order<T>(&self, items: &mut [T], key: impl Fn(&T) -> &str) {
        let mut index = BTreeMap::new();
        for (i, member) in self.members.iter().enumerate() {
            index.entry(member.as_str()).or_insert(i);
        }
        items.sort_by_cached_key(|item| index.get(key(item)).copied().unwrap_or(usize::MAX));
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

/// The members as a doubly linked list over their indices, so that a
/// move costs `log n` (the lookup) instead of `n`.
struct Chain<'a> {
    /// Each segment's index; the first one counts if a segment repeats.
    index: BTreeMap<&'a str, usize>,
    prev: Vec<Option<usize>>,
    next: Vec<Option<usize>>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<'a> Chain<'a> {
    fn new(members: &'a [String]) -> Self {
        let len = members.len();
        let mut index = BTreeMap::new();
        for (i, member) in members.iter().enumerate() {
            index.entry(member.as_str()).or_insert(i);
        }
        Self {
            index,
            prev: (0..len).map(|i| i.checked_sub(1)).collect(),
            next: (0..len).map(|i| Some(i + 1).filter(|&n| n < len)).collect(),
            head: (len > 0).then_some(0),
            tail: len.checked_sub(1),
        }
    }

    fn unlink(&mut self, i: usize) {
        let (prev, next) = (self.prev[i], self.next[i]);
        match prev {
            Some(p) => self.next[p] = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.prev[n] = prev,
            None => self.tail = prev,
        }
        self.prev[i] = None;
        self.next[i] = None;
    }

    /// Links the unlinked `i` before `before`, or at the end for `None`.
    fn insert_before(&mut self, i: usize, before: Option<usize>) {
        let prev = match before {
            Some(b) => self.prev[b],
            None => self.tail,
        };
        self.prev[i] = prev;
        self.next[i] = before;
        match prev {
            Some(p) => self.next[p] = Some(i),
            None => self.head = Some(i),
        }
        match before {
            Some(b) => self.prev[b] = Some(i),
            None => self.tail = Some(i),
        }
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        core::iter::successors(self.head, |&i| self.next[i])
    }
}
