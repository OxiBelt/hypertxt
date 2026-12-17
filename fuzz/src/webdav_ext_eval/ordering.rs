//! The order of a collection (RFC 3648) under a program of operations,
//! against a model that keeps the members in a plain list.

use whitetext_core::webdav_ordering::{
    CUSTOM, OrderMember, OrderPatch, Ordering, Position, PositionError, UNORDERED,
};

use super::MAX_OPS;
use crate::input::Input;

/// The member segments: few, so that operations meet.
const SEGMENTS: [&str; 6] = ["a", "b", "c", "d", "e", "f"];

/// Ordering types, two of them unordered (the scheme compares without
/// regard to case).
const TYPES: [&str; 5] = [
    UNORDERED,
    CUSTOM,
    "dav:unordered",
    "http://example.com/order",
    "DAV:Custom",
];

fn segment(input: &mut Input<'_>) -> &'static str {
    input.pick(&SEGMENTS)
}

fn segments(input: &mut Input<'_>) -> Vec<&'static str> {
    (0..input.choose(SEGMENTS.len() + 2))
        .map(|_| segment(input))
        .collect()
}

fn position(input: &mut Input<'_>) -> Position {
    match input.choose(4) {
        0 => Position::First,
        1 => Position::Last,
        2 => Position::Before(segment(input).into()),
        _ => Position::After(segment(input).into()),
    }
}

/// The ordering and its model.
struct Model {
    ordering_type: String,
    members: Vec<String>,
}

/// `same_ordering_type`, written independently: absolute URIs whose
/// schemes differ only in case are the same.
fn same(a: &str, b: &str) -> bool {
    match (a.split_once(':'), b.split_once(':')) {
        (Some((sa, ra)), Some((sb, rb))) => sa.eq_ignore_ascii_case(sb) && ra == rb,
        _ => a == b,
    }
}

fn ordered(ordering_type: &str) -> bool {
    !same(ordering_type, UNORDERED)
}

type Errors = Vec<(Option<String>, PositionError)>;

impl Model {
    fn index(&self, segment: &str) -> Option<usize> {
        self.members.iter().position(|m| m == segment)
    }

    fn add(&mut self, segment: &str, position: Option<&Position>) -> Result<(), PositionError> {
        let Some(position) = position else {
            if self.index(segment).is_none() {
                self.members.push(segment.into());
            }
            return Ok(());
        };
        if !ordered(&self.ordering_type) {
            return Err(PositionError::CollectionMustBeOrdered);
        }
        let mut others = self.members.clone();
        others.retain(|m| m != segment);
        let find = |other: &str| (other != segment).then(|| others.iter().position(|m| m == other));
        let at = match position {
            Position::First => Some(0),
            Position::Last => Some(others.len()),
            Position::Before(o) => find(o).flatten(),
            Position::After(o) => find(o).flatten().map(|i| i + 1),
        }
        .ok_or(PositionError::SegmentMustIdentifyMember)?;
        others.insert(at, segment.into());
        self.members = others;
        Ok(())
    }

    fn sync(&mut self, actual: &[&str]) {
        self.members.retain(|m| actual.contains(&m.as_str()));
        for segment in actual {
            if self.index(segment).is_none() {
                self.members.push((*segment).into());
            }
        }
    }

    fn apply(&mut self, patch: &OrderPatch) -> Result<(), Errors> {
        let ordering_type = patch
            .ordering_type
            .clone()
            .unwrap_or_else(|| self.ordering_type.clone());
        if !ordered(&ordering_type) && !patch.members.is_empty() {
            return Err(vec![(None, PositionError::CollectionMustBeOrdered)]);
        }
        let mut order = self.members.clone();
        let mut errors = Vec::new();
        for member in &patch.members {
            let moved = &member.segment;
            if !order.contains(moved) {
                errors.push((Some(moved.clone()), PositionError::NotAMember));
                continue;
            }
            if let Position::Before(o) | Position::After(o) = &member.position
                && (o == moved || !order.contains(o))
            {
                let error = PositionError::SegmentMustIdentifyMember;
                errors.push((Some(moved.clone()), error));
                continue;
            }
            order.retain(|m| m != moved);
            let at = |o: &String| order.iter().position(|m| m == o).unwrap();
            let at = match &member.position {
                Position::First => 0,
                Position::Last => order.len(),
                Position::Before(o) => at(o),
                Position::After(o) => at(o) + 1,
            };
            order.insert(at, moved.clone());
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        if !same(&ordering_type, &self.ordering_type) && ordered(&ordering_type) {
            // The members the request positions come first (§7).
            let specified = |m: &String| {
                patch.members.iter().any(|member| {
                    member.segment == *m
                        || matches!(&member.position,
                            Position::Before(o) | Position::After(o) if o == m)
                })
            };
            let (mut first, rest): (Vec<String>, Vec<String>) =
                order.into_iter().partition(|m| specified(m));
            first.extend(rest);
            order = first;
        }
        self.members = order;
        if let Some(ordering_type) = &patch.ordering_type {
            self.ordering_type.clone_from(ordering_type);
        }
        Ok(())
    }
}

/// Runs a program on an ordering and its model.
pub(super) fn run(input: &mut Input<'_>) {
    let start = *input.pick(&TYPES);
    let mut ordering = Ordering::new(start);
    let mut model = Model {
        ordering_type: start.into(),
        members: Vec::new(),
    };
    let actual = segments(input);
    ordering.sync(&actual);
    model.sync(&actual);
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(5) {
            0 => {
                let segment = segment(input);
                let position = input.bool().then(|| position(input));
                let result = ordering.add(segment, position.as_ref());
                assert_eq!(result, model.add(segment, position.as_ref()));
            }
            1 => {
                let segment = segment(input);
                ordering.remove(segment);
                model.members.retain(|m| m != segment);
            }
            2 => {
                let actual = segments(input);
                ordering.sync(&actual);
                model.sync(&actual);
            }
            3 => {
                let patch = OrderPatch {
                    ordering_type: input.bool().then(|| (*input.pick(&TYPES)).into()),
                    members: (0..input.choose(5))
                        .map(|_| OrderMember {
                            segment: segment(input).into(),
                            position: position(input),
                        })
                        .collect(),
                };
                let before = ordering.clone();
                let result = ordering.apply(&patch);
                assert_eq!(result, model.apply(&patch), "{before:?} {patch:?}");
                if result.is_err() {
                    assert_eq!(ordering, before);
                }
            }
            _ => sort(&ordering, &segments(input)),
        }
        assert_eq!(ordering.members, model.members);
        assert_eq!(ordering.ordering_type, model.ordering_type);
        assert_eq!(ordering.is_ordered(), ordered(&model.ordering_type));
        for segment in SEGMENTS {
            assert_eq!(ordering.index(segment), model.index(segment));
        }
    }
}

/// `sort_by_order` puts members in the order and the rest after them, in
/// their relative order.
fn sort(ordering: &Ordering, items: &[&str]) {
    let mut sorted: Vec<(usize, &str)> = items.iter().copied().enumerate().collect();
    ordering.sort_by_order(&mut sorted, |item| item.1);
    let mut expected: Vec<(usize, &str)> = items.iter().copied().enumerate().collect();
    expected.sort_by_key(|item| ordering.index(item.1).unwrap_or(usize::MAX));
    assert_eq!(sorted, expected);
}
