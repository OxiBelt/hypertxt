//! The expansion of recurrence sets over windows, for time ranges without
//! an end (RFC 4791 §9.9 allows them, as clients send them to synchronize
//! from a date on).
//!
//! A set whose master has a rule without `COUNT` and `UNTIL` has instances
//! without end: expanded up to the year 9999, it would exhaust any
//! budget. Such a set is expanded over consecutive windows instead, the
//! first a week from the start of the range (or the latest `DTSTART` of a
//! master after it), each next one ending four times as far from there
//! (up to the year 9999, then the end of the range), until the question
//! is answered: each window is expanded once, and a rule without `COUNT`
//! does not visit the periods before a window. Each window still reads
//! every override of the set, so a set with many overrides costs up to
//! about eleven times its overrides (one window per factor of four up to
//! the year 9999). The others, whose instances all come from values and
//! rules that end, are expanded once over the whole range. The answers
//! are those of a range ending in the year 9999, except for instances
//! that a time zone moves past the end of that year, which an open range
//! still sees.

use alloc::vec::Vec;
use core::ops::Range;

use super::work::{DAY, EvalError, SetExpansion, Time, Work};
use crate::icalendar::Component;

/// The first window over which a recurrence set is expanded for a time
/// range without an end: a week.
const FIRST_WINDOW: i64 = 7 * DAY;

/// The instant 9999-12-31T23:59:59Z, after which there are no instances.
const LAST_INSTANT: i64 = 253_402_300_799;

/// Which members of an expanded recurrence set (sibling indices, in
/// order) have an instance that passes a time range.
pub(super) struct SetMatch {
    pub(super) members: Vec<usize>,
    pub(super) passing: Vec<bool>,
    pub(super) truncated: bool,
}

/// The windows over which a recurrence set is expanded (see the
/// [module](self)): one, the whole range, unless the range has no end
/// and the set no end of instances.
pub(super) struct Windows {
    base: i64,
    current: Range<i64>,
    end: i64,
}

impl Windows {
    /// The whole of `range`, in one window.
    pub(super) fn whole(range: Range<i64>) -> Self {
        Self {
            base: range.start,
            end: range.end,
            current: range,
        }
    }

    /// The windows from `start` to `end`, the first ending a week after
    /// `base` (at or after `start`).
    pub(super) fn growing(start: i64, base: i64, end: i64) -> Self {
        let first = base.max(start).saturating_add(FIRST_WINDOW);
        let first = if first > LAST_INSTANT || first >= end {
            end
        } else {
            first
        };
        Self {
            base: base.max(start),
            current: start..first,
            end,
        }
    }

    /// The current window.
    pub(super) fn current(&self) -> Range<i64> {
        self.current.clone()
    }

    /// Whether the current window is the last.
    pub(super) fn last(&self) -> bool {
        self.current.end >= self.end
    }

    /// Moves to the next window, which starts where the current one ends
    /// and ends four times as far from the base.
    pub(super) fn advance(&mut self) {
        let to = self.current.end;
        let grown = self
            .base
            .saturating_add(to.saturating_sub(self.base).saturating_mul(4));
        let next = if grown > to && grown <= LAST_INSTANT && grown < self.end {
            grown
        } else {
            self.end
        };
        self.current = to..next;
    }
}

impl Work<'_> {
    /// The windows over which the set `set` of `siblings` is expanded for
    /// `range` (or the anchors of its alarms are looked for), `open` when
    /// the time range has no end (see the [module](self)).
    pub(super) fn windows(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        range: &Range<i64>,
        open: bool,
    ) -> Result<Windows, EvalError> {
        if !open || !self.unbounded(siblings, set)? {
            return Ok(Windows::whole(range.clone()));
        }
        let base = self.first_start(siblings, set, range.start)?;
        Ok(Windows::growing(range.start, base, range.end))
    }

    /// Which members of the recurrence set `set` have an instance that
    /// passes `range`, over the [windows](Self::windows) of the set,
    /// until every member has a passing instance or all its instances
    /// in the windows. An override that does not pass in the first
    /// window, unless with `RANGE=THISANDFUTURE`, has one instance: the
    /// overrides of that kind are then expanded alone, over the whole
    /// range, once, to tell whether they pass.
    pub(super) fn set_match(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        range: &Range<i64>,
    ) -> Result<SetMatch, EvalError> {
        let mut windows = self.windows(siblings, set, range, range.end == i64::MAX)?;
        let mut tests = Vec::new();
        let mut matched: Option<SetMatch> = None;
        // By position: whether an override found alone passes.
        let mut alone: Option<Vec<Option<bool>>> = None;
        loop {
            let window = windows.current();
            let expansion = self.expand_set(siblings, set, window.clone())?;
            if expansion.expansion.is_none() {
                // The times cannot be read: nothing passes.
                return Ok(SetMatch {
                    passing: alloc::vec![false; expansion.members.len()],
                    members: expansion.members,
                    truncated: false,
                });
            }
            let mut found = match matched.take() {
                Some(found) => found,
                None => {
                    tests = self.member_tests(siblings, &expansion)?;
                    SetMatch {
                        passing: alloc::vec![false; expansion.members.len()],
                        members: expansion.members.clone(),
                        truncated: false,
                    }
                }
            };
            let passing = expansion.passing(&tests, range);
            for (was, now) in found.passing.iter_mut().zip(passing) {
                *was = *was || now;
            }
            found.truncated = expansion.truncated();
            if windows.last() || found.truncated {
                return Ok(found);
            }
            let alone = match &mut alone {
                Some(alone) => alone,
                None => {
                    let fresh =
                        self.overrides_alone(siblings, &expansion, &found.passing, range)?;
                    alone.insert(fresh)
                }
            };
            // Open: a member without a passing instance that may have one
            // after the window.
            let mut open = false;
            for (at, (passes, by_itself)) in found.passing.iter_mut().zip(alone.iter()).enumerate()
            {
                *passes = *passes || *by_itself == Some(true);
                let reach = expansion.reach.get(at).copied().unwrap_or(i64::MAX);
                open = open || (!*passes && by_itself.is_none() && reach > window.end);
            }
            if !open {
                return Ok(found);
            }
            matched = Some(found);
            windows.advance();
        }
    }

    /// Whether the master of the set `set` of `siblings` has a rule
    /// without `COUNT` and `UNTIL`, whose instances have no end. Each
    /// rule is charged its bytes.
    fn unbounded(&mut self, siblings: &[Component], set: &[usize]) -> Result<bool, EvalError> {
        for component in set.iter().filter_map(|&i| siblings.get(i)) {
            if self.has(component, "RECURRENCE-ID")? {
                continue;
            }
            for rule in self.properties(component, "RRULE")? {
                self.charge(rule.value.len().saturating_add(1))?;
                let ends = rule.value.split(';').any(|part| {
                    let name = part.split('=').next().unwrap_or_default();
                    name.eq_ignore_ascii_case("COUNT") || name.eq_ignore_ascii_case("UNTIL")
                });
                if !ends {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// The base of the windows from `start`: the latest of `start` and
    /// the `DTSTART`s of the masters of `set`.
    fn first_start(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        start: i64,
    ) -> Result<i64, EvalError> {
        let mut base = start;
        for component in set.iter().filter_map(|&i| siblings.get(i)) {
            if !self.has(component, "RECURRENCE-ID")?
                && let Time::At(at) = self.time_of(component, "DTSTART")?
            {
                base = base.max(at);
            }
        }
        Ok(base)
    }

    /// Whether the overrides of `expansion` without `RANGE=THISANDFUTURE`
    /// that do not pass (`passing`) have an instance that passes `range`,
    /// found in one expansion of them alone over it, by position: `None`
    /// for the other members, and for all if their times cannot be read.
    fn overrides_alone(
        &mut self,
        siblings: &[Component],
        expansion: &SetExpansion,
        passing: &[bool],
        range: &Range<i64>,
    ) -> Result<Vec<Option<bool>>, EvalError> {
        let mut found = alloc::vec![None; expansion.members.len()];
        let mut overrides = Vec::new();
        for (&index, &passes) in expansion.members.iter().zip(passing) {
            let Some(component) = siblings.get(index) else {
                continue;
            };
            if let Some(id) = self.property(component, "RECURRENCE-ID")?
                && !passes
                && !self.parameter_is(id, "RANGE", "THISANDFUTURE")?
            {
                overrides.push(index);
            }
        }
        if overrides.is_empty() {
            return Ok(found);
        }
        let alone = self.expand_set(siblings, &overrides, range.clone())?;
        if alone.expansion.is_none() || alone.truncated() {
            return Ok(found);
        }
        let tests = self.member_tests(siblings, &alone)?;
        let alone_passing = alone.passing(&tests, range);
        self.charge(overrides.len())?;
        for &index in &overrides {
            // The members of both are in the order of the set.
            let passes = alone
                .members
                .binary_search(&index)
                .ok()
                .and_then(|at| alone_passing.get(at).copied());
            if let Ok(at) = expansion.members.binary_search(&index)
                && let Some(slot) = found.get_mut(at)
            {
                *slot = Some(passes.unwrap_or(false));
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
#[path = "window_tests.rs"]
mod tests;
