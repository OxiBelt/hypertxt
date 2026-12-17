//! The evaluation of a `CALDAV:filter` against a calendar object (RFC 4791
//! §7.8, §9.7, §9.9); [`Filter::matches`] describes it.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::ops::Range;

use super::filter::{
    CompCondition, CompFilter, Filter, ParamCondition, ParamFilter, PropCondition, PropFilter,
    PropTest,
};
use super::matching::{Collation, TextMatch};
use super::property::SupportedCollationSet;
use super::work::{DAY, EvalBudget, EvalError, SetExpansion, Time, Work, property_bytes};
use crate::icalendar::{
    Component, Date, DateOrDateTime, DateTime, LocalDateTime, Period, Property, Timezones, Zone,
    unescape_text,
};

impl Filter {
    /// The first collation of the filter's text matches that a server must
    /// refuse with the
    /// [`SUPPORTED_COLLATION`](super::condition::SUPPORTED_COLLATION)
    /// precondition (RFC 4791 §7.5, §7.8): one that `supported` (the server's
    /// `CALDAV:supported-collation-set`) does not list, or one that
    /// [`matches`](Self::matches) cannot evaluate (other than `i;ascii-casemap`
    /// and `i;octet`).
    pub fn unsupported_collation(&self, supported: &SupportedCollationSet) -> Option<&Collation> {
        self.text_matches()
            .into_iter()
            .map(|t| &t.collation)
            .find(|c| matches!(c, Collation::Other(_)) || !supported.supports(c))
    }

    /// Whether the calendar object `calendar` matches the filter, its
    /// times read with `zones`, within `budget`, which the work done is
    /// taken from.
    ///
    /// A component filter looks at the components of its name in its scope
    /// (the calendar object at the top level, the subcomponents of the
    /// component that the enclosing filter tested otherwise). It matches when
    /// one of them passes the time range, if any, and all the property and
    /// subcomponent filters (§9.7.1); a property filter matches when one of
    /// the properties of its name passes the test and all the parameter
    /// filters; a parameter filter when one of the parameters of its name
    /// passes its text match. `is-not-defined` matches when there is none.
    ///
    /// Time ranges follow the tables of RFC 4791 §9.9:
    ///
    /// - `VEVENT`, `VTODO` and `VJOURNAL` components are tested instance by
    ///   instance: the components of the scope with the same name and `UID`
    ///   form one recurrence set (a master and its overrides), expanded with
    ///   [`expand_instances`](crate::icalendar::expand_instances), and a
    ///   component passes when one of the instances that it describes passes
    ///   the test of its type (an override describes its own instance and,
    ///   with `RANGE=THISANDFUTURE`, the later ones it moves). A `VTODO`
    ///   without `DTSTART` and `DUE` is tested on `COMPLETED` and `CREATED`;
    ///   a `VJOURNAL` without `DTSTART` never passes.
    /// - A `VFREEBUSY` is tested on `DTSTART` and `DTEND`, or else on the
    ///   periods of its `FREEBUSY` properties.
    /// - A `VALARM` is tested on its trigger times, repetitions (`REPEAT` and
    ///   `DURATION`) included, for every instance of the component that holds
    ///   it: an absolute trigger once, a relative one from the start (or with
    ///   `RELATED=END` the end) of each instance. Days of a trigger duration
    ///   count 24 hours.
    /// - Other components never pass a time range: §9.9 does not define it.
    /// - A property passes when one of its values, a date, date-time or
    ///   period, overlaps the range. The values are those written in the
    ///   component, not those of each instance; for `DTEND` of a `VEVENT`
    ///   and `DUE` of a `VTODO` that have none, the effective one (`DTSTART`
    ///   plus `DURATION`) is tested, as the note of §9.9 says.
    ///
    /// Floating times and dates are read in the floating zone of `zones` (the
    /// `CALDAV:timezone` of the request, or else the `CALDAV:calendar-timezone`
    /// of the collection; in UTC without one), and `TZID`s in its zones, which
    /// should hold the `VTIMEZONE`s of the calendar object
    /// ([`Timezones::from_calendar`](crate::icalendar::Timezones::from_calendar)).
    /// A component or property whose times cannot be read (an invalid value, an
    /// unknown `TZID`, two masters) does not pass a time range.
    ///
    /// Text matches are substring matches (§9.7.5) of the text as the request
    /// gives it: it is not trimmed, so whitespace around it counts, and an
    /// empty text is found in every value. Values of type `TEXT` (properties
    /// that RFC 5545 types otherwise, and those with a `VALUE` other than
    /// `TEXT`, are matched as written) are unescaped first, and those of
    /// `CATEGORIES` and `RESOURCES` split into their items. A property or
    /// parameter with several values matches when one of them holds the
    /// text, and a negated match when none does; either way the property or
    /// parameter must exist. `i;ascii-casemap` folds ASCII letters, `i;octet`
    /// compares octets (RFC 4790 §9.2, §9.3); another collation fails with
    /// [`EvalError::UnsupportedCollation`], which a server avoids by checking
    /// [`Filter::unsupported_collation`] first.
    ///
    /// The work is bounded by an [`EvalBudget`] of steps and instances (its
    /// documentation lists the charges): each filter, component, property,
    /// parameter and value examined costs a step, the names compared and the
    /// values read or matched their bytes, the grouping of recurrence sets
    /// (for time ranges only) the bytes compared of their `UID`s, and
    /// expansions their own steps and the instances they return. A list is
    /// split as it is matched, and a recurrence set is expanded and its
    /// instances read once for all its components, and once for the alarms
    /// of all its components (over the union of their windows when they
    /// meet). For a time range without an end, as clients send to
    /// synchronize from a date on, a recurrence set is expanded over
    /// windows that grow from the start of the range (or the `DTSTART` of
    /// its master, if later) until each of its components has a passing
    /// instance, rather than up to the year 9999: a rule without an end
    /// costs the instances up to its first ones in the range. When the
    /// budget runs out, the evaluation fails with [`EvalError::Exhausted`]
    /// rather than answer from part of the data. One budget bounds a
    /// whole report (see [`EvalBudget`]).
    pub fn matches(
        &self,
        calendar: &Component,
        zones: &Timezones,
        budget: &mut EvalBudget,
    ) -> Result<bool, EvalError> {
        let mut work = Work::new(zones, budget);
        let result = work.filter(self, calendar);
        work.finish(budget);
        result
    }
}

impl Work<'_> {
    fn filter(&mut self, filter: &Filter, calendar: &Component) -> Result<bool, EvalError> {
        for text_match in filter.text_matches() {
            self.charge(1)?;
            if let Collation::Other(_) = text_match.collation {
                return Err(EvalError::UnsupportedCollation(
                    text_match.collation.clone(),
                ));
            }
        }
        self.comp(&filter.component, core::slice::from_ref(calendar), None, 1)
    }

    /// Whether the components of `siblings` (the subcomponents of
    /// `parent`, if any) match `filter`, `depth` levels deep.
    fn comp(
        &mut self,
        filter: &CompFilter,
        siblings: &[Component],
        parent: Option<&Parent<'_>>,
        depth: usize,
    ) -> Result<bool, EvalError> {
        if depth > Filter::MAX_DEPTH {
            return Err(EvalError::TooDeep);
        }
        self.charge(1)?;
        let mut candidates = Vec::new();
        for (index, component) in siblings.iter().enumerate() {
            if self.same_name(&component.name, &filter.name)? {
                candidates.push(index);
            }
        }
        let (time_range, prop_filters, comp_filters) = match &filter.condition {
            CompCondition::IsNotDefined => return Ok(candidates.is_empty()),
            CompCondition::Defined {
                time_range,
                prop_filters,
                comp_filters,
            } => (time_range, prop_filters, comp_filters),
        };
        // The recurrence sets are needed for the time ranges, this one or
        // those of the alarms below.
        let (sets, set_of) = if time_range.is_some() || comp_filters.iter().any(has_time_range) {
            self.recurrence_sets(siblings, &candidates)?
        } else {
            (Vec::new(), Vec::new())
        };
        let mut matched: Vec<Option<SetMatch>> = sets.iter().map(|_| None).collect();
        let alarms: Vec<RefCell<Option<Expanded>>> =
            sets.iter().map(|_| RefCell::new(None)).collect();
        let no_alarms = RefCell::new(None);
        for (at, &index) in candidates.iter().enumerate() {
            let Some(component) = siblings.get(index) else {
                continue;
            };
            let set = set_of.get(at).copied();
            let members = set.and_then(|s| sets.get(s)).map_or(&[][..], Vec::as_slice);
            if let Some(range) = time_range {
                let range = range.to_range();
                let mut none = None;
                let cached = set.and_then(|s| matched.get_mut(s)).unwrap_or(&mut none);
                if !self.in_range(siblings, members, index, parent, &range, cached)? {
                    continue;
                }
            }
            if !self.all_props(prop_filters, component)? {
                continue;
            }
            let holder = Parent {
                siblings,
                set: members,
                index,
                expanded: set.and_then(|s| alarms.get(s)).unwrap_or(&no_alarms),
            };
            let mut all = true;
            for sub in comp_filters {
                if !self.comp(sub, &component.components, Some(&holder), depth + 1)? {
                    all = false;
                    break;
                }
            }
            if all {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn all_props(
        &mut self,
        filters: &[PropFilter],
        component: &Component,
    ) -> Result<bool, EvalError> {
        for filter in filters {
            if !self.prop(filter, component)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the component at `index` of `siblings`, of the recurrence
    /// set `set`, overlaps `range` (RFC 4791 §9.9). `cached` keeps, for
    /// the other components of the set, which members of the set have an
    /// instance that passes, found in one pass over the instances.
    fn in_range(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        index: usize,
        parent: Option<&Parent<'_>>,
        range: &Range<i64>,
        cached: &mut Option<SetMatch>,
    ) -> Result<bool, EvalError> {
        let Some(component) = siblings.get(index) else {
            return Ok(false);
        };
        match component.name.as_str() {
            "VEVENT" | "VTODO" | "VJOURNAL" => {
                if self.is_undated_todo(component)? {
                    return self.undated_todo(component, range);
                }
                if !self.has_instances(component)? {
                    return Ok(false);
                }
                let found = match cached {
                    Some(found) => found,
                    None => cached.insert(self.set_match(siblings, set, range)?),
                };
                let passes = found
                    .members
                    .binary_search(&index)
                    .ok()
                    .and_then(|at| found.passing.get(at))
                    .is_some_and(|&p| p);
                if !passes && found.truncated {
                    return Err(EvalError::Exhausted);
                }
                Ok(passes)
            }
            "VFREEBUSY" => self.freebusy_in_range(component, range),
            "VALARM" => self.alarm_in_range(component, parent, range),
            _ => Ok(false),
        }
    }

    /// Which members of the recurrence set `set` have an instance that
    /// passes `range`.
    ///
    /// A range without an end is not expanded whole, as a rule without an
    /// end would exhaust any budget: the set is expanded over windows,
    /// the first a week from the start of the range or the latest
    /// `DTSTART` of a master after it, each four times as long as the one
    /// before (up to the year 9999, then the whole range), until every
    /// member has a passing instance. An override that does not pass in
    /// the first window, unless with `RANGE=THISANDFUTURE`, has one
    /// instance: the overrides of that kind are then expanded alone, over
    /// the whole range, once, to tell whether they pass.
    fn set_match(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        range: &Range<i64>,
    ) -> Result<SetMatch, EvalError> {
        let base = if range.end == i64::MAX {
            Some(self.first_start(siblings, set, range)?)
        } else {
            None
        };
        let mut end = base.map_or(range.end, |base| base.saturating_add(FIRST_WINDOW));
        // By position: whether an override found alone passes.
        let mut alone: Option<Vec<Option<bool>>> = None;
        loop {
            if end > LAST_INSTANT {
                end = range.end;
            }
            let expansion = self.expand_set(siblings, set, range.start..end)?;
            let tests = self.member_tests(siblings, &expansion)?;
            let mut passing = expansion.passing(&tests, range);
            let last = end == range.end || expansion.expansion.is_none() || expansion.truncated();
            let alone = match &mut alone {
                Some(alone) => alone,
                None if last => &mut Vec::new(),
                None => alone.insert(self.overrides_alone(siblings, &expansion, &passing, range)?),
            };
            for (passes, found) in passing.iter_mut().zip(alone.iter()) {
                *passes = *passes || *found == Some(true);
            }
            let open = passing
                .iter()
                .zip(alone.iter())
                .any(|(&passes, found)| !passes && found.is_none());
            if last || !open {
                return Ok(SetMatch {
                    passing,
                    truncated: expansion.truncated(),
                    members: expansion.members,
                });
            }
            // Four times as long: the window grows, so that the loop ends.
            let base = base.unwrap_or(range.start);
            let grown = base.saturating_add(end.saturating_sub(base).saturating_mul(4));
            end = if grown > end { grown } else { range.end };
        }
    }

    /// The start of the first window of [`set_match`](Self::set_match):
    /// the latest of the start of `range` and the `DTSTART`s of the
    /// masters of `set`.
    fn first_start(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        range: &Range<i64>,
    ) -> Result<i64, EvalError> {
        let mut start = range.start;
        for component in set.iter().filter_map(|&i| siblings.get(i)) {
            if !self.has(component, "RECURRENCE-ID")?
                && let Time::At(at) = self.time_of(component, "DTSTART")?
            {
                start = start.max(at);
            }
        }
        Ok(start)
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

    /// The rows of the `VTODO` table of §9.9 without `DTSTART` and `DUE`.
    pub(super) fn undated_todo(
        &mut self,
        todo: &Component,
        range: &Range<i64>,
    ) -> Result<bool, EvalError> {
        let (s, e) = (range.start, range.end);
        Ok(
            match (
                self.time_of(todo, "COMPLETED")?,
                self.time_of(todo, "CREATED")?,
            ) {
                (Time::Invalid, _) | (_, Time::Invalid) => false,
                (Time::At(done), Time::At(created)) => {
                    (s <= created || s <= done) && (e >= created || e >= done)
                }
                (Time::At(done), Time::Absent) => s <= done && e >= done,
                (Time::Absent, Time::At(created)) => e > created,
                (Time::Absent, Time::Absent) => true,
            },
        )
    }

    /// The `VFREEBUSY` table of §9.9.
    fn freebusy_in_range(
        &mut self,
        freebusy: &Component,
        range: &Range<i64>,
    ) -> Result<bool, EvalError> {
        let start = self.time_of(freebusy, "DTSTART")?;
        let end = self.time_of(freebusy, "DTEND")?;
        match (start, end) {
            (Time::At(start), Time::At(end)) => return Ok(range.start <= end && range.end > start),
            (Time::Absent, _) | (_, Time::Absent) => {}
            _ => return Ok(false),
        }
        for property in self.properties(freebusy, "FREEBUSY")? {
            for (start, end) in self.periods(property)? {
                if range.start < end && range.end > start {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether a trigger of `alarm` (§9.9, RFC 5545 §3.8.6.3) falls in
    /// `range`, for an instance of the component that holds it.
    fn alarm_in_range(
        &mut self,
        alarm: &Component,
        parent: Option<&Parent<'_>>,
        range: &Range<i64>,
    ) -> Result<bool, EvalError> {
        let Some(trigger) = self.property(alarm, "TRIGGER")? else {
            return Ok(false);
        };
        self.charge(property_bytes(trigger))?;
        let repeat = match (
            self.property(alarm, "REPEAT")?,
            self.property(alarm, "DURATION")?,
        ) {
            (Some(repeat), Some(every)) => match (repeat.value.parse::<u32>(), every.duration()) {
                (Ok(count), Ok(every)) if !every.negative && every.as_seconds() > 0 => Repeat {
                    count,
                    every: every.as_seconds(),
                },
                _ => Repeat::ONCE,
            },
            _ => Repeat::ONCE,
        };
        let absolute = self.parameter_is(trigger, "VALUE", "DATE-TIME")?;
        if absolute {
            let Ok(value) = trigger.date_or_date_time() else {
                return Ok(false);
            };
            return Ok(self
                .instant(&value)?
                .is_some_and(|t| repeat.fires(t, range)));
        }
        let Ok(offset) = trigger.duration() else {
            return Ok(false);
        };
        let offset = offset.as_seconds();
        let from_end = self.parameter_is(trigger, "RELATED", "END")?;
        let Some(parent) = parent else {
            return Ok(false);
        };
        let Some(holder) = parent.siblings.get(parent.index) else {
            return Ok(false);
        };
        if !matches!(holder.name.as_str(), "VEVENT" | "VTODO") || !self.has_instances(holder)? {
            return Ok(false);
        }
        // The anchors (instance starts or ends) whose triggers can fall in
        // the range.
        let span = i128::from(repeat.count) * i128::from(repeat.every);
        let low = i128::from(range.start) - i128::from(offset) - span;
        let high = i128::from(range.end) - i128::from(offset);
        let window = clamp(low)..clamp(high);
        // The expansion of the set is shared with the other alarms of its
        // components: reused when it covers the window, else made over
        // the union of the two windows when they meet.
        let Ok(mut expanded) = parent.expanded.try_borrow_mut() else {
            return Err(EvalError::Exhausted);
        };
        let window = match expanded.as_ref() {
            Some(e) if e.window.start <= window.start && window.end <= e.window.end => None,
            Some(e) if e.window.start <= window.end && window.start <= e.window.end => {
                Some(e.window.start.min(window.start)..e.window.end.max(window.end))
            }
            _ => Some(window),
        };
        if let Some(window) = window {
            let expansion = self.expand_set(parent.siblings, parent.set, window.clone())?;
            *expanded = Some(Expanded { window, expansion });
        }
        let Some(Expanded { expansion, .. }) = expanded.as_ref() else {
            return Ok(false);
        };
        self.charge(expansion.instances().len())?;
        for instance in expansion.instances() {
            if expansion.owner(instance) != Some(parent.index) {
                continue;
            }
            let anchor = if from_end {
                instance.end
            } else {
                instance.start
            };
            if repeat.fires(anchor.saturating_add(offset), range) {
                return Ok(true);
            }
        }
        if expansion.truncated() {
            return Err(EvalError::Exhausted);
        }
        Ok(false)
    }

    fn prop(&mut self, filter: &PropFilter, component: &Component) -> Result<bool, EvalError> {
        self.charge(1)?;
        let (test, param_filters) = match &filter.condition {
            PropCondition::IsNotDefined => {
                return Ok(!self.has(component, &filter.name)?);
            }
            PropCondition::Defined {
                test,
                param_filters,
            } => (test, param_filters),
        };
        let mut any = false;
        for property in self.properties(component, &filter.name)? {
            any = true;
            self.charge(1)?;
            let passes = match test {
                None => true,
                Some(PropTest::TimeRange(range)) => {
                    self.value_in_range(property, &range.to_range())?
                }
                Some(PropTest::TextMatch(text)) => self.text_match_property(text, property)?,
            };
            if passes && self.all_params(param_filters, property)? {
                return Ok(true);
            }
        }
        if let (false, Some(PropTest::TimeRange(range)), true) =
            (any, test, param_filters.is_empty())
        {
            let range = range.to_range();
            if let Some(end) = self.effective_end(component, &filter.name)? {
                return Ok(range.start <= end && range.end > end);
            }
        }
        Ok(false)
    }

    fn all_params(
        &mut self,
        filters: &[ParamFilter],
        property: &Property,
    ) -> Result<bool, EvalError> {
        for filter in filters {
            if !self.param(filter, property)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn param(&mut self, filter: &ParamFilter, property: &Property) -> Result<bool, EvalError> {
        self.charge(1)?;
        let text = match &filter.condition {
            ParamCondition::IsNotDefined => {
                return Ok(self.parameter(property, &filter.name)?.is_none());
            }
            ParamCondition::Defined(None) => {
                return Ok(self.parameter(property, &filter.name)?.is_some());
            }
            ParamCondition::Defined(Some(text)) => text,
        };
        for parameter in &property.parameters {
            if self.same_name(&parameter.name, &filter.name)?
                && self.text_match(text, parameter.values.iter().map(|v| Cow::Borrowed(&**v)))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether one of the values of `property`, dates, date-times or
    /// periods, overlaps `range` ("time-range on a property", §9.9).
    fn value_in_range(
        &mut self,
        property: &Property,
        range: &Range<i64>,
    ) -> Result<bool, EvalError> {
        let zone = self.zone_of(property)?;
        let kind = self.parameter(property, "VALUE")?;
        if let Some(kind) = kind {
            self.charge(kind.len())?;
        }
        let is = |name: &str| kind.is_some_and(|k| k.eq_ignore_ascii_case(name));
        for item in property.value.split(',') {
            self.charge(item.len().saturating_add(1))?;
            if is("PERIOD") || (kind.is_none() && item.contains('/')) {
                let Ok(period) = Period::parse_in(item, &zone) else {
                    continue;
                };
                if let Some((start, end)) = self.period_span(&period)?
                    && range.start < end
                    && range.end > start
                {
                    return Ok(true);
                }
                continue;
            }
            let value = if is("DATE") {
                Date::parse(item).map(DateOrDateTime::Date)
            } else if kind.is_none() || is("DATE-TIME") {
                DateTime::parse_in(item, &zone).map(DateOrDateTime::DateTime)
            } else {
                continue;
            };
            let Ok(value) = value else { continue };
            if let Some(t) = self.instant(&value)?
                && range.start <= t
                && range.end > t
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `DTSTART` plus `DURATION`, for `DTEND` of a `VEVENT` or `DUE` of a
    /// `VTODO` that has neither (the note of §9.9).
    fn effective_end(
        &mut self,
        component: &Component,
        name: &str,
    ) -> Result<Option<i64>, EvalError> {
        match (component.name.as_str(), name) {
            ("VEVENT", "DTEND") | ("VTODO", "DUE") => {}
            _ => return Ok(None),
        }
        let (Some(start), Some(duration)) = (
            self.property(component, "DTSTART")?,
            self.property(component, "DURATION")?,
        ) else {
            return Ok(None);
        };
        self.charge(property_bytes(start).saturating_add(property_bytes(duration)))?;
        let (Ok(start), Ok(duration)) = (start.date_or_date_time(), duration.duration()) else {
            return Ok(None);
        };
        if duration.negative {
            return self.instant(&start);
        }
        let (local, zone) = match start {
            DateOrDateTime::Date(date) => (LocalDateTime::midnight(date), Zone::Floating),
            DateOrDateTime::DateTime(dt) => (dt.local, dt.zone),
        };
        let moved = local.seconds() + i64::from(duration.days) * DAY;
        let Some(moved) = LocalDateTime::from_seconds(moved) else {
            return Ok(None);
        };
        Ok(self
            .local_instant(&zone, moved)?
            .map(|t| t.saturating_add(i64::from(duration.seconds))))
    }

    /// Whether `values` match `text` (§9.7.5): one of them holds it, or,
    /// negated, none does. Each value is charged as it is read, so that
    /// those produced on demand cost what is produced.
    pub(super) fn text_match<'v>(
        &mut self,
        text: &TextMatch,
        values: impl Iterator<Item = Cow<'v, str>>,
    ) -> Result<bool, EvalError> {
        let fold = match &text.collation {
            Collation::AsciiCasemap => true,
            Collation::Octet => false,
            Collation::Other(_) => {
                return Err(EvalError::UnsupportedCollation(text.collation.clone()));
            }
        };
        let needle = text.text.as_bytes();
        self.charge(needle.len().saturating_add(1))?;
        let table = failure_table(needle, fold);
        let mut found = false;
        for value in values {
            self.charge(value.len().saturating_add(1))?;
            if contains(value.as_bytes(), needle, &table, fold) {
                found = true;
                break;
            }
        }
        Ok(found != text.negate)
    }

    /// Whether the values of `property` match `text`: `TEXT` unescaped and,
    /// for a list, split into its items one at a time; others as written.
    fn text_match_property(
        &mut self,
        text: &TextMatch,
        property: &Property,
    ) -> Result<bool, EvalError> {
        let is_text = match self.parameter(property, "VALUE")? {
            Some(kind) => self.same_name(kind, "TEXT")?,
            None => !NOT_TEXT.contains(&property.name.as_str()),
        };
        let value = property.value.as_str();
        if !is_text {
            return self.text_match(text, core::iter::once(Cow::Borrowed(value)));
        }
        if TEXT_LISTS.contains(&property.name.as_str()) {
            let items = list_items(value).map(|item| Cow::Owned(unescape_text(item)));
            self.text_match(text, items)
        } else {
            self.charge(value.len())?;
            let value = unescape_text(value);
            self.text_match(text, core::iter::once(Cow::Owned(value)))
        }
    }
}

/// The component that holds the subcomponents being tested, in its
/// recurrence set, for the triggers of alarms.
struct Parent<'c> {
    siblings: &'c [Component],
    set: &'c [usize],
    index: usize,
    /// The last expansion of the set for alarms, which the alarms of all
    /// its components share.
    expanded: &'c RefCell<Option<Expanded>>,
}

/// A recurrence set expanded over a window.
struct Expanded {
    window: Range<i64>,
    expansion: SetExpansion,
}

/// The first window over which a recurrence set is expanded for a time
/// range without an end (see [`Work::set_match`]): a week.
const FIRST_WINDOW: i64 = 7 * DAY;

/// The instant 9999-12-31T23:59:59Z, after which there are no instances.
const LAST_INSTANT: i64 = 253_402_300_799;

/// Which members of an expanded recurrence set (sibling indices, in
/// order) have an instance that passes a time range.
struct SetMatch {
    members: Vec<usize>,
    passing: Vec<bool>,
    truncated: bool,
}

/// Whether a component filter tests a time range.
fn has_time_range(filter: &CompFilter) -> bool {
    matches!(
        &filter.condition,
        CompCondition::Defined {
            time_range: Some(_),
            ..
        }
    )
}

/// The repetitions of an alarm: `count` more triggers, `every` seconds
/// apart.
#[derive(Clone, Copy)]
struct Repeat {
    count: u32,
    every: i64,
}

impl Repeat {
    const ONCE: Self = Self { count: 0, every: 0 };

    /// Whether a trigger, the first at `first`, falls in `range`, in
    /// constant time whatever the count.
    fn fires(self, first: i64, range: &Range<i64>) -> bool {
        let (first, start, end) = (
            i128::from(first),
            i128::from(range.start),
            i128::from(range.end),
        );
        let every = i128::from(self.every);
        let k = if every <= 0 || first >= start {
            0
        } else {
            (start - first + every - 1) / every
        };
        if k > i128::from(self.count) {
            return false;
        }
        let at = first + k * every;
        at >= start && at < end
    }
}

fn clamp(value: i128) -> i64 {
    i64::try_from(value).unwrap_or(if value < 0 { i64::MIN } else { i64::MAX })
}

/// The properties whose values RFC 5545, RFC 7986, RFC 9074 and RFC 9253
/// type other than `TEXT`.
const NOT_TEXT: [&str; 33] = [
    "ACKNOWLEDGED",
    "ATTACH",
    "ATTENDEE",
    "COMPLETED",
    "CONFERENCE",
    "CREATED",
    "DTEND",
    "DTSTAMP",
    "DTSTART",
    "DUE",
    "DURATION",
    "EXDATE",
    "EXRULE",
    "FREEBUSY",
    "GEO",
    "IMAGE",
    "LAST-MODIFIED",
    "LINK",
    "ORGANIZER",
    "PERCENT-COMPLETE",
    "PRIORITY",
    "RDATE",
    "RECURRENCE-ID",
    "REFRESH-INTERVAL",
    "REPEAT",
    "RRULE",
    "SEQUENCE",
    "SOURCE",
    "TRIGGER",
    "TZOFFSETFROM",
    "TZOFFSETTO",
    "TZURL",
    "URL",
];

/// The `TEXT` properties that hold lists.
const TEXT_LISTS: [&str; 2] = ["CATEGORIES", "RESOURCES"];

/// The items of a list value, split at the commas that are not escaped
/// (RFC 5545 §3.1.1), one at a time, not decoded.
fn list_items(value: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(value);
    core::iter::from_fn(move || {
        let text = rest?;
        let mut escaped = false;
        for (i, c) in text.char_indices() {
            match c {
                '\\' if !escaped => escaped = true,
                ',' if !escaped => {
                    rest = text.get(i + 1..);
                    return text.get(..i);
                }
                _ => escaped = false,
            }
        }
        rest = None;
        Some(text)
    })
}

fn fold_byte(byte: u8, fold: bool) -> u8 {
    if fold {
        byte.to_ascii_lowercase()
    } else {
        byte
    }
}

/// The failure function of Knuth, Morris and Pratt for `needle`.
fn failure_table(needle: &[u8], fold: bool) -> Vec<usize> {
    let mut table = Vec::with_capacity(needle.len());
    let mut k = 0;
    for (i, &byte) in needle.iter().enumerate() {
        if i > 0 {
            k = advance(needle, &table, k, fold_byte(byte, fold), fold);
        }
        table.push(k);
    }
    table
}

/// The length of the longest prefix of `needle` that ends at `byte`,
/// after a match of `k` bytes, with the failure function `table` of at
/// least the first `k` bytes.
fn advance(needle: &[u8], table: &[usize], mut k: usize, byte: u8, fold: bool) -> usize {
    loop {
        match needle.get(k) {
            Some(&b) if fold_byte(b, fold) == byte => return k + 1,
            _ if k == 0 => return 0,
            _ => k = table.get(k - 1).copied().unwrap_or(0),
        }
    }
}

/// Whether `haystack` holds `needle`, in time linear in both.
fn contains(haystack: &[u8], needle: &[u8], table: &[usize], fold: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    let mut k = 0;
    for &byte in haystack {
        k = advance(needle, table, k, fold_byte(byte, fold), fold);
        if k == needle.len() {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "evaluate_tests.rs"]
pub(super) mod tests;
