//! The evaluation of a `CALDAV:filter` against a calendar object (RFC 4791
//! §7.8, §9.7, §9.9); [`Filter::matches`] describes it.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use super::filter::{
    CompCondition, CompFilter, Filter, ParamCondition, ParamFilter, PropCondition, PropFilter,
    PropTest,
};
use super::matching::{Collation, TextMatch};
use super::property::SupportedCollationSet;
use super::work::{
    DAY, EvalBudget, EvalError, SetExpansion, Time, Work, has_instances, instance_passes,
    is_undated_todo, recurrence_sets,
};
use crate::icalendar::{
    Component, Date, DateOrDateTime, DateTime, LocalDateTime, Period, Property, Timezones, Zone,
    split_list, unescape_text,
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
    /// The work is bounded by an [`EvalBudget`] of steps and instances: each
    /// filter, component, property and value examined costs a step, a text
    /// match the length of the text and of the values, and expansions their
    /// own steps and the instances they return. When it runs out, the
    /// evaluation fails with [`EvalError::Exhausted`] rather than answer from
    /// part of the instances.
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
        self.charge(siblings.len().saturating_add(1))?;
        let candidates: Vec<usize> = siblings
            .iter()
            .enumerate()
            .filter(|(_, c)| c.name.eq_ignore_ascii_case(&filter.name))
            .map(|(i, _)| i)
            .collect();
        let (time_range, prop_filters, comp_filters) = match &filter.condition {
            CompCondition::IsNotDefined => return Ok(candidates.is_empty()),
            CompCondition::Defined {
                time_range,
                prop_filters,
                comp_filters,
            } => (time_range, prop_filters, comp_filters),
        };
        let (sets, set_of) = recurrence_sets(siblings, &candidates);
        let mut expanded: Vec<Option<SetExpansion>> = sets.iter().map(|_| None).collect();
        for (&index, &set) in candidates.iter().zip(&set_of) {
            let Some(component) = siblings.get(index) else {
                continue;
            };
            let members = sets.get(set).map_or(&[][..], Vec::as_slice);
            if let Some(range) = time_range {
                let range = range.to_range();
                let mut none = None;
                let cached = expanded.get_mut(set).unwrap_or(&mut none);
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
    /// set `set`, overlaps `range` (RFC 4791 §9.9). `cached` keeps the
    /// expansion of the set for the other components of the set.
    fn in_range(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        index: usize,
        parent: Option<&Parent<'_>>,
        range: &Range<i64>,
        cached: &mut Option<SetExpansion>,
    ) -> Result<bool, EvalError> {
        let Some(component) = siblings.get(index) else {
            return Ok(false);
        };
        match component.name.as_str() {
            "VTODO" if is_undated_todo(component) => self.undated_todo(component, range),
            "VEVENT" | "VTODO" | "VJOURNAL" => {
                if !has_instances(component) {
                    return Ok(false);
                }
                if cached.is_none() {
                    *cached = Some(self.expand_set(siblings, set, range.clone())?);
                }
                let Some(expansion) = cached.as_ref() else {
                    return Ok(false);
                };
                for instance in expansion.instances() {
                    if expansion.owner(instance) == Some(index)
                        && instance_passes(component, instance, range)
                    {
                        return Ok(true);
                    }
                }
                if expansion.truncated() {
                    return Err(EvalError::Exhausted);
                }
                Ok(false)
            }
            "VFREEBUSY" => self.freebusy_in_range(component, range),
            "VALARM" => self.alarm_in_range(component, parent, range),
            _ => Ok(false),
        }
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
        for property in freebusy.properties_named("FREEBUSY") {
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
        let Some(trigger) = alarm.property("TRIGGER") else {
            return Ok(false);
        };
        let repeat = match (alarm.property("REPEAT"), alarm.property("DURATION")) {
            (Some(repeat), Some(every)) => match (repeat.value.parse::<u32>(), every.duration()) {
                (Ok(count), Ok(every)) if !every.negative && every.as_seconds() > 0 => Repeat {
                    count,
                    every: every.as_seconds(),
                },
                _ => Repeat::ONCE,
            },
            _ => Repeat::ONCE,
        };
        let absolute = trigger
            .parameter_value("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME"));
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
        let from_end = trigger
            .parameter_value("RELATED")
            .is_some_and(|v| v.eq_ignore_ascii_case("END"));
        let Some(parent) = parent else {
            return Ok(false);
        };
        let Some(holder) = parent.siblings.get(parent.index) else {
            return Ok(false);
        };
        if !matches!(holder.name.as_str(), "VEVENT" | "VTODO") || !has_instances(holder) {
            return Ok(false);
        }
        // The anchors (instance starts or ends) whose triggers can fall in
        // the range.
        let span = i128::from(repeat.count) * i128::from(repeat.every);
        let low = i128::from(range.start) - i128::from(offset) - span;
        let high = i128::from(range.end) - i128::from(offset);
        let window = clamp(low)..clamp(high);
        let expansion = self.expand_set(parent.siblings, parent.set, window)?;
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
                return Ok(component.property(&filter.name).is_none());
            }
            PropCondition::Defined {
                test,
                param_filters,
            } => (test, param_filters),
        };
        let mut any = false;
        for property in component.properties_named(&filter.name) {
            any = true;
            self.charge(1)?;
            let passes = match test {
                None => true,
                Some(PropTest::TimeRange(range)) => {
                    self.value_in_range(property, &range.to_range())?
                }
                Some(PropTest::TextMatch(text)) => {
                    let values = text_values(property);
                    self.text_match(text, values.iter().map(String::as_str))?
                }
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
        let mut found = property
            .parameters
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(&filter.name));
        match &filter.condition {
            ParamCondition::IsNotDefined => Ok(found.next().is_none()),
            ParamCondition::Defined(None) => Ok(found.next().is_some()),
            ParamCondition::Defined(Some(text)) => {
                for parameter in found {
                    if self.text_match(text, parameter.values.iter().map(String::as_str))? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }

    /// Whether one of the values of `property`, dates, date-times or
    /// periods, overlaps `range` ("time-range on a property", §9.9).
    fn value_in_range(
        &mut self,
        property: &Property,
        range: &Range<i64>,
    ) -> Result<bool, EvalError> {
        let tzid = property.parameter_value("TZID");
        let kind = property.parameter_value("VALUE");
        let is = |name: &str| kind.is_some_and(|k| k.eq_ignore_ascii_case(name));
        for item in property.value.split(',') {
            self.charge(1)?;
            if is("PERIOD") || (kind.is_none() && item.contains('/')) {
                let Ok(period) = Period::parse(item, tzid) else {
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
                DateTime::parse(item, tzid).map(DateOrDateTime::DateTime)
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
            component.property("DTSTART"),
            component.property("DURATION"),
        ) else {
            return Ok(None);
        };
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
    /// negated, none does.
    pub(super) fn text_match<'v>(
        &mut self,
        text: &TextMatch,
        values: impl Iterator<Item = &'v str>,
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
}

/// The component that holds the subcomponents being tested, in its
/// recurrence set, for the triggers of alarms.
struct Parent<'c> {
    siblings: &'c [Component],
    set: &'c [usize],
    index: usize,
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

/// The properties whose values RFC 5545 types other than `TEXT`.
const NOT_TEXT: [&str; 27] = [
    "ATTACH",
    "ATTENDEE",
    "COMPLETED",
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
    "LAST-MODIFIED",
    "ORGANIZER",
    "PERCENT-COMPLETE",
    "PRIORITY",
    "RDATE",
    "RECURRENCE-ID",
    "REPEAT",
    "RRULE",
    "SEQUENCE",
    "TRIGGER",
    "TZOFFSETFROM",
    "TZOFFSETTO",
    "TZURL",
    "URL",
];

/// The `TEXT` properties that hold lists.
const TEXT_LISTS: [&str; 2] = ["CATEGORIES", "RESOURCES"];

/// The values of a property that a text match tests: `TEXT` unescaped
/// and split if a list, others as written.
fn text_values(property: &Property) -> Vec<String> {
    let text = match property.parameter_value("VALUE") {
        Some(kind) => kind.eq_ignore_ascii_case("TEXT"),
        None => !NOT_TEXT.contains(&property.name.as_str()),
    };
    if !text {
        return alloc::vec![property.value.clone()];
    }
    if TEXT_LISTS.contains(&property.name.as_str()) {
        split_list(&property.value)
            .into_iter()
            .map(unescape_text)
            .collect()
    } else {
        alloc::vec![unescape_text(&property.value)]
    }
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
    let mut table = alloc::vec![0; needle.len()];
    let mut k = 0;
    for i in 1..needle.len() {
        let byte = fold_byte(needle[i], fold);
        while k > 0 && fold_byte(needle[k], fold) != byte {
            k = table[k - 1];
        }
        if fold_byte(needle[k], fold) == byte {
            k += 1;
        }
        table[i] = k;
    }
    table
}

/// Whether `haystack` holds `needle`, in time linear in both.
fn contains(haystack: &[u8], needle: &[u8], table: &[usize], fold: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    let mut k = 0;
    for &byte in haystack {
        let byte = fold_byte(byte, fold);
        while k > 0 && fold_byte(needle[k], fold) != byte {
            k = table[k - 1];
        }
        if fold_byte(needle[k], fold) == byte {
            k += 1;
            if k == needle.len() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
#[path = "evaluate_tests.rs"]
pub(super) mod tests;
