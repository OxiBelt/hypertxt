//! The shaping of the calendar data that a report returns, as its
//! `CALDAV:calendar-data` request asks (RFC 4791 §9.6); see
//! [`CalendarDataRequest::shape`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use super::data::{CalendarDataRequest, CompRequest, Recurrence, Selection};
use super::work::{
    EvalBudget, EvalError, Work, has_instances, instance_passes, is_undated_todo, recurrence_sets,
};
use crate::icalendar::instances::Instance;
use crate::icalendar::tz::clamp_local;
use crate::icalendar::{
    Component, DateOrDateTime, DateTime, Parameter, Period, PeriodEnd, Property, Timezones,
};

impl CalendarDataRequest {
    /// The calendar data to return for `calendar`, a calendar object, as
    /// the request asks it, its times read with `zones` (as
    /// [`Filter::matches`](super::Filter::matches) reads them), within
    /// `budget`. It applies, in order:
    ///
    /// 1. `CALDAV:expand` (§9.6.5): each recurrence set of `VEVENT`, `VTODO`
    ///    or `VJOURNAL` components (those with one `UID`) is replaced by one
    ///    component per instance that passes the time range test of §9.9,
    ///    by start: a copy of the component that describes the instance
    ///    (the master, or the override), without `RRULE`, `RDATE`, `EXDATE`
    ///    and `EXRULE`, with `DTSTART` and `DTEND` (`DUE` for a `VTODO`) set
    ///    to the instance and, for a set that recurs (a rule, dates or
    ///    overrides), a `RECURRENCE-ID` without `RANGE`. These are in UTC, or
    ///    dates for a component that starts on a date (dates are kept, not
    ///    times "with reference to time zone information"). Other properties
    ///    with a `TZID` are converted to UTC; floating ones are kept. The
    ///    `VTIMEZONE`s are removed. A `VTODO` without `DTSTART` and `DUE` is
    ///    kept as it is when it passes the test. A set whose times cannot be
    ///    read is kept as it is, rather than lost.
    /// 2. `CALDAV:limit-recurrence-set` (§9.6.6): the overrides kept are
    ///    those that impact the range: their instance, or one that a
    ///    `RANGE=THISANDFUTURE` override moves, passes the test of §9.9, or
    ///    so does the instance of their `RECURRENCE-ID` as the master
    ///    generates it (its original time), or, for `RANGE=THISANDFUTURE`,
    ///    one of the master's instances from there on. Masters and other
    ///    components are kept, and so are the overrides of a set whose times
    ///    cannot be read.
    /// 3. `CALDAV:limit-freebusy-set` (§9.6.7): the `FREEBUSY` values of the
    ///    `VFREEBUSY` components of the calendar object that overlap the
    ///    range; a property left with none is removed.
    /// 4. `CALDAV:comp` (§9.6.1 to §9.6.4): the properties and subcomponents
    ///    listed (in the order of the data), all of them for `CALDAV:allprop`
    ///    and `CALDAV:allcomp`, values left out for `novalue`. A `CALDAV:comp`
    ///    that lists neither properties nor components returns the whole
    ///    component, as the `VTIMEZONE` of the example of §7.8.1 has it. A
    ///    top-level `CALDAV:comp` with another name than the calendar object
    ///    returns an empty component.
    ///
    /// The work comes from the [`EvalBudget`], as for the filters: copying an
    /// instance costs a step per property and component it holds.
    pub fn shape(
        &self,
        calendar: &Component,
        zones: &Timezones,
        budget: &mut EvalBudget,
    ) -> Result<Component, EvalError> {
        let mut work = Work::new(zones, budget);
        let result = work.shape(self, calendar);
        work.finish(budget);
        result
    }
}

/// Whether a component is one of those that recur.
fn recurs(component: &Component) -> bool {
    matches!(component.name.as_str(), "VEVENT" | "VTODO" | "VJOURNAL")
}

/// The properties and components that a component holds, itself
/// included.
fn size(component: &Component) -> usize {
    let mut total = 0usize;
    let mut stack = alloc::vec![component];
    while let Some(c) = stack.pop() {
        total = total.saturating_add(1 + c.properties.len());
        stack.extend(&c.components);
    }
    total
}

/// A UTC date-time value at the instant `utc` (clamped to the years 0
/// to 9999).
pub(super) fn utc_text(utc: i64) -> String {
    alloc::format!("{}", DateTime::utc(clamp_local(utc)))
}

/// The parameters of `property` without `TZID` (and those named in
/// `also`).
fn without_tzid(property: &Property, also: &str) -> Vec<Parameter> {
    property
        .parameters
        .iter()
        .filter(|p| !p.name.eq_ignore_ascii_case("TZID") && !p.name.eq_ignore_ascii_case(also))
        .cloned()
        .collect()
}

fn is_date(property: &Property) -> bool {
    property
        .parameter_value("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("DATE"))
}

impl Work<'_> {
    fn shape(
        &mut self,
        request: &CalendarDataRequest,
        calendar: &Component,
    ) -> Result<Component, EvalError> {
        self.charge(size(calendar))?;
        let mut out = match request.recurrence {
            Some(Recurrence::Expand(interval)) => self.expand(calendar, &interval.to_range())?,
            Some(Recurrence::LimitRecurrenceSet(interval)) => {
                self.limit_recurrence_set(calendar, &interval.to_range())?
            }
            None => calendar.clone(),
        };
        if let Some(interval) = request.limit_freebusy_set {
            self.limit_freebusy_set(&mut out, &interval.to_range())?;
        }
        match &request.comp {
            Some(comp) => self.select(&out, comp, 1),
            None => Ok(out),
        }
    }

    /// `CALDAV:expand`.
    fn expand(&mut self, calendar: &Component, range: &Range<i64>) -> Result<Component, EvalError> {
        let siblings = &calendar.components;
        let candidates: Vec<usize> = siblings
            .iter()
            .enumerate()
            .filter(|(_, c)| recurs(c))
            .map(|(i, _)| i)
            .collect();
        let (sets, _) = recurrence_sets(siblings, &candidates);
        // A set is expanded where its first component is.
        let firsts: BTreeMap<usize, &Vec<usize>> = sets
            .iter()
            .filter_map(|set| Some((*set.first()?, set)))
            .collect();
        let mut out = Component {
            name: calendar.name.clone(),
            properties: calendar.properties.clone(),
            components: Vec::new(),
        };
        for (index, component) in siblings.iter().enumerate() {
            self.charge(1)?;
            if component.name == "VTIMEZONE" {
                continue;
            }
            if !recurs(component) {
                out.components.push(component.clone());
                continue;
            }
            if let Some(set) = firsts.get(&index) {
                let mut instances = self.expand_set_components(siblings, set, range)?;
                out.components.append(&mut instances);
            }
        }
        Ok(out)
    }

    /// The components of the instances of a recurrence set.
    fn expand_set_components(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        range: &Range<i64>,
    ) -> Result<Vec<Component>, EvalError> {
        let mut out = Vec::new();
        for component in set.iter().filter_map(|&i| siblings.get(i)) {
            if is_undated_todo(component) && self.undated_todo(component, range)? {
                self.charge(size(component))?;
                let mut copy = component.clone();
                self.utc_tree(&mut copy)?;
                out.push(copy);
            }
        }
        let expansion = self.expand_set(siblings, set, range.clone())?;
        if expansion.expansion.is_none() {
            for component in set.iter().filter_map(|&i| siblings.get(i)) {
                if has_instances(component) {
                    self.charge(size(component))?;
                    out.push(component.clone());
                }
            }
            return Ok(out);
        }
        if expansion.truncated() {
            return Err(EvalError::Exhausted);
        }
        let recurring = expansion.members.len() > 1
            || expansion.members.iter().any(|&i| {
                siblings
                    .get(i)
                    .is_some_and(|c| c.property("RRULE").is_some() || c.property("RDATE").is_some())
            });
        for instance in expansion.instances() {
            let Some(template) = expansion.owner(instance).and_then(|i| siblings.get(i)) else {
                continue;
            };
            if instance_passes(template, instance, range) {
                out.push(self.instance_component(template, instance, recurring)?);
            }
        }
        Ok(out)
    }

    /// The component of one instance, from the component that describes
    /// it.
    fn instance_component(
        &mut self,
        template: &Component,
        instance: &Instance,
        recurring: bool,
    ) -> Result<Component, EvalError> {
        self.charge(size(template))?;
        let end_name = if template.name == "VTODO" {
            "DUE"
        } else {
            "DTEND"
        };
        let due_only = template.name == "VTODO"
            && template.property("DTSTART").is_none()
            && template.property("DUE").is_some();
        let recurrence_id = if recurring {
            Some(self.recurrence_id(&instance.recurrence_id)?)
        } else {
            None
        };
        let mut properties = Vec::with_capacity(template.properties.len() + 2);
        let mut started = false;
        for property in &template.properties {
            match property.name.as_str() {
                "RRULE" | "RDATE" | "EXDATE" | "EXRULE" | "RECURRENCE-ID" => {}
                "DTSTART" => {
                    properties.push(self.at(property, instance.start)?);
                    started = true;
                }
                name if name == end_name => properties.push(self.at(property, instance.end)?),
                _ => properties.push(self.utc_property(property)?),
            }
        }
        if !started && !due_only {
            let start = Property::new("DTSTART", utc_text(instance.start));
            properties.insert(0, start);
        }
        if let Some(id) = recurrence_id {
            let at = properties
                .iter()
                .position(|p| p.name == "DTSTART")
                .map_or(properties.len(), |i| i + 1);
            properties.insert(at, id);
        }
        let mut out = Component {
            name: template.name.clone(),
            properties,
            components: template.components.clone(),
        };
        for sub in &mut out.components {
            self.utc_tree(sub)?;
        }
        Ok(out)
    }

    /// The `RECURRENCE-ID` of an instance: a date, or a UTC date-time.
    fn recurrence_id(&mut self, id: &DateOrDateTime) -> Result<Property, EvalError> {
        Ok(match id {
            DateOrDateTime::Date(date) => Property::new("RECURRENCE-ID", alloc::format!("{date}"))
                .with_parameter(Parameter::new("VALUE", "DATE")),
            DateOrDateTime::DateTime(dt) => match self.instant(id)? {
                Some(at) => Property::new("RECURRENCE-ID", utc_text(at)),
                None => Property::new("RECURRENCE-ID", alloc::format!("{dt}")),
            },
        })
    }

    /// `property` (a `DTSTART`, `DTEND` or `DUE`) set to the instant
    /// `utc`: a date on the clock of floating time if it holds a date, a
    /// UTC date-time otherwise.
    fn at(&mut self, property: &Property, utc: i64) -> Result<Property, EvalError> {
        let value = if is_date(property) {
            match self.floating_date(utc)? {
                Some(date) => alloc::format!("{date}"),
                None => property.value.clone(),
            }
        } else {
            utc_text(utc)
        };
        Ok(Property {
            name: property.name.clone(),
            parameters: without_tzid(property, ""),
            value,
        })
    }

    /// `property` with its date-time or period values in UTC if it has a
    /// `TZID`; as it is otherwise, or if they cannot be read.
    fn utc_property(&mut self, property: &Property) -> Result<Property, EvalError> {
        let Some(tzid) = property.parameter_value("TZID") else {
            return Ok(property.clone());
        };
        let periods = property
            .parameter_value("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("PERIOD"));
        let mut values = Vec::new();
        for item in property.value.split(',') {
            self.charge(1)?;
            let converted = if periods {
                match Period::parse(item, Some(tzid)) {
                    Ok(period) => self.utc_period(&period)?,
                    Err(_) => None,
                }
            } else {
                match DateTime::parse(item, Some(tzid)) {
                    Ok(value) => self
                        .instant(&DateOrDateTime::DateTime(value))?
                        .map(utc_text),
                    Err(_) => None,
                }
            };
            match converted {
                Some(value) => values.push(value),
                None => return Ok(property.clone()),
            }
        }
        Ok(Property {
            name: property.name.clone(),
            parameters: without_tzid(property, ""),
            value: values.join(","),
        })
    }

    fn utc_period(&mut self, period: &Period) -> Result<Option<String>, EvalError> {
        let Some((start, end)) = self.period_span(period)? else {
            return Ok(None);
        };
        Ok(Some(match &period.end {
            PeriodEnd::End(_) => alloc::format!("{}/{}", utc_text(start), utc_text(end)),
            PeriodEnd::Duration(duration) => alloc::format!("{}/{duration}", utc_text(start)),
        }))
    }

    /// Converts the properties of `component` and its subcomponents to
    /// UTC, without recursion.
    fn utc_tree(&mut self, component: &mut Component) -> Result<(), EvalError> {
        let mut stack = alloc::vec![component];
        while let Some(c) = stack.pop() {
            self.charge(1)?;
            for property in &mut c.properties {
                if property.parameter("TZID").is_some() {
                    *property = self.utc_property(property)?;
                }
            }
            stack.extend(c.components.iter_mut());
        }
        Ok(())
    }

    /// `CALDAV:limit-recurrence-set`.
    fn limit_recurrence_set(
        &mut self,
        calendar: &Component,
        range: &Range<i64>,
    ) -> Result<Component, EvalError> {
        let siblings = &calendar.components;
        let candidates: Vec<usize> = siblings
            .iter()
            .enumerate()
            .filter(|(_, c)| recurs(c))
            .map(|(i, _)| i)
            .collect();
        let (sets, _) = recurrence_sets(siblings, &candidates);
        let mut dropped = BTreeSet::new();
        for set in &sets {
            self.drop_overrides(siblings, set, range, &mut dropped)?;
        }
        let mut out = Component {
            name: calendar.name.clone(),
            properties: calendar.properties.clone(),
            components: Vec::new(),
        };
        for (index, component) in siblings.iter().enumerate() {
            if !dropped.contains(&index) {
                out.components.push(component.clone());
            }
        }
        Ok(out)
    }

    /// Adds to `dropped` the overrides of `set` that do not impact
    /// `range`.
    fn drop_overrides(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        range: &Range<i64>,
        dropped: &mut BTreeSet<usize>,
    ) -> Result<(), EvalError> {
        let is_override = |i: &usize| {
            siblings
                .get(*i)
                .is_some_and(|c| c.property("RECURRENCE-ID").is_some())
        };
        let overrides: Vec<usize> = set.iter().copied().filter(is_override).collect();
        if overrides.is_empty() {
            return Ok(());
        }
        let master = set.iter().copied().find(|i| !is_override(i));
        let full = self.expand_set(siblings, set, range.clone())?;
        if full.expansion.is_none() {
            return Ok(());
        }
        if full.truncated() {
            return Err(EvalError::Exhausted);
        }
        let mut impacted = BTreeSet::new();
        for instance in full.instances() {
            if let Some(owner) = full.owner(instance)
                && Some(owner) != master
                && siblings
                    .get(owner)
                    .is_some_and(|c| instance_passes(c, instance, range))
            {
                impacted.insert(owner);
            }
        }
        // The original times: the master's own instances.
        let mut original = Vec::new();
        if let Some((master, component)) = master.and_then(|m| Some((m, siblings.get(m)?))) {
            let own = self.expand_set(siblings, &[master], range.clone())?;
            if own.expansion.is_none() {
                return Ok(());
            }
            if own.truncated() {
                return Err(EvalError::Exhausted);
            }
            for instance in own.instances() {
                if instance_passes(component, instance, range)
                    && let Some(key) = self.instant(&instance.recurrence_id)?
                {
                    original.push(key);
                }
            }
        }
        for index in overrides {
            if impacted.contains(&index) {
                continue;
            }
            let Some(id) = siblings
                .get(index)
                .and_then(|c| c.property("RECURRENCE-ID"))
            else {
                continue;
            };
            let Ok(value) = id.date_or_date_time() else {
                continue;
            };
            let Some(key) = self.instant(&value)? else {
                continue;
            };
            let future = id
                .parameter_value("RANGE")
                .is_some_and(|r| r.eq_ignore_ascii_case("THISANDFUTURE"));
            if !original.contains(&key) && !(future && original.iter().any(|&k| k >= key)) {
                dropped.insert(index);
            }
        }
        Ok(())
    }

    /// `CALDAV:limit-freebusy-set`.
    fn limit_freebusy_set(
        &mut self,
        calendar: &mut Component,
        range: &Range<i64>,
    ) -> Result<(), EvalError> {
        for component in &mut calendar.components {
            if component.name != "VFREEBUSY" {
                continue;
            }
            let mut kept = Vec::with_capacity(component.properties.len());
            for property in core::mem::take(&mut component.properties) {
                self.charge(1)?;
                if property.name != "FREEBUSY" {
                    kept.push(property);
                    continue;
                }
                let tzid = property.parameter_value("TZID");
                let mut values: Vec<&str> = Vec::new();
                for item in property.value.split(',') {
                    self.charge(1)?;
                    let Ok(period) = Period::parse(item, tzid) else {
                        continue;
                    };
                    if let Some((start, end)) = self.period_span(&period)?
                        && range.start < end
                        && range.end > start
                    {
                        values.push(item);
                    }
                }
                if !values.is_empty() {
                    let value = values.join(",");
                    kept.push(Property { value, ..property });
                }
            }
            component.properties = kept;
        }
        Ok(())
    }

    /// `CALDAV:comp`, `depth` levels deep.
    fn select(
        &mut self,
        component: &Component,
        request: &CompRequest,
        depth: usize,
    ) -> Result<Component, EvalError> {
        if depth > CalendarDataRequest::MAX_DEPTH {
            return Err(EvalError::TooDeep);
        }
        self.charge(1 + component.properties.len() + component.components.len())?;
        if !component.name.eq_ignore_ascii_case(&request.name) {
            return Ok(Component::new(&component.name));
        }
        if let (Selection::Only(props), Selection::Only(comps)) = (&request.props, &request.comps)
            && props.is_empty()
            && comps.is_empty()
        {
            return Ok(component.clone());
        }
        let mut out = Component::new(&component.name);
        match &request.props {
            Selection::All => out.properties = component.properties.clone(),
            Selection::Only(props) => {
                for property in &component.properties {
                    let wanted = props
                        .iter()
                        .find(|p| p.name.eq_ignore_ascii_case(&property.name));
                    if let Some(wanted) = wanted {
                        let mut copy = property.clone();
                        if wanted.novalue {
                            copy.value.clear();
                        }
                        out.properties.push(copy);
                    }
                }
            }
        }
        match &request.comps {
            Selection::All => out.components = component.components.clone(),
            Selection::Only(comps) => {
                for sub in &component.components {
                    if let Some(wanted) = comps
                        .iter()
                        .find(|c| c.name.eq_ignore_ascii_case(&sub.name))
                    {
                        out.components.push(self.select(sub, wanted, depth + 1)?);
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "shape_tests.rs"]
mod tests;
