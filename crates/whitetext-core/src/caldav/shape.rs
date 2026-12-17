//! The shaping of the calendar data that a report returns, as its
//! `CALDAV:calendar-data` request asks (RFC 4791 §9.6); see
//! [`CalendarDataRequest::shape`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::Range;

use super::data::{CalendarDataRequest, CompRequest, PropRequest, Recurrence, Selection};
use super::work::{EvalBudget, EvalError, Work, property_bytes};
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
    /// 1. `CALDAV:expand` (§9.6.5): each recurrence set of `VEVENT`, `VTODO` or
    ///    `VJOURNAL` components (those with one `UID`) is replaced by one
    ///    component per instance that passes the time range test of §9.9, by
    ///    start: a copy of the component that describes the instance (the
    ///    master, or the override), without `RRULE`, `RDATE`, `EXDATE` and
    ///    `EXRULE`, with `DTSTART` and `DTEND` (`DUE` for a `VTODO`) set to the
    ///    instance and, for a set that recurs (a rule, dates or overrides) or a
    ///    component that has one, a `RECURRENCE-ID` without `RANGE`. A
    ///    `DURATION` is kept when it gives the end of the instance from its new
    ///    `DTSTART`; otherwise (an `RDATE` period, a day across a change of
    ///    offset) the end is written as `DTEND` or `DUE` in its place, as it is
    ///    when the instance ends otherwise than a component without either
    ///    does. These are in UTC, or dates for a component that starts on a
    ///    date (dates are kept, not times "with reference to time zone
    ///    information"), except for its instances at a date-time (an `RDATE`
    ///    date-time or period), whose start and end are UTC date-times so that
    ///    their time and length are kept. Other properties with a `TZID`, in
    ///    these components and in the others that the calendar object holds,
    ///    are converted to UTC; floating ones are kept. The `VTIMEZONE`s are
    ///    removed. A `VTODO` without `DTSTART` and `DUE` is kept as it is when
    ///    it passes the test. A set whose times cannot be read is kept as it
    ///    is, rather than lost.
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
    /// The work comes from the [`EvalBudget`], as for the filters: copying
    /// the calendar object costs a step per property and component it
    /// holds, and each component that `CALDAV:expand` writes a step per
    /// property and component and the bytes of its names, parameters and
    /// values from the output bytes of the budget
    /// ([`EvalBudget::DEFAULT_OUTPUT`] unless set otherwise), so that the
    /// output is bounded too, apart from the steps.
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

/// The bytes of the names, parameters and values that a component holds,
/// its subcomponents included.
fn bytes(component: &Component) -> usize {
    let mut total = 0usize;
    let mut stack = alloc::vec![component];
    while let Some(c) = stack.pop() {
        total = total.saturating_add(c.name.len() + 1);
        for property in &c.properties {
            total = total.saturating_add(property_bytes(property));
        }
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
            Some(comp) => {
                let sorted = self.sort_request(comp, 1)?;
                self.select(&out, &sorted, 1)
            }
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
        let (sets, _) = self.recurrence_sets(siblings, &candidates)?;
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
                // Its `TZID`s would name the `VTIMEZONE`s removed.
                let mut copy = component.clone();
                self.utc_tree(&mut copy)?;
                out.components.push(copy);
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
            if self.is_undated_todo(component)? && self.undated_todo(component, range)? {
                self.charge(size(component))?;
                let mut copy = component.clone();
                self.utc_tree(&mut copy)?;
                out.push(copy);
            }
        }
        let expansion = self.expand_set(siblings, set, range.clone())?;
        if expansion.expansion.is_none() {
            for component in set.iter().filter_map(|&i| siblings.get(i)) {
                if self.has_instances(component)? {
                    self.charge(size(component))?;
                    out.push(component.clone());
                }
            }
            return Ok(out);
        }
        if expansion.truncated() {
            return Err(EvalError::Exhausted);
        }
        let mut recurring = expansion.members.len() > 1;
        for component in expansion.members.iter().filter_map(|&i| siblings.get(i)) {
            recurring =
                recurring || self.has(component, "RRULE")? || self.has(component, "RDATE")?;
        }
        let tests = self.member_tests(siblings, &expansion)?;
        // The templates of the members, made when they first describe an
        // instance.
        let mut templates: Vec<Option<Template>> = expansion.members.iter().map(|_| None).collect();
        for instance in expansion.instances() {
            let Some(at) = expansion.position(instance) else {
                continue;
            };
            let (Some(test), Some(source)) = (
                tests.get(at),
                expansion.owner(instance).and_then(|i| siblings.get(i)),
            ) else {
                continue;
            };
            if !test.passes(instance, range) {
                continue;
            }
            let Some(slot) = templates.get_mut(at) else {
                continue;
            };
            let template = match slot {
                Some(template) => template,
                None => slot.insert(self.template(source, recurring)?),
            };
            out.push(self.instance_component(template, instance)?);
        }
        Ok(out)
    }

    /// The template of the instances that `component` describes: its
    /// properties in UTC, without those of the recurrence.
    fn template(&mut self, component: &Component, recurring: bool) -> Result<Template, EvalError> {
        self.charge(bytes(component))?;
        let end_name = match component.name.as_str() {
            "VEVENT" => Some("DTEND"),
            "VTODO" => Some("DUE"),
            _ => None,
        };
        let mut template = Template {
            name: component.name.clone(),
            properties: Vec::with_capacity(component.properties.len() + 2),
            components: Vec::new(),
            start: None,
            end: None,
            duration: None,
            end_name,
            date: false,
            end_date: false,
            recurrence_id: recurring,
            bytes: 0,
            size: 0,
        };
        for property in &component.properties {
            let at = template.properties.len();
            match property.name.as_str() {
                "RRULE" | "RDATE" | "EXDATE" | "EXRULE" => continue,
                "RECURRENCE-ID" => {
                    template.recurrence_id = true;
                    continue;
                }
                "DTSTART" if template.start.is_none() => {
                    template.start = Some(at);
                    template.date = is_date(property);
                    template.properties.push(retimed(property));
                }
                name if Some(name) == end_name && template.end.is_none() => {
                    template.end = Some(at);
                    template.end_date = is_date(property);
                    template.properties.push(retimed(property));
                }
                "DURATION" if end_name.is_some() && template.duration.is_none() => {
                    let seconds = property.duration().ok().map(|d| d.as_seconds());
                    template.duration = Some((at, seconds));
                    template.properties.push(property.clone());
                }
                _ => template.properties.push(self.utc_property(property)?),
            }
        }
        template.components = component.components.clone();
        for sub in &mut template.components {
            self.utc_tree(sub)?;
        }
        template.bytes = template
            .properties
            .iter()
            .map(property_bytes)
            .chain(template.components.iter().map(bytes))
            .fold(template.name.len() + 64, usize::saturating_add);
        template.size = template
            .components
            .iter()
            .map(size)
            .fold(template.properties.len() + 3, usize::saturating_add);
        Ok(template)
    }

    /// The component of one instance, from the template of the component
    /// that describes it. An instance at a date-time (an `RDATE`
    /// date-time or period) of a component that starts on a date gets
    /// its start and end as UTC date-times, so that its time and length
    /// are kept.
    fn instance_component(
        &mut self,
        template: &Template,
        instance: &Instance,
    ) -> Result<Component, EvalError> {
        self.charge(template.size)?;
        self.charge_output(template.bytes)?;
        let timed = matches!(instance.recurrence_id, DateOrDateTime::DateTime(_));
        let (date, end_date) = (template.date && !timed, template.end_date && !timed);
        let mut properties = template.properties.clone();
        if let Some(property) = template.start.and_then(|at| properties.get_mut(at))
            && let Some(value) = self.time_value(date, instance.start)?
        {
            set_time(property, value, date);
        }
        if let Some(property) = template.end.and_then(|at| properties.get_mut(at))
            && let Some(value) = self.time_value(end_date, instance.end)?
        {
            set_time(property, value, end_date);
        }
        let end = match (template.end_name, template.end, template.duration) {
            (Some(name), None, Some((at, seconds))) => {
                let implied = seconds.map(|s| instance.start.saturating_add(s));
                let differs = if date {
                    instance.explicit_end
                } else {
                    instance.explicit_end || implied != Some(instance.end)
                };
                if differs && let Some(slot) = properties.get_mut(at) {
                    *slot = self.end_property(name, date, instance.end)?;
                }
                None
            }
            (Some(name), None, None)
                if instance.explicit_end || (!date && instance.end != instance.start) =>
            {
                Some(self.end_property(name, date, instance.end)?)
            }
            _ => None,
        };
        let due_only =
            template.start.is_none() && template.end_name == Some("DUE") && template.end.is_some();
        if template.start.is_none() && !due_only {
            properties.insert(0, Property::new("DTSTART", utc_text(instance.start)));
        }
        let after_start = properties
            .iter()
            .position(|p| p.name == "DTSTART")
            .map_or(properties.len(), |i| i + 1);
        if let Some(end) = end {
            properties.insert(after_start, end);
        }
        if template.recurrence_id {
            let id = self.recurrence_id(&instance.recurrence_id)?;
            properties.insert(after_start, id);
        }
        Ok(Component {
            name: template.name.clone(),
            properties,
            components: template.components.clone(),
        })
    }

    /// An end property, `DTEND` or `DUE`, at the instant `utc`.
    fn end_property(&mut self, name: &str, date: bool, utc: i64) -> Result<Property, EvalError> {
        let value = self.time_value(date, utc)?;
        Ok(match value {
            Some(value) if date => {
                Property::new(name, value).with_parameter(Parameter::new("VALUE", "DATE"))
            }
            _ => Property::new(name, utc_text(utc)),
        })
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

    /// The value of a time at the instant `utc`: a date on the clock of
    /// floating time if `date`, a UTC date-time otherwise; `None` if the
    /// date cannot be found.
    fn time_value(&mut self, date: bool, utc: i64) -> Result<Option<String>, EvalError> {
        if date {
            Ok(self.floating_date(utc)?.map(|d| alloc::format!("{d}")))
        } else {
            Ok(Some(utc_text(utc)))
        }
    }

    /// `property` with its date-time or period values in UTC if it has a
    /// `TZID`; as it is otherwise, or if they cannot be read.
    fn utc_property(&mut self, property: &Property) -> Result<Property, EvalError> {
        if self.parameter(property, "TZID")?.is_none() {
            return Ok(property.clone());
        }
        let zone = self.zone_of(property)?;
        let periods = self.parameter_is(property, "VALUE", "PERIOD")?;
        let mut values = Vec::new();
        for item in property.value.split(',') {
            self.charge(item.len().saturating_add(1))?;
            let converted = if periods {
                match Period::parse_in(item, &zone) {
                    Ok(period) => self.utc_period(&period)?,
                    Err(_) => None,
                }
            } else {
                match DateTime::parse_in(item, &zone) {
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
            self.charge(c.properties.len().saturating_add(1))?;
            for property in &mut c.properties {
                if self.parameter(property, "TZID")?.is_some() {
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
        let (sets, _) = self.recurrence_sets(siblings, &candidates)?;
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
        let mut overrides = Vec::new();
        let mut master = None;
        for &index in set {
            let Some(component) = siblings.get(index) else {
                continue;
            };
            match self.property(component, "RECURRENCE-ID")? {
                Some(id) => overrides.push((index, id)),
                None => master = master.or(Some(index)),
            }
        }
        if overrides.is_empty() {
            return Ok(());
        }
        let full = self.expand_set(siblings, set, range.clone())?;
        if full.expansion.is_none() {
            return Ok(());
        }
        if full.truncated() {
            return Err(EvalError::Exhausted);
        }
        let tests = self.member_tests(siblings, &full)?;
        let mut impacted = BTreeSet::new();
        for (at, passes) in full.passing(&tests, range).into_iter().enumerate() {
            if let Some(&owner) = full.members.get(at)
                && passes
                && Some(owner) != master
            {
                impacted.insert(owner);
            }
        }
        // The original times: the master's own instances.
        let mut original = BTreeSet::new();
        if let Some((master, component)) = master.and_then(|m| Some((m, siblings.get(m)?))) {
            let own = self.expand_set(siblings, &[master], range.clone())?;
            if own.expansion.is_none() {
                return Ok(());
            }
            if own.truncated() {
                return Err(EvalError::Exhausted);
            }
            let test = self.instance_test(component)?;
            for instance in own.instances() {
                if test.passes(instance, range)
                    && let Some(key) = self.instant(&instance.recurrence_id)?
                {
                    original.insert(key);
                }
            }
        }
        let last = original.last().copied();
        for (index, id) in overrides {
            if impacted.contains(&index) {
                continue;
            }
            self.charge(property_bytes(id))?;
            let Ok(value) = id.date_or_date_time() else {
                continue;
            };
            let Some(key) = self.instant(&value)? else {
                continue;
            };
            let future = self.parameter_is(id, "RANGE", "THISANDFUTURE")?;
            if !original.contains(&key) && !(future && last.is_some_and(|k| k >= key)) {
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
                let zone = self.zone_of(&property)?;
                let mut values: Vec<&str> = Vec::new();
                for item in property.value.split(',') {
                    self.charge(item.len().saturating_add(1))?;
                    let Ok(period) = Period::parse_in(item, &zone) else {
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
        sorted: &Sorted<'_>,
        depth: usize,
    ) -> Result<Component, EvalError> {
        if depth > CalendarDataRequest::MAX_DEPTH {
            return Err(EvalError::TooDeep);
        }
        let request = sorted.request;
        self.charge(1 + component.properties.len() + component.components.len())?;
        if !self.same_name(&component.name, &request.name)? {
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
            Selection::Only(_) => {
                for property in &component.properties {
                    if let Some(wanted) = self.find(&sorted.props, &property.name, |p| &p.name)? {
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
            Selection::Only(_) => {
                for sub in &component.components {
                    if let Some(wanted) =
                        self.find(&sorted.comps, &sub.name, |c| &c.request.name)?
                    {
                        out.components.push(self.select(sub, wanted, depth + 1)?);
                    }
                }
            }
        }
        Ok(out)
    }

    /// `request` with its lists sorted by name without regard to ASCII case
    /// (in the order of the request among equal names), for
    /// [`find`](Self::find), once for the whole shaping: the bytes of each
    /// name for each level of a sort.
    fn sort_request<'r>(
        &mut self,
        request: &'r CompRequest,
        depth: usize,
    ) -> Result<Sorted<'r>, EvalError> {
        if depth > CalendarDataRequest::MAX_DEPTH {
            return Err(EvalError::TooDeep);
        }
        self.charge(request.name.len().saturating_add(1))?;
        let mut sorted = Sorted {
            request,
            props: Vec::new(),
            comps: Vec::new(),
        };
        if let Selection::Only(props) = &request.props {
            self.charge_sort(props.iter().map(|p| p.name.len()), props.len())?;
            sorted.props = props.iter().collect();
            sorted
                .props
                .sort_by(|a, b| compare_names(&a.name, &b.name, &mut 0));
        }
        if let Selection::Only(comps) = &request.comps {
            self.charge_sort(comps.iter().map(|c| c.name.len()), comps.len())?;
            for comp in comps {
                sorted.comps.push(self.sort_request(comp, depth + 1)?);
            }
            sorted
                .comps
                .sort_by(|a, b| compare_names(&a.request.name, &b.request.name, &mut 0));
        }
        Ok(sorted)
    }

    /// Charges a sort of `count` names of the lengths `lengths`.
    fn charge_sort(
        &mut self,
        lengths: impl Iterator<Item = usize>,
        count: usize,
    ) -> Result<(), EvalError> {
        let levels = (usize::BITS - count.leading_zeros()) as usize + 1;
        for length in lengths {
            self.charge((length + 1).saturating_mul(levels))?;
        }
        Ok(())
    }

    /// The first item of `index`, sorted by name, named `key`: a step for
    /// each byte compared.
    fn find<'s, T>(
        &mut self,
        index: &'s [T],
        key: &str,
        name: impl Fn(&T) -> &str,
    ) -> Result<Option<&'s T>, EvalError> {
        let mut compared = 0usize;
        let at = index.partition_point(|item| {
            compare_names(name(item), key, &mut compared) == Ordering::Less
        });
        let found = index
            .get(at)
            .filter(|item| compare_names(name(item), key, &mut compared) == Ordering::Equal);
        self.charge(compared.saturating_add(1))?;
        Ok(found)
    }
}

/// A `CALDAV:comp` with its lists of properties and components sorted by
/// name.
struct Sorted<'r> {
    request: &'r CompRequest,
    props: Vec<&'r PropRequest>,
    comps: Vec<Sorted<'r>>,
}

/// A component of a recurrence set made ready to write its instances.
struct Template {
    name: String,
    /// The properties in UTC, without those of the recurrence; those at
    /// `start` and `end` take the times of each instance.
    properties: Vec<Property>,
    components: Vec<Component>,
    start: Option<usize>,
    end: Option<usize>,
    /// The position of `DURATION` and its length, if it can be read.
    duration: Option<(usize, Option<i64>)>,
    /// `DTEND` for a `VEVENT`, `DUE` for a `VTODO`.
    end_name: Option<&'static str>,
    /// Whether `DTSTART` holds a date.
    date: bool,
    /// Whether the end property holds a date.
    end_date: bool,
    /// Whether the instances get a `RECURRENCE-ID`.
    recurrence_id: bool,
    /// The bytes of an instance, an upper bound.
    bytes: usize,
    /// The properties and components of an instance, an upper bound.
    size: usize,
}

/// Sets the value of a `DTSTART`, `DTEND` or `DUE` of an instance: a
/// date, or a date-time without the `VALUE=DATE` of a date.
fn set_time(property: &mut Property, value: String, date: bool) {
    property.value = value;
    if !date {
        property
            .parameters
            .retain(|p| !p.name.eq_ignore_ascii_case("VALUE"));
    }
}

/// `property` (a `DTSTART`, `DTEND` or `DUE`) without its `TZID`, its
/// value to be set to each instance.
fn retimed(property: &Property) -> Property {
    Property {
        name: property.name.clone(),
        parameters: without_tzid(property, ""),
        value: property.value.clone(),
    }
}

/// Compares names without regard to ASCII case, adding the bytes
/// compared to `compared`.
fn compare_names(a: &str, b: &str, compared: &mut usize) -> Ordering {
    let (mut a, mut b) = (a.bytes(), b.bytes());
    loop {
        *compared += 1;
        match (a.next(), b.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => match x.to_ascii_uppercase().cmp(&y.to_ascii_uppercase()) {
                Ordering::Equal => {}
                order => return order,
            },
        }
    }
}

#[cfg(test)]
#[path = "shape_tests.rs"]
mod tests;
