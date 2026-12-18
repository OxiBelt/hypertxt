//! The zones of a calendar object read within an [`EvalBudget`].

use super::work::{EvalBudget, EvalError, property_bytes};
use crate::icalendar::tz::lookup_steps;
use crate::icalendar::{Component, InvalidValue, TimeZone, Timezones};

impl Timezones {
    /// The zones of the `VTIMEZONE` children of `calendar`, as
    /// [`from_calendar`](Self::from_calendar) reads them (the inner
    /// `Err` where it fails), the work charged to `budget` (feature
    /// `caldav`): a step for each byte of their properties and for each
    /// component, before they are read, the steps that the `RRULE`s
    /// with `COUNT` of each zone take to expand (up to
    /// [`TimeZone::BUILD_STEPS`] a zone, within the steps left), and the
    /// lookups of the `TZID`s. Past the budget, [`EvalError::Exhausted`].
    ///
    /// [`from_calendar`](Self::from_calendar) is not charged: a calendar
    /// object of many `VTIMEZONE`s takes up to
    /// [`TimeZone::BUILD_STEPS`] steps for each. A server that reads the
    /// zones of each object it evaluates
    /// ([`Filter::matches`](super::Filter::matches),
    /// [`CalendarDataRequest::shape`](super::CalendarDataRequest::shape),
    /// [`FreeBusy::add`](super::FreeBusy::add)) reads them with this,
    /// from the object's share of the budget (see [`EvalBudget`]).
    pub fn from_calendar_metered(
        calendar: &Component,
        budget: &mut EvalBudget,
    ) -> Result<Result<Self, InvalidValue>, EvalError> {
        let mut bytes = 0usize;
        for component in calendar.components_named("VTIMEZONE") {
            let mut stack = alloc::vec![component];
            while let Some(component) = stack.pop() {
                bytes = component
                    .properties
                    .iter()
                    .map(property_bytes)
                    .fold(bytes.saturating_add(1), usize::saturating_add);
                stack.extend(&component.components);
            }
        }
        budget.charge(bytes, 0)?;
        let mut zones = Self::new();
        for (count, component) in calendar.components_named("VTIMEZONE").enumerate() {
            let limit = budget.remaining().max_steps;
            let mut spent = 0;
            let zone = TimeZone::from_component_metered(component, limit, &mut spent);
            // Past the steps left the charge fails: an expansion cut
            // short by them is the budget's end, not a zone refused.
            budget.charge(spent, 0)?;
            let Ok(zone) = zone else {
                return Ok(Err(InvalidValue));
            };
            budget.charge(lookup_steps(zone.tzid().len(), count), 0)?;
            if zones.insert(zone).is_some() {
                return Ok(Err(InvalidValue));
            }
        }
        Ok(Ok(zones))
    }
}
