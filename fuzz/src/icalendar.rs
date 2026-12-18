//! `icalendar`: the iCalendar data format (RFC 5545), its recurrence
//! rules, time zones and instances.
//!
//! A limits byte, a budget byte and three window bytes come first, then
//! the iCalendar stream. Components that parse are written as text that
//! parses to the same components. `DURATION`, `UTC-OFFSET` and `RECUR`
//! values that read write back to text that reads equal. Every `RRULE`
//! with a `DTSTART` gives increasing occurrences, `DTSTART` first, within
//! `COUNT` and `UNTIL`; within a window around `DTSTART`, the occurrences
//! from the window's start equal those of the whole rule. Each `VTIMEZONE`
//! converts instants to wall clock readings that convert back to the
//! earliest instant of the reading, with offsets within its spread.
//! The components of the first `UID` expand, within a small budget, to
//! sorted instances that touch the range; the instances of half the
//! range are those of the whole range that touch it.

use core::ops::Range;

use whitetext_core::icalendar::{
    Budget, Component, Date, DateOrDateTime, Duration, LocalDateTime, Recur, Source, TimeZone,
    Timezones, UtcOffset, Zone, expand_instances,
};
use whitetext_core::icalendar::{Limits, Property};

use crate::input::Input;

/// The most components, properties and zones looked at.
const MAX_LOOKED_AT: usize = 8;
const DAY: i64 = 86_400;

/// The `icalendar` fuzz target.
pub fn icalendar(data: &[u8]) {
    let mut input = Input::new(data);
    let limits = limits(input.byte());
    let budget = budget(input.byte());
    let window = (input.u16(), input.byte());
    let Ok(components) = Component::parse_all(input.rest(), &limits) else {
        return;
    };
    let mut text = String::new();
    for component in &components {
        component
            .write(&mut text)
            .expect("a parsed tree is written");
    }
    let again = Component::parse_all(text.as_bytes(), &limits).expect("written text parses");
    assert_eq!(again, components, "{text}");
    for calendar in components.iter().take(MAX_LOOKED_AT) {
        let mut properties: Vec<&Property> = calendar.properties.iter().collect();
        for child in calendar.components.iter().take(MAX_LOOKED_AT) {
            properties.extend(child.properties.iter().take(MAX_LOOKED_AT * 4));
            rules(child, budget, window);
        }
        values(&properties);
        let zones = zones(calendar, window);
        instances(calendar, &zones, budget, window);
    }
}

/// Small limits when the top bit of `selector` is set.
fn limits(selector: u8) -> Limits {
    let mut limits = Limits::DEFAULT;
    if selector & 0x80 != 0 {
        limits.max_lines = usize::from(selector & 0x1f) * 4 + 1;
        limits.max_depth = usize::from(selector >> 5 & 0x03) + 1;
        limits.max_parameters = usize::from(selector & 0x07);
        limits.max_parameter_values = usize::from(selector >> 3 & 0x03) + 1;
    }
    limits
}

/// A small budget: at most 64 instances and 40 000 steps.
pub(crate) fn budget(selector: u8) -> Budget {
    Budget {
        max_instances: usize::from(selector & 0x3f) + 1,
        max_steps: 5_000 << (selector >> 6),
    }
}

/// Values that read write back to text that reads equal.
fn values(properties: &[&Property]) {
    for property in properties {
        if let Ok(duration) = Duration::parse(&property.value) {
            let text = duration.to_string();
            assert_eq!(Duration::parse(&text), Ok(duration), "{text}");
        }
        if let Ok(offset) = UtcOffset::parse(&property.value) {
            let text = offset.to_string();
            assert_eq!(UtcOffset::parse(&text), Ok(offset), "{text}");
        }
        if let Ok(rule) = Recur::parse(&property.value) {
            let text = rule.to_string();
            assert_eq!(Recur::parse(&text).as_ref(), Ok(&rule), "{text}");
        }
        let _ = property.date_list();
        let _ = property.date_or_date_time();
    }
}

/// The wall clock reading `seconds` after `start`, if it is one.
fn after(start: LocalDateTime, seconds: i64) -> Option<LocalDateTime> {
    LocalDateTime::from_seconds(start.seconds().checked_add(seconds)?)
}

/// Checks the occurrences of the `RRULE`s of `component`.
fn rules(component: &Component, budget: Budget, window: (u16, u8)) {
    let Some(start) = component
        .property("DTSTART")
        .and_then(|p| p.date_or_date_time().ok())
    else {
        return;
    };
    let first = match &start {
        DateOrDateTime::Date(date) => LocalDateTime::midnight(*date),
        DateOrDateTime::DateTime(dt) => dt.local,
    };
    let (Some(lower), Some(upper)) = (
        after(first, i64::from(window.0) * 3600),
        after(
            first,
            (i64::from(window.0) + 24 * (i64::from(window.1) + 1)) * 3600,
        ),
    ) else {
        return;
    };
    for property in component.properties_named("RRULE").take(2) {
        let Ok(rule) = property.recur() else { continue };
        let mut whole = rule
            .occurrences(&start)
            .ending_at(upper)
            .with_budget(budget);
        let all: Vec<LocalDateTime> = whole.by_ref().collect();
        assert!(all.len() <= budget.max_instances);
        assert!(all.windows(2).all(|w| w[0] < w[1]), "{rule}: {all:?}");
        assert!(all.iter().all(|&at| at <= upper));
        if let Some(&at) = all.first() {
            assert_eq!(at, first, "{rule}");
        }
        if let Some(count) = rule.count {
            assert!(all.len() <= count as usize);
        }
        if let Some(until) = &rule.until {
            for at in all.iter().skip(1) {
                match until {
                    DateOrDateTime::Date(date) => assert!(at.date <= *date, "{rule}"),
                    DateOrDateTime::DateTime(dt) => assert!(*at <= dt.local, "{rule}"),
                }
            }
        }
        let mut part = rule
            .occurrences(&start)
            .starting_at(lower)
            .ending_at(upper)
            .with_budget(budget);
        let some: Vec<LocalDateTime> = part.by_ref().collect();
        assert!(some.iter().all(|&at| at >= lower && at <= upper));
        if !whole.truncated() && !part.truncated() {
            let expected: Vec<LocalDateTime> =
                all.iter().copied().filter(|&at| at >= lower).collect();
            assert_eq!(some, expected, "{rule} from {lower}");
        }
    }
}

/// The zones of `calendar`, each checked.
fn zones(calendar: &Component, window: (u16, u8)) -> Timezones {
    let base = 946_684_800 + i64::from(window.0) * DAY;
    let instants = [
        base,
        base + i64::from(window.1) * 3 * 3600,
        base + 182 * DAY,
        -62_135_596_800,
    ];
    for component in calendar.components_named("VTIMEZONE").take(4) {
        let Ok(zone) = TimeZone::from_component(component) else {
            continue;
        };
        assert!(zone.spread() >= 0);
        let mut zones = Timezones::new();
        zones.insert(zone.clone());
        let tzid = Zone::of_tzid(Some(zone.tzid()));
        let mut offsets = Vec::new();
        for utc in instants {
            if let Ok(offset) = zone.offset_at(utc) {
                offsets.push(i64::from(offset.0));
                // The set charges the TZID lookup to the same budget,
                // so it may run out where the zone alone does not.
                if let Ok(found) = zones.offset_at(&tzid, utc) {
                    assert_eq!(found, offset);
                }
            }
            let Ok(local) = zone.to_local(utc) else {
                continue;
            };
            let Ok(back) = zone.to_utc(local) else {
                continue;
            };
            assert!(back <= utc, "{local} at {utc} read back as {back}");
            assert_eq!(zone.to_local(back), Ok(local));
            if let Ok(found) = zones.local_to_utc(&tzid, local) {
                assert_eq!(found, back);
            }
        }
        if let (Some(low), Some(high)) = (offsets.iter().min(), offsets.iter().max()) {
            assert!(high - low <= zone.spread());
        }
    }
    Timezones::from_calendar(calendar).unwrap_or_default()
}

/// The components of the first `UID` of `calendar`.
fn recurrence_set(calendar: &Component) -> Vec<&Component> {
    let Some(uid) = calendar
        .components
        .iter()
        .find_map(|c| c.property("UID").map(|p| p.value.as_str()))
    else {
        return Vec::new();
    };
    calendar
        .components
        .iter()
        .filter(|c| c.property("UID").is_some_and(|p| p.value == uid))
        .take(MAX_LOOKED_AT)
        .collect()
}

/// The range of the window: from midnight of the day of the first
/// `DTSTART`, or 2000-01-01, for a few days to a year.
fn range(set: &[&Component], window: (u16, u8)) -> Range<i64> {
    let day = set
        .iter()
        .find_map(|c| c.property("DTSTART"))
        .and_then(|p| p.date_or_date_time().ok())
        .map_or(Date::new(2000, 1, 1).map_or(0, Date::days), |v| {
            v.date().days()
        });
    let start = (day + i64::from(window.0 % 512) - 2) * DAY;
    start..start + (i64::from(window.1) + 1) * 3 * DAY / 2
}

/// Checks the instances of the first recurrence set of `calendar`.
fn instances(calendar: &Component, zones: &Timezones, budget: Budget, window: (u16, u8)) {
    let set = recurrence_set(calendar);
    if set.is_empty() {
        return;
    }
    let range = range(&set, window);
    let Ok(whole) = expand_instances(&set, zones, range.clone(), budget) else {
        return;
    };
    assert!(whole.instances.len() <= budget.max_instances);
    assert!(
        whole
            .instances
            .windows(2)
            .all(|w| (w[0].start, w[0].end) <= (w[1].start, w[1].end))
    );
    for instance in &whole.instances {
        assert!(instance.start <= instance.end, "{instance:?}");
        assert!(instance.touches(&range), "{instance:?} {range:?}");
        let index = match instance.source {
            Source::Master => whole.master.expect("an instance of the master"),
            Source::Override(index) | Source::Range(index) => index,
        };
        let has_id = set[index].property("RECURRENCE-ID").is_some();
        assert_eq!(has_id, instance.source != Source::Master);
    }
    if let Some(master) = whole.master {
        assert!(set[master].property("RECURRENCE-ID").is_none());
    }
    if whole.truncated {
        return;
    }
    let half = range.start..range.start + (range.end - range.start) / 2;
    let Ok(part) = expand_instances(&set, zones, half.clone(), budget) else {
        return;
    };
    if !part.truncated {
        let expected: Vec<_> = whole
            .instances
            .iter()
            .filter(|i| i.touches(&half))
            .cloned()
            .collect();
        assert_eq!(part.instances, expected, "{half:?} of {range:?}");
    }
}
