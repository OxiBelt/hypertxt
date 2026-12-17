//! Time zones defined by `VTIMEZONE` components (RFC 5545 §3.6.5), and
//! the conversion of date-time values to UTC.
//!
//! A [`TimeZone`] holds the `STANDARD` and `DAYLIGHT` observances of a
//! `VTIMEZONE`. The offset in effect at an instant is the `TZOFFSETTO` of
//! the observance with the latest onset at or before it; before the first
//! onset, the `TZOFFSETFROM` of the earliest observance. Onsets that an
//! `RRULE` defines are computed only near the instant asked for, within a
//! fixed [`Budget`]. A local time that a change skips is read with the
//! offset before the gap, so that it moves forward by the gap, and one
//! that a change repeats is read as its first occurrence, the earlier
//! instant (§3.3.5).
//!
//! [`Timezones`] resolves the three forms of date-time values: UTC, local
//! time with a `TZID` (looked up among the zones it holds; an unknown
//! `TZID` gives `None`) and floating time (in a default zone that the
//! caller sets, such as the `CALDAV:calendar-timezone` of RFC 4791 §5.2.2,
//! and in UTC without one). Dates are read as midnight in floating time.
//! Instants are seconds since 1970-01-01T00:00:00Z, leap seconds not
//! counted.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use super::recur::{Budget, Frequency, Recur};
use super::value::{
    DAY, Date, DateOrDateTime, DateTime, InvalidValue, LocalDateTime, Time, UtcOffset, Zone,
};
use super::{Component, DateOrPeriod, Property};

/// The work allowed to find the onset of one observance's rule.
const LOOKUP: Budget = Budget {
    max_instances: 10_000,
    max_steps: 100_000,
};

/// The seconds of 0000-01-01T00:00:00 and 9999-12-31T23:59:59.
const FIRST_SECOND: i64 = -62_167_219_200;
const LAST_SECOND: i64 = 253_402_300_799;

/// The reading `seconds` after 1970-01-01T00:00:00, clamped to the years
/// 0 to 9999.
pub(crate) fn clamp_local(seconds: i64) -> LocalDateTime {
    LocalDateTime::from_seconds(seconds.clamp(FIRST_SECOND, LAST_SECOND))
        .unwrap_or(LocalDateTime::midnight(Date::MIN))
}

/// Whether an observance is standard or daylight saving time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObservanceKind {
    /// `STANDARD`.
    Standard,
    /// `DAYLIGHT`.
    Daylight,
}

/// A `STANDARD` or `DAYLIGHT` subcomponent: an offset from UTC and the
/// onsets from which it applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observance {
    /// Standard or daylight saving time.
    pub kind: ObservanceKind,
    /// `DTSTART`, the first onset, on the local clock in effect before
    /// it (with [`offset_from`](Self::offset_from)).
    pub start: LocalDateTime,
    /// `TZOFFSETFROM`, the offset before each onset.
    pub offset_from: UtcOffset,
    /// `TZOFFSETTO`, the offset from each onset.
    pub offset_to: UtcOffset,
    /// The `RRULE`s of further onsets.
    pub rules: Vec<Recur>,
    /// The `RDATE` onsets, on the same clock as `start`.
    pub dates: Vec<LocalDateTime>,
    /// The `TZNAME`s.
    pub names: Vec<String>,
    /// The last onset of each rule that ends (with `UNTIL` or `COUNT`).
    ends: Vec<Option<LocalDateTime>>,
}

/// The only property named `name`; none or several are refused.
fn single<'a>(component: &'a Component, name: &'a str) -> Result<&'a Property, InvalidValue> {
    let mut found = component.properties_named(name);
    match (found.next(), found.next()) {
        (Some(property), None) => Ok(property),
        _ => Err(InvalidValue),
    }
}

impl Observance {
    /// Reads a `STANDARD` or `DAYLIGHT` subcomponent. `DTSTART`,
    /// `TZOFFSETFROM` and `TZOFFSETTO` are required once each; `DTSTART`
    /// and `RDATE` must be local times (or dates), and `RDATE` values in
    /// UTC are converted with `TZOFFSETFROM`.
    pub fn from_component(component: &Component) -> Result<Self, InvalidValue> {
        let kind = match component.name.as_str() {
            "STANDARD" => ObservanceKind::Standard,
            "DAYLIGHT" => ObservanceKind::Daylight,
            _ => return Err(InvalidValue),
        };
        let start = match single(component, "DTSTART")?.date_or_date_time()? {
            DateOrDateTime::DateTime(DateTime {
                local,
                zone: Zone::Floating,
            }) => local,
            _ => return Err(InvalidValue),
        };
        let offset_from = single(component, "TZOFFSETFROM")?.utc_offset()?;
        let offset_to = single(component, "TZOFFSETTO")?.utc_offset()?;
        let rules = component
            .properties_named("RRULE")
            .map(|p| Recur::parse(&p.value))
            .collect::<Result<_, _>>()?;
        let mut dates = Vec::new();
        for property in component.properties_named("RDATE") {
            for item in property.date_list()? {
                dates.push(match item {
                    DateOrPeriod::Date(DateOrDateTime::Date(date)) => LocalDateTime::midnight(date),
                    DateOrPeriod::Date(DateOrDateTime::DateTime(dt)) => match dt.zone {
                        Zone::Floating => dt.local,
                        Zone::Utc => LocalDateTime::from_seconds(
                            dt.local.seconds() + i64::from(offset_from.0),
                        )
                        .ok_or(InvalidValue)?,
                        Zone::Tzid(_) => return Err(InvalidValue),
                    },
                    DateOrPeriod::Period(_) => return Err(InvalidValue),
                });
            }
        }
        let names = component
            .properties_named("TZNAME")
            .map(Property::text)
            .collect();
        let mut observance = Self {
            kind,
            start,
            offset_from,
            offset_to,
            rules,
            dates,
            names,
            ends: Vec::new(),
        };
        observance.ends = observance
            .rules
            .iter()
            .map(|rule| observance.end_of(rule))
            .collect();
        Ok(observance)
    }

    /// `DTSTART` as a value.
    fn dtstart(&self) -> DateOrDateTime {
        DateOrDateTime::DateTime(DateTime {
            local: self.start,
            zone: Zone::Floating,
        })
    }

    /// The last onset of `rule`, if it ends.
    fn end_of(&self, rule: &Recur) -> Option<LocalDateTime> {
        if rule.count.is_some() {
            return rule.occurrences(&self.dtstart()).with_budget(LOOKUP).last();
        }
        self.search(rule, self.until_of(rule)?)
    }

    /// The `UNTIL` of `rule` on this observance's clock.
    fn until_of(&self, rule: &Recur) -> Option<LocalDateTime> {
        match rule.until.as_ref()? {
            DateOrDateTime::Date(date) => Some(LocalDateTime {
                date: *date,
                time: Time::new(23, 59, 60).unwrap_or(Time::MIDNIGHT),
            }),
            DateOrDateTime::DateTime(dt) if dt.zone == Zone::Utc => Some(clamp_local(
                dt.local.seconds() + i64::from(self.offset_from.0),
            )),
            DateOrDateTime::DateTime(dt) => Some(dt.local),
        }
    }

    /// The latest onset at or before `limit`, both on this observance's
    /// clock (the one in effect before its onsets). The rules are searched
    /// back from `limit` in growing windows, the first one interval of
    /// the rule long, each within a fixed budget; if a budget runs out,
    /// the latest onset found is taken.
    pub fn last_onset(&self, limit: LocalDateTime) -> Option<LocalDateTime> {
        if self.start > limit {
            return None;
        }
        let mut best = self.start;
        for &date in &self.dates {
            if date <= limit && date > best {
                best = date;
            }
        }
        for (rule, end) in self.rules.iter().zip(&self.ends) {
            let found = match end {
                Some(end) if *end <= limit => Some(*end),
                _ => self.search(rule, limit),
            };
            best = best.max(found.unwrap_or(best));
        }
        Some(best)
    }

    /// The latest onset of `rule` at or before `limit`.
    fn search(&self, rule: &Recur, limit: LocalDateTime) -> Option<LocalDateTime> {
        let until = self.until_of(rule);
        let end = until.map_or(limit, |until| until.min(limit));
        if end < self.start {
            return None;
        }
        let unit = match rule.frequency {
            Frequency::Yearly => 366 * DAY,
            Frequency::Monthly => 31 * DAY,
            Frequency::Weekly => 7 * DAY,
            Frequency::Daily => DAY,
            Frequency::Hourly => 3600,
            Frequency::Minutely => 60,
            Frequency::Secondly => 1,
        };
        let mut span = unit.saturating_mul(i64::from(rule.interval()));
        let dtstart = self.dtstart();
        loop {
            let lower = clamp_local(end.seconds().saturating_sub(span)).max(self.start);
            let last = rule
                .occurrences(&dtstart)
                .with_until(until)
                .starting_at(lower)
                .ending_at(end)
                .with_budget(LOOKUP)
                .last();
            if last.is_some() || lower <= self.start {
                return last;
            }
            span = span.saturating_mul(8);
        }
    }

    /// The instant of the onset `onset` on this observance's clock.
    fn instant(&self, onset: LocalDateTime) -> i64 {
        onset.seconds() - i64::from(self.offset_from.0)
    }
}

/// A time zone: a `VTIMEZONE` (RFC 5545 §3.6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeZone {
    tzid: String,
    observances: Vec<Observance>,
}

impl TimeZone {
    /// Reads a `VTIMEZONE`: one `TZID` and at least one observance, each
    /// well formed ([`Observance::from_component`]). Other subcomponents
    /// are ignored.
    pub fn from_component(component: &Component) -> Result<Self, InvalidValue> {
        if component.name != "VTIMEZONE" {
            return Err(InvalidValue);
        }
        let tzid = single(component, "TZID")?.value.clone();
        let observances: Vec<Observance> = component
            .components
            .iter()
            .filter(|c| c.name == "STANDARD" || c.name == "DAYLIGHT")
            .map(Observance::from_component)
            .collect::<Result<_, _>>()?;
        if observances.is_empty() {
            return Err(InvalidValue);
        }
        Ok(Self { tzid, observances })
    }

    /// A zone with one offset at all times.
    pub fn fixed(tzid: &str, offset: UtcOffset) -> Self {
        Self {
            tzid: String::from(tzid),
            observances: alloc::vec![Observance {
                kind: ObservanceKind::Standard,
                start: clamp_local(FIRST_SECOND),
                offset_from: offset,
                offset_to: offset,
                rules: Vec::new(),
                dates: Vec::new(),
                names: Vec::new(),
                ends: Vec::new(),
            }],
        }
    }

    /// The `TZID`.
    pub fn tzid(&self) -> &str {
        &self.tzid
    }

    /// The observances, in order.
    pub fn observances(&self) -> &[Observance] {
        &self.observances
    }

    /// The offset from UTC in effect at the instant `utc`.
    pub fn offset_at(&self, utc: i64) -> UtcOffset {
        let mut best: Option<(i64, &Observance)> = None;
        for observance in &self.observances {
            let clock = utc.saturating_add(i64::from(observance.offset_from.0));
            if clock < FIRST_SECOND {
                continue;
            }
            if let Some(onset) = observance.last_onset(clamp_local(clock)) {
                let at = observance.instant(onset);
                if best.is_none_or(|(b, _)| at >= b) {
                    best = Some((at, observance));
                }
            }
        }
        if let Some((_, observance)) = best {
            return observance.offset_to;
        }
        self.observances
            .iter()
            .min_by_key(|o| o.instant(o.start))
            .map_or(UtcOffset(0), |o| o.offset_from)
    }

    /// The wall clock reading at the instant `utc`, if its year is 0 to
    /// 9999.
    pub fn to_local(&self, utc: i64) -> Option<LocalDateTime> {
        LocalDateTime::from_seconds(utc.checked_add(i64::from(self.offset_at(utc).0))?)
    }

    /// The instant of the wall clock reading `local` (RFC 5545 §3.3.5): of
    /// two instants, the earlier; in a gap, the reading taken with the
    /// offset before the gap.
    pub fn to_utc(&self, local: LocalDateTime) -> i64 {
        let seconds = local.seconds();
        let offsets = self.offsets();
        let mut found: Option<i64> = None;
        for &offset in &offsets {
            let utc = seconds - i64::from(offset);
            if self.offset_at(utc).0 == offset {
                found = Some(found.map_or(utc, |f| f.min(utc)));
            }
        }
        if let Some(utc) = found {
            return utc;
        }
        // In a gap: the change lies after `seconds - largest`, so the
        // offset there is the one before the gap.
        let largest = offsets.last().copied().unwrap_or(0);
        seconds - i64::from(self.offset_at(seconds - i64::from(largest)).0)
    }

    /// The distinct offsets of the observances, in increasing order.
    fn offsets(&self) -> Vec<i32> {
        let mut offsets: Vec<i32> = self
            .observances
            .iter()
            .flat_map(|o| [o.offset_from.0, o.offset_to.0])
            .collect();
        offsets.sort_unstable();
        offsets.dedup();
        offsets
    }

    /// The largest offset less the smallest, in seconds.
    pub fn spread(&self) -> i64 {
        let offsets = self.offsets();
        match (offsets.first(), offsets.last()) {
            (Some(low), Some(high)) => i64::from(*high) - i64::from(*low),
            _ => 0,
        }
    }
}

/// The time zones of a calendar, by `TZID`, and the zone of floating time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Timezones {
    zones: BTreeMap<String, TimeZone>,
    floating: Option<TimeZone>,
}

impl Timezones {
    /// No zones; floating time in UTC.
    pub fn new() -> Self {
        Self::default()
    }

    /// The zones of the `VTIMEZONE` children of `calendar`, each well
    /// formed and with a distinct `TZID` (§3.6.5).
    pub fn from_calendar(calendar: &Component) -> Result<Self, InvalidValue> {
        let mut zones = Self::new();
        for component in calendar.components_named("VTIMEZONE") {
            if zones.insert(TimeZone::from_component(component)?).is_some() {
                return Err(InvalidValue);
            }
        }
        Ok(zones)
    }

    /// Adds a zone, as one known by reference (RFC 7809); returns the zone
    /// it replaces.
    pub fn insert(&mut self, zone: TimeZone) -> Option<TimeZone> {
        self.zones.insert(zone.tzid.clone(), zone)
    }

    /// The zone of `tzid` (compared exactly).
    pub fn get(&self, tzid: &str) -> Option<&TimeZone> {
        self.zones.get(tzid)
    }

    /// Sets the zone of floating times and dates; without one they are
    /// read in UTC.
    pub fn with_floating(mut self, zone: Option<TimeZone>) -> Self {
        self.floating = zone;
        self
    }

    /// The zone of floating times, if set.
    pub fn floating(&self) -> Option<&TimeZone> {
        self.floating.as_ref()
    }

    /// The zone that `zone` names: `Ok(None)` for UTC, `Err` for an
    /// unknown `TZID`.
    fn resolve(&self, zone: &Zone) -> Result<Option<&TimeZone>, ()> {
        match zone {
            Zone::Utc => Ok(None),
            Zone::Floating => Ok(self.floating.as_ref()),
            Zone::Tzid(tzid) => self.zones.get(tzid).map(Some).ok_or(()),
        }
    }

    /// The offset of `zone` at the instant `utc`; `None` for an unknown
    /// `TZID`.
    pub fn offset_at(&self, zone: &Zone, utc: i64) -> Option<UtcOffset> {
        Some(
            self.resolve(zone)
                .ok()?
                .map_or(UtcOffset(0), |tz| tz.offset_at(utc)),
        )
    }

    /// The instant of a wall clock reading in `zone`; `None` for an
    /// unknown `TZID`.
    pub fn local_to_utc(&self, zone: &Zone, local: LocalDateTime) -> Option<i64> {
        Some(
            self.resolve(zone)
                .ok()?
                .map_or(local.seconds(), |tz| tz.to_utc(local)),
        )
    }

    /// The wall clock reading in `zone` at the instant `utc`; `None` for
    /// an unknown `TZID` or a year past 9999.
    pub fn utc_to_local(&self, zone: &Zone, utc: i64) -> Option<LocalDateTime> {
        let offset = self.offset_at(zone, utc)?;
        LocalDateTime::from_seconds(utc.checked_add(i64::from(offset.0))?)
    }

    /// The instant of a `DATE` (midnight, floating) or `DATE-TIME` value;
    /// `None` for an unknown `TZID`.
    pub fn to_utc(&self, value: &DateOrDateTime) -> Option<i64> {
        match value {
            DateOrDateTime::Date(date) => {
                self.local_to_utc(&Zone::Floating, LocalDateTime::midnight(*date))
            }
            DateOrDateTime::DateTime(dt) => self.local_to_utc(&dt.zone, dt.local),
        }
    }

    /// The [`TimeZone::spread`] of `zone`, 0 for UTC; `None` for an
    /// unknown `TZID`.
    pub fn spread(&self, zone: &Zone) -> Option<i64> {
        Some(self.resolve(zone).ok()?.map_or(0, TimeZone::spread))
    }
}

#[cfg(test)]
mod tests;
