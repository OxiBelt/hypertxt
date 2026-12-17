//! The iCalendar data format (RFC 5545), without I/O.
//!
//! This module (feature `icalendar`) reads and writes iCalendar objects as
//! trees of [`Component`]s holding [`Property`]s, as CalDAV (RFC 4791)
//! stores and filters them. Parsing checks the content line syntax
//! (§3.1), unfolds lines (also folds inside UTF-8 sequences, and bare LF
//! line breaks that many producers write), decodes parameter values (with
//! the `^` escapes of RFC 6868) and matches `BEGIN` and `END`; it keeps
//! property values as written and does not check which properties a
//! component must or may have. The value types of §3.3 ([`Date`],
//! [`DateTime`], [`Duration`], [`Period`], [`UtcOffset`], text) are read
//! on demand through [`Property`]'s accessors. Names of components,
//! properties and parameters are case-insensitive and kept in upper case.
//!
//! Writing produces CRLF line breaks and folds lines at 75 octets, never
//! inside a UTF-8 sequence.
//!
//! Recurrence and time zones build on the tree:
//!
//! - [`recur`]: recurrence rules ([`Recur`], the `RECUR` value of `RRULE`)
//!   and their expansion into occurrence start times on the wall clock
//!   of `DTSTART` ([`Occurrences`]);
//! - [`tz`]: time zones from `VTIMEZONE` components ([`TimeZone`]) and the
//!   conversion of date-time values to UTC ([`Timezones`]), with the
//!   reading of local times that daylight saving changes skip or repeat;
//! - [`instances`]: the instances of a recurring component and its
//!   overrides that touch a UTC time range ([`expand_instances`]), with
//!   `RDATE`, `EXDATE`, `RECURRENCE-ID` and the default durations.
//!
//! The parser treats its input as untrusted: it does not recurse, and
//! [`Limits`] bound the lines, the nesting and the parameters. The caller
//! bounds the input length. Expansions take a [`Budget`] that bounds their
//! work, time zone lookups included, so that rules matching nothing or
//! matching very often end; reading a `VTIMEZONE` refuses the shapes that
//! would make its lookups costly, and a conversion outside an expansion
//! has its own fixed budget ([`TimeZone::LOOKUP_STEPS`]).

pub mod instances;
pub mod recur;
pub mod tz;
mod value;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use crate::content_line::{
    Limits, Parameter, ParseError, ParseErrorKind, escape_text, split_list, unescape_text,
};
use crate::content_line::{is_name, parse_line, unfold, write_line};
pub use instances::{Expansion, Instance, InstanceError, Source, expand as expand_instances};
pub use recur::{Budget, Frequency, Occurrences, Recur, Weekday, WeekdayNum};
pub use tz::{Observance, ObservanceKind, TimeZone, Timezones, TzError};
pub use value::{
    Date, DateOrDateTime, DateTime, Duration, InvalidValue, LocalDateTime, Period, PeriodEnd, Time,
    UtcOffset, Zone,
};

/// The media type of iCalendar objects (RFC 5545 §8.1).
pub const MEDIA_TYPE: &str = "text/calendar";

/// A property: a name, parameters and a value as written (RFC 5545 §3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Property {
    /// The name, in upper case.
    pub name: String,
    /// The parameters, in order.
    pub parameters: Vec<Parameter>,
    /// The value, as written: escapes of `TEXT` values are not decoded.
    pub value: String,
}

impl Property {
    /// A property without parameters. `name` is put in upper case.
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            parameters: Vec::new(),
            value: value.into(),
        }
    }

    /// A `TEXT` property holding `text`, escaped.
    pub fn text_property(name: &str, text: &str) -> Self {
        Self::new(name, escape_text(text))
    }

    /// Adds a parameter.
    pub fn with_parameter(mut self, parameter: Parameter) -> Self {
        self.parameters.push(parameter);
        self
    }

    /// The first parameter named `name` (compared without regard to case).
    pub fn parameter(&self, name: &str) -> Option<&Parameter> {
        self.parameters
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The first value of the parameter named `name`.
    pub fn parameter_value(&self, name: &str) -> Option<&str> {
        self.parameter(name).map(Parameter::value)
    }

    /// The `VALUE` parameter, in upper case, if any.
    fn value_type(&self) -> Option<String> {
        self.parameter_value("VALUE").map(str::to_ascii_uppercase)
    }

    /// The value as `TEXT`, unescaped.
    pub fn text(&self) -> String {
        unescape_text(&self.value)
    }

    /// The value as a `DATE` (with `VALUE=DATE`) or a `DATE-TIME`, the
    /// latter in the zone of the `TZID` parameter, if any.
    pub fn date_or_date_time(&self) -> Result<DateOrDateTime, InvalidValue> {
        let kind = self.value_type();
        self.date_or_date_time_of(kind.as_deref(), &self.value, &self.zone())
    }

    /// The zone of the date-times of the property: that of its `TZID`
    /// parameter, floating without one.
    pub fn zone(&self) -> Zone {
        Zone::of_tzid(self.parameter_value("TZID"))
    }

    fn date_or_date_time_of(
        &self,
        kind: Option<&str>,
        text: &str,
        zone: &Zone,
    ) -> Result<DateOrDateTime, InvalidValue> {
        match kind {
            Some("DATE") => Ok(DateOrDateTime::Date(Date::parse(text)?)),
            None | Some("DATE-TIME") => {
                Ok(DateOrDateTime::DateTime(DateTime::parse_in(text, zone)?))
            }
            Some(_) => Err(InvalidValue),
        }
    }

    /// The values of a list of dates, date-times or periods, such as
    /// `RDATE` and `EXDATE` hold (RFC 5545 §3.8.5). The date-times share
    /// one copy of the `TZID`.
    pub fn date_list(&self) -> Result<Vec<DateOrPeriod>, InvalidValue> {
        let kind = self.value_type();
        let zone = self.zone();
        self.value
            .split(',')
            .map(|item| match kind.as_deref() {
                Some("PERIOD") => Period::parse_in(item, &zone).map(DateOrPeriod::Period),
                kind => self
                    .date_or_date_time_of(kind, item, &zone)
                    .map(DateOrPeriod::Date),
            })
            .collect()
    }

    /// The value as a `DURATION`.
    pub fn duration(&self) -> Result<Duration, InvalidValue> {
        Duration::parse(&self.value)
    }

    /// The value as a `UTC-OFFSET`.
    pub fn utc_offset(&self) -> Result<UtcOffset, InvalidValue> {
        UtcOffset::parse(&self.value)
    }

    /// The value as a `RECUR` (an `RRULE`), parsed strictly
    /// ([`Recur::parse`]).
    pub fn recur(&self) -> Result<Recur, InvalidValue> {
        Recur::parse(&self.value)
    }
}

/// An item of an `RDATE`-like list.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DateOrPeriod {
    /// A date or date-time.
    Date(DateOrDateTime),
    /// A period (`VALUE=PERIOD`).
    Period(Period),
}

/// A component (RFC 5545 §3.4, §3.6): `VCALENDAR`, `VEVENT`, `VTODO`,
/// `VJOURNAL`, `VFREEBUSY`, `VTIMEZONE` and its `STANDARD` and `DAYLIGHT`,
/// `VALARM`, or others, with its properties and subcomponents in order.
///
/// The derived `Clone`, `PartialEq` and `Debug` recurse; a parsed tree is
/// at most [`Limits::max_depth`] deep. So does dropping a tree: bound
/// the depth of trees built in code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    /// The name, in upper case.
    pub name: String,
    /// The properties, in order.
    pub properties: Vec<Property>,
    /// The subcomponents, in order.
    pub components: Vec<Component>,
}

impl Component {
    /// An empty component. `name` is put in upper case.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            properties: Vec::new(),
            components: Vec::new(),
        }
    }

    /// Parses an iCalendar stream that holds exactly one top-level
    /// component, as a calendar object resource holds one `VCALENDAR`.
    pub fn parse(input: &[u8], limits: &Limits) -> Result<Self, ParseError> {
        let mut all = Self::parse_all(input, limits)?;
        if all.len() != 1 {
            return Err(ParseError::new(ParseErrorKind::Structure, 0));
        }
        Ok(all.remove(0))
    }

    /// Parses an iCalendar stream: one or more top-level components and
    /// nothing outside them.
    pub fn parse_all(input: &[u8], limits: &Limits) -> Result<Vec<Self>, ParseError> {
        let lines = unfold(input, limits.max_lines)?;
        let mut done: Vec<Self> = Vec::new();
        let mut stack: Vec<Self> = Vec::new();
        for (index, bytes) in lines.iter().enumerate() {
            let number = index + 1;
            let line = parse_line(bytes, number, false, true, limits)?;
            let err = |kind| ParseError::new(kind, number);
            match line.name.as_str() {
                "BEGIN" | "END" => {
                    if !line.parameters.is_empty() || !is_name(&line.value) {
                        return Err(err(ParseErrorKind::Syntax));
                    }
                    let name = line.value.to_ascii_uppercase();
                    if line.name == "BEGIN" {
                        if stack.len() == limits.max_depth {
                            return Err(err(ParseErrorKind::Limit));
                        }
                        stack.push(Self::new(&name));
                        continue;
                    }
                    let component = stack.pop().ok_or(err(ParseErrorKind::Unbalanced))?;
                    if component.name != name {
                        return Err(err(ParseErrorKind::Unbalanced));
                    }
                    match stack.last_mut() {
                        Some(parent) => parent.components.push(component),
                        None => done.push(component),
                    }
                }
                _ => {
                    let component = stack.last_mut().ok_or(err(ParseErrorKind::Structure))?;
                    component.properties.push(Property {
                        name: line.name,
                        parameters: line.parameters,
                        value: line.value,
                    });
                }
            }
        }
        if !stack.is_empty() {
            return Err(ParseError::new(ParseErrorKind::Unbalanced, lines.len()));
        }
        if done.is_empty() {
            return Err(ParseError::new(ParseErrorKind::Structure, 0));
        }
        Ok(done)
    }

    /// Writes the component as an iCalendar stream, names in upper case.
    /// Fails on a name of a component, property or parameter that is not
    /// a name of RFC 5545 (`ALPHA`, `DIGIT` and `-`), or a property named
    /// `BEGIN` or `END`; those of a parsed tree never are.
    pub fn to_text(&self) -> Result<String, InvalidName> {
        let mut out = String::new();
        self.write(&mut out)?;
        Ok(out)
    }

    /// Appends the component to `out`, as [`to_text`](Self::to_text). On
    /// failure, `out` holds the lines written before the invalid name.
    pub fn write(&self, out: &mut String) -> Result<(), InvalidName> {
        // Depth-first without recursion: each frame is a component and
        // the index of its next subcomponent.
        let mut stack: Vec<(&Self, usize)> = alloc::vec![(self, 0)];
        check(&self.name)?;
        write_line(
            None,
            "BEGIN",
            &[],
            &self.name.to_ascii_uppercase(),
            true,
            out,
        );
        write_properties(self, out)?;
        while let Some(top) = stack.last_mut() {
            let component = top.0;
            if let Some(child) = component.components.get(top.1) {
                top.1 += 1;
                check(&child.name)?;
                write_line(
                    None,
                    "BEGIN",
                    &[],
                    &child.name.to_ascii_uppercase(),
                    true,
                    out,
                );
                write_properties(child, out)?;
                stack.push((child, 0));
            } else {
                write_line(
                    None,
                    "END",
                    &[],
                    &component.name.to_ascii_uppercase(),
                    true,
                    out,
                );
                stack.pop();
            }
        }
        Ok(())
    }

    /// The first property named `name` (compared without regard to case).
    pub fn property(&self, name: &str) -> Option<&Property> {
        self.properties
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The properties named `name`.
    pub fn properties_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Property> {
        self.properties
            .iter()
            .filter(move |p| p.name.eq_ignore_ascii_case(name))
    }

    /// The subcomponents named `name`.
    pub fn components_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Component> {
        self.components
            .iter()
            .filter(move |c| c.name.eq_ignore_ascii_case(name))
    }

    /// Adds a property.
    pub fn with_property(mut self, property: Property) -> Self {
        self.properties.push(property);
        self
    }

    /// Adds a subcomponent.
    pub fn with_component(mut self, component: Component) -> Self {
        self.components.push(component);
        self
    }
}

fn check(name: &str) -> Result<(), InvalidName> {
    if is_name(name) {
        Ok(())
    } else {
        Err(InvalidName)
    }
}

fn write_properties(component: &Component, out: &mut String) -> Result<(), InvalidName> {
    for property in &component.properties {
        check(&property.name)?;
        if property.name.eq_ignore_ascii_case("BEGIN") || property.name.eq_ignore_ascii_case("END")
        {
            return Err(InvalidName);
        }
        for parameter in &property.parameters {
            check(&parameter.name)?;
        }
        write_line(
            None,
            &property.name,
            &property.parameters,
            &property.value,
            true,
            out,
        );
    }
    Ok(())
}

/// A name that cannot be written: empty, with characters other than
/// letters, digits and `-`, or a property named `BEGIN` or `END`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidName;

impl fmt::Display for InvalidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid iCalendar name")
    }
}

impl core::error::Error for InvalidName {}

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;
