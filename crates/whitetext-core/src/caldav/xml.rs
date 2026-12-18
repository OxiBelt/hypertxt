//! Element helpers for the `CALDAV:` namespace, the counterparts of those
//! of `webdav::body` for `DAV:`.

use alloc::string::String;

use super::is_caldav;
use crate::icalendar::LocalDateTime;
use crate::icalendar::{DateTime, Zone};
use crate::webdav::BodyError;
use crate::webdav::xml::{self, Element, Limits, Name};

/// Parses `body` and checks that its root is `CALDAV:<root>`.
pub(crate) fn parse_root(
    body: &[u8],
    limits: &Limits,
    root: &'static str,
) -> Result<Element, BodyError> {
    let element = xml::parse(body, limits)?;
    expect(&element, root)?;
    Ok(element)
}

/// Checks that `element` is `CALDAV:<local>`.
pub(crate) fn expect(element: &Element, local: &'static str) -> Result<(), BodyError> {
    if is_caldav(&element.name, local) {
        Ok(())
    } else {
        Err(BodyError::Invalid(local))
    }
}

/// The only `CALDAV:<local>` child of `element`, if any: a second one is
/// an error.
pub(crate) fn single<'e>(
    element: &'e Element,
    local: &'static str,
) -> Result<Option<&'e Element>, &'static str> {
    let mut found = element.elements().filter(|e| is_caldav(&e.name, local));
    let first = found.next();
    if found.next().is_some() {
        return Err(local);
    }
    Ok(first)
}

/// The `CALDAV:<local>` child of `element`, which must be there, once.
pub(crate) fn required<'e>(
    element: &'e Element,
    local: &'static str,
) -> Result<&'e Element, &'static str> {
    single(element, local)?.ok_or(local)
}

/// The value of the attribute `local` (in no namespace) of `element`.
pub(crate) fn attribute<'e>(element: &'e Element, local: &'static str) -> Option<&'e str> {
    element.attribute(&Name::local(local))
}

/// The value of a `yes`/`no` attribute, `default` when it is missing.
pub(crate) fn yes_no(
    element: &Element,
    local: &'static str,
    default: bool,
) -> Result<bool, &'static str> {
    match attribute(element, local) {
        None => Ok(default),
        Some("yes") => Ok(true),
        Some("no") => Ok(false),
        Some(_) => Err(local),
    }
}

/// Whitespace as XML has it, which WebDAV ignores around values.
pub(crate) fn trim(text: &str) -> &str {
    text.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
}

/// Parses an iCalendar "date with UTC time" (RFC 5545 §3.3.5, form #2),
/// such as `20060104T000000Z`, without the whitespace around it.
pub(crate) fn parse_utc(text: &str) -> Option<LocalDateTime> {
    match DateTime::parse(trim(text), None) {
        Ok(DateTime {
            local,
            zone: Zone::Utc,
        }) => Some(local),
        _ => None,
    }
}

/// Writes a UTC date-time as iCalendar does, `YYYYMMDDTHHMMSSZ`.
pub(crate) fn format_utc(value: LocalDateTime) -> String {
    alloc::format!("{}", DateTime::utc(value))
}
