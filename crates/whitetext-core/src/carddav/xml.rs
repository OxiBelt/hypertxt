//! Element helpers for the `CARDDAV:` namespace, the counterparts of those
//! of `webdav::body` for `DAV:`.

use super::is_carddav;
use crate::webdav::BodyError;
use crate::webdav::xml::{self, Element, Limits, Name};

/// Parses `body` and checks that its root is `CARDDAV:<root>`.
pub(crate) fn parse_root(
    body: &[u8],
    limits: &Limits,
    root: &'static str,
) -> Result<Element, BodyError> {
    let element = xml::parse(body, limits)?;
    expect(&element, root)?;
    Ok(element)
}

/// Checks that `element` is `CARDDAV:<local>`.
pub(crate) fn expect(element: &Element, local: &'static str) -> Result<(), BodyError> {
    if is_carddav(&element.name, local) {
        Ok(())
    } else {
        Err(BodyError::Invalid(local))
    }
}

/// The only `CARDDAV:<local>` child of `element`, if any: a second one is
/// an error.
pub(crate) fn single<'e>(
    element: &'e Element,
    local: &'static str,
) -> Result<Option<&'e Element>, &'static str> {
    let mut found = element.elements().filter(|e| is_carddav(&e.name, local));
    let first = found.next();
    if found.next().is_some() {
        return Err(local);
    }
    Ok(first)
}

/// The `CARDDAV:<local>` child of `element`, which must be there, once.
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

/// Whether `name` is a vCard property name with an optional group, such
/// as `TEL` or `X-ABC.TEL` (RFC 6350 §3.3, RFC 6352 §10.4.2).
pub(crate) fn is_property_name(name: &str) -> bool {
    use crate::content_line::is_name;
    match name.split_once('.') {
        Some((group, name)) => is_name(group) && is_name(name),
        None => is_name(name),
    }
}

/// The `name` attribute of `element`, a vCard property name with an
/// optional group, put in upper case.
pub(crate) fn property_name(element: &Element) -> Option<alloc::string::String> {
    attribute(element, "name")
        .filter(|name| is_property_name(name))
        .map(str::to_ascii_uppercase)
}
