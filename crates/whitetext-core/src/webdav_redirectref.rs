//! Redirect reference resources (RFC 4437), without I/O.
//!
//! A redirect reference is a resource that answers every request with a
//! redirection (302 Found, or 301 Moved Permanently for a permanent one)
//! to its target, with `Location` and the `Redirect-Ref` field
//! ([`redirect_head`]), unless the request carries `Apply-To-Redirect-Ref:
//! T` ([`parse_apply_to_redirect_ref`]): then the request applies to the
//! reference itself, and `GET` and `PUT` fail with 403 (Forbidden), since
//! references have no body (§5). Its resource type is
//! `DAV:redirectref`, and its protected properties `DAV:reftarget` and
//! `DAV:redirect-lifetime` ([`Lifetime`]) are set by `MKREDIRECTREF`
//! ([`MkRedirectRef`]) and changed by `UPDATEREDIRECTREF`
//! ([`UpdateRedirectRef`]).
//!
//! In a 207 answer, a reference that the request does not apply to is a
//! response with the redirection status and `DAV:location`
//! ([`redirect_response`], §8). [`applies_to_members`] tells how
//! `Apply-To-Redirect-Ref` reaches the members a `Depth` request covers.
//! A target may be a relative reference, resolved against the URI of the
//! reference (§10, [`resolve_target`]); a reference in a leading path
//! segment redirects the whole request URI ([`location_with_remainder`],
//! §11). Servers advertise the extension with the [`REDIRECTREFS`]
//! compliance class (§16).

use alloc::borrow::Cow;
use alloc::string::{String, ToString};
use alloc::vec;

use crate::uri::Reference;
use crate::webdav::body::{BodyError, expect, href, parse_root, required, single, value_text};
use crate::webdav::xml::{Element, Limits, Name};
use crate::webdav::{ComplianceClass, InvalidValue, Response};
use crate::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

/// `redirectrefs`, the compliance class of resources that permit
/// redirect references (RFC 4437 §16).
pub const REDIRECTREFS: ComplianceClass = ComplianceClass::Token(Cow::Borrowed("redirectrefs"));
/// `DAV:redirectref`, the resource type of redirect references (§14.1).
pub const REDIRECTREF: Name = Name::dav("redirectref");
/// `DAV:reftarget` (§13.2), a protected property.
pub const REFTARGET: Name = Name::dav("reftarget");
/// `DAV:redirect-lifetime` (§13.1), a protected property.
pub const REDIRECT_LIFETIME: Name = Name::dav("redirect-lifetime");

/// `DAV:resource-must-be-null` (§6).
pub const RESOURCE_MUST_BE_NULL: Name = Name::dav("resource-must-be-null");
/// `DAV:parent-resource-must-be-non-null` (§6).
pub const PARENT_RESOURCE_MUST_BE_NON_NULL: Name = Name::dav("parent-resource-must-be-non-null");
/// `DAV:redirect-lifetime-supported` (§6).
pub const REDIRECT_LIFETIME_SUPPORTED: Name = Name::dav("redirect-lifetime-supported");
/// `DAV:legal-reftarget` (§6).
pub const LEGAL_REFTARGET: Name = Name::dav("legal-reftarget");
/// `DAV:new-redirectref`, a postcondition (§6).
pub const NEW_REDIRECTREF: Name = Name::dav("new-redirectref");
/// `DAV:must-be-redirectref` (§7).
pub const MUST_BE_REDIRECTREF: Name = Name::dav("must-be-redirectref");
/// `DAV:redirect-lifetime-update-supported` (§7).
pub const REDIRECT_LIFETIME_UPDATE_SUPPORTED: Name =
    Name::dav("redirect-lifetime-update-supported");
/// `DAV:redirectref-updated`, a postcondition (§7).
pub const REDIRECTREF_UPDATED: Name = Name::dav("redirectref-updated");

/// How long a redirection holds (RFC 4437 §13.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Lifetime {
    /// `DAV:permanent`: 301 (Moved Permanently).
    Permanent,
    /// `DAV:temporary`, the default: 302 (Found).
    #[default]
    Temporary,
}

impl Lifetime {
    /// The redirection status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Permanent => StatusCode::MOVED_PERMANENTLY,
            Self::Temporary => StatusCode::FOUND,
        }
    }

    /// Reads a `DAV:redirect-lifetime` element. A value other than
    /// `DAV:permanent` or `DAV:temporary` (§13.1 allows future ones)
    /// fails with `BodyError::Invalid("redirect-lifetime")`, which a
    /// server reports as [`REDIRECT_LIFETIME_SUPPORTED`].
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "redirect-lifetime")?;
        let permanent = element.dav_child("permanent").is_some();
        let temporary = element.dav_child("temporary").is_some();
        match (permanent, temporary) {
            (true, false) => Ok(Self::Permanent),
            (false, true) => Ok(Self::Temporary),
            _ => Err(BodyError::Invalid("redirect-lifetime")),
        }
    }

    /// The `DAV:redirect-lifetime` element.
    pub fn to_element(self) -> Element {
        let value = match self {
            Self::Permanent => "permanent",
            Self::Temporary => "temporary",
        };
        Element::new(REDIRECT_LIFETIME).with_child(Element::new(Name::dav(value)))
    }
}

/// Whether a server accepts `target` as a new `DAV:reftarget`: a URI or a
/// relative reference (RFC 4437 §6), but not the empty or fragment-only
/// reference, which would make the reference redirect to itself. That
/// refusal is this crate's policy; RFC 4437 allows any relative
/// reference, so [`reftarget`] reads one.
pub fn is_legal_target(target: &str) -> bool {
    !target.is_empty() && !target.starts_with('#') && Reference::parse(target.as_bytes()).is_ok()
}

/// The `DAV:reftarget` element for `target`.
pub fn reftarget_element(target: &str) -> Element {
    Element::new(REFTARGET).with_child(href(target))
}

/// Reads a `DAV:reftarget` element, such as a property value: the
/// target, as written, which must be a URI or a relative reference.
pub fn reftarget(element: &Element) -> Result<String, BodyError> {
    expect(element, "reftarget")?;
    let target = value_text(required(element, "href")?);
    if Reference::parse(target.as_bytes()).is_err() {
        return Err(BodyError::Invalid("reftarget"));
    }
    Ok(target)
}

/// Reads the `DAV:reftarget` of a request, which must be legal for a new
/// target ([`is_legal_target`]).
fn requested_target(element: &Element) -> Result<String, BodyError> {
    let target = reftarget(element)?;
    if !is_legal_target(&target) {
        return Err(BodyError::Invalid("reftarget"));
    }
    Ok(target)
}

/// A `MKREDIRECTREF` request body (RFC 4437 §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MkRedirectRef {
    /// The target, a URI or relative reference.
    pub target: String,
    /// The lifetime, if the request names one; [`Lifetime::Temporary`]
    /// otherwise.
    pub lifetime: Option<Lifetime>,
}

impl MkRedirectRef {
    /// Parses a `DAV:mkredirectref` body. An illegal target fails with
    /// `BodyError::Invalid("reftarget")`, which a server reports as
    /// [`LEGAL_REFTARGET`].
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let element = parse_root(body, limits, "mkredirectref")?;
        Ok(Self {
            target: requested_target(required(&element, "reftarget")?)?,
            lifetime: single(&element, "redirect-lifetime")?
                .map(Lifetime::from_element)
                .transpose()?,
        })
    }

    /// The lifetime the reference gets.
    pub fn effective_lifetime(&self) -> Lifetime {
        self.lifetime.unwrap_or_default()
    }

    /// The `DAV:mkredirectref` element.
    pub fn to_element(&self) -> Element {
        let mut root =
            Element::new(Name::dav("mkredirectref")).with_child(reftarget_element(&self.target));
        if let Some(lifetime) = self.lifetime {
            root = root.with_child(lifetime.to_element());
        }
        root
    }
}

/// An `UPDATEREDIRECTREF` request body (RFC 4437 §7): what to change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateRedirectRef {
    /// The new target, if it changes.
    pub target: Option<String>,
    /// The new lifetime, if it changes.
    pub lifetime: Option<Lifetime>,
}

impl UpdateRedirectRef {
    /// Parses a `DAV:updateredirectref` body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let element = parse_root(body, limits, "updateredirectref")?;
        Ok(Self {
            target: single(&element, "reftarget")?
                .map(requested_target)
                .transpose()?,
            lifetime: single(&element, "redirect-lifetime")?
                .map(Lifetime::from_element)
                .transpose()?,
        })
    }

    /// The `DAV:updateredirectref` element.
    pub fn to_element(&self) -> Element {
        let mut root = Element::new(Name::dav("updateredirectref"));
        if let Some(target) = &self.target {
            root = root.with_child(reftarget_element(target));
        }
        if let Some(lifetime) = self.lifetime {
            root = root.with_child(lifetime.to_element());
        }
        root
    }
}

/// Parses an `Apply-To-Redirect-Ref` field value (RFC 4437 §12.2): `T`
/// (apply the request to the reference itself) or `F`, without regard
/// to case as in the ABNF of RFC 2616 that RFC 4437 uses (and as
/// `Overwrite` is read).
pub fn parse_apply_to_redirect_ref(value: &[u8]) -> Result<bool, InvalidValue> {
    match value.trim_ascii() {
        b"T" | b"t" => Ok(true),
        b"F" | b"f" => Ok(false),
        _ => Err(InvalidValue),
    }
}

/// Whether a request applies to the redirect references among the
/// members its `Depth` covers, rather than answering for them with a
/// redirection, given whether it applies to the reference it was sent to
/// (`apply`, from `Apply-To-Redirect-Ref`). `PROPFIND` and `REPORT`
/// pass `apply` on to the members; every other method applies to member
/// references (RFC 4437 §8).
pub fn applies_to_members(method: &Method, apply: bool) -> bool {
    if *method == Method::PROPFIND || *method == Method::REPORT {
        apply
    } else {
        true
    }
}

/// Resolves `target` against `base`, the absolute URI of the reference
/// (or of its `DAV:href` in a 207 answer), as §10 says; fails if either
/// does not parse or `base` is not absolute.
pub fn resolve_target(target: &str, base: &str) -> Option<String> {
    let base = Reference::parse(base.as_bytes()).ok()?;
    base.scheme()?;
    let target = Reference::parse(target.as_bytes()).ok()?;
    Some(target.resolve(&base).ok()?.to_string())
}

/// The location for a request URI whose leading part, up to and including
/// a redirect reference, is replaced by `target` (an absolute URI), with
/// `remainder`, the rest of the request URI, concatenated (RFC 4437 §11).
/// The remainder's path goes after the target's path with one `/`
/// between them (a `/` that ends `target` is dropped before a remainder
/// that starts with one). The remainder's query or fragment, if it has
/// one, replaces the target's; otherwise the target's is kept.
pub fn location_with_remainder(target: &str, remainder: &str) -> String {
    let split = |uri: &'_ str| -> (usize, bool) {
        let at = uri.find(['?', '#']).unwrap_or(uri.len());
        (at, at < uri.len())
    };
    let (target_at, _) = split(target);
    let (remainder_at, remainder_has_tail) = split(remainder);
    let (path, target_tail) = target.split_at(target_at);
    let (more, remainder_tail) = remainder.split_at(remainder_at);
    let mut location = String::from(path);
    if !more.is_empty() {
        match (location.ends_with('/'), more.starts_with('/')) {
            (true, true) => {
                location.pop();
            }
            (false, false) => location.push('/'),
            _ => {}
        }
        location.push_str(more);
    }
    location.push_str(if remainder_has_tail {
        remainder_tail
    } else {
        target_tail
    });
    location
}

/// The head fields of a redirection from a reference (RFC 4437 §5,
/// §12.1): `Location` with `location` (the resolved target, with any
/// remainder of the request URI) and `Redirect-Ref` with the target as
/// stored. The status is [`Lifetime::status`]. Fails if a value cannot
/// be a field value.
pub fn redirect_head(location: &str, target: &str) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::LOCATION,
        HeaderValue::from_bytes(location.as_bytes()).ok()?,
    );
    headers.append(
        HeaderName::REDIRECT_REF,
        HeaderValue::from_bytes(target.as_bytes()).ok()?,
    );
    Some(headers)
}

/// The response for a redirect reference in a 207 answer that does not
/// apply to it: its redirection status and `DAV:location` (RFC 4437 §8,
/// §15).
pub fn redirect_response(reference: String, lifetime: Lifetime, location: String) -> Response {
    let mut response = Response::status(vec![reference], lifetime.status());
    response.location = Some(location);
    response
}

#[cfg(test)]
mod tests;
