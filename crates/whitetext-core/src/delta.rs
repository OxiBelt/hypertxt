//! Delta encoding in HTTP (RFC 3229): the negotiation of instance
//! manipulations, without the encodings themselves.
//!
//! A client that holds an instance of a resource asks for a delta from it
//! with `A-IM`, listing the instance manipulations it accepts (delta
//! codings such as `vcdiff`, and compressions), and `If-None-Match`,
//! listing the entity tags of the instances it holds. A server that can
//! compute a delta from one of them answers 226 (IM Used) with `IM`
//! naming the manipulations it applied, in order, and `Delta-Base` naming
//! the base instance (RFC 3229 §10.3); one that cannot answer an `A-IM`
//! it refuses entirely answers 406 (Not Acceptable).
//!
//! The delta codings (`vcdiff`, `diffe`, `gdiff`) and compressions are
//! formats the application computes and applies; whitetext implements
//! neither. Its cache knows no instance manipulation, so it never stores
//! a 226 response (RFC 3229 §10.6) and keeps to `no-store` when a response
//! also has the `im` directive (§10.8.2). With the `cache` feature,
//! [`retain`] reads the `retain` hint of a response (§10.8.1), how long
//! the server keeps its instance as a base.
//!
//! ```
//! use whitetext_core::delta::{self, AcceptIm, DeltaRequest, Im};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! let mut headers = HeaderMap::new();
//! let accept = AcceptIm::parse(b"vcdiff, diffe;q=0.5, gzip").unwrap();
//! delta::ask(&mut headers, &accept, &[b"\"v1\""]).unwrap();
//!
//! // The server sees the request.
//! let request = DeltaRequest::from_headers(&headers).unwrap().unwrap();
//! assert_eq!(request.accept.preferred_delta(&["diffe", "vcdiff"]), Some("vcdiff"));
//! let im = Im::parse(b"vcdiff").unwrap();
//! let head = delta::im_used(&im, b"\"v2\"", Some(b"\"v1\"")).unwrap();
//! assert_eq!(head.status.as_u16(), 226);
//! ```

#[cfg(feature = "cache")]
mod retain;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "cache")]
pub use retain::{Retain, retain};

use crate::syntax::{
    is_entity_tag, quoted_end, qvalue, split_entity_tags, split_list, trim_ows, write_qvalue,
};
use crate::token::{is_tchar, is_token};
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

/// `vcdiff`, the delta format of RFC 3284.
pub const VCDIFF: &str = "vcdiff";
/// `diffe`, the output of `diff -e`.
pub const DIFFE: &str = "diffe";
/// `gdiff`, the GDIFF format.
pub const GDIFF: &str = "gdiff";
/// `gzip`, as the content coding.
pub const GZIP: &str = "gzip";
/// `deflate`, as the content coding.
pub const DEFLATE: &str = "deflate";
/// `range`: a range selection, reported with `Content-Range`.
pub const RANGE: &str = "range";
/// `identity`: no manipulation, only in `A-IM`.
pub const IDENTITY: &str = "identity";

/// The `If-None-Match` field (RFC 9110 §13.1.2).
const IF_NONE_MATCH: HeaderName = HeaderName::from_static("if-none-match");
/// The `ETag` field (RFC 9110 §8.8.3).
const ETAG: HeaderName = HeaderName::from_static("etag");

/// A field value of RFC 3229 that is not valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidDelta;

impl fmt::Display for InvalidDelta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid delta encoding field")
    }
}

impl core::error::Error for InvalidDelta {}

/// An `instance-manipulation` (RFC 3229 §10.1): a name, compared without
/// regard to case and kept in lowercase, and its parameters.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InstanceManipulation {
    name: String,
    /// Names in lowercase; values as written (a token or a
    /// quoted-string).
    params: Vec<(String, Option<String>)>,
}

impl InstanceManipulation {
    /// An instance manipulation without parameters; `name` must be a
    /// token.
    pub fn new(name: &str) -> Result<Self, InvalidDelta> {
        if !is_token(name.as_bytes()) {
            return Err(InvalidDelta);
        }
        Ok(Self {
            name: name.to_ascii_lowercase(),
            params: Vec::new(),
        })
    }

    /// The name, in lowercase.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `self` with the parameter `name`, a token, and its `value`, a
    /// token or a quoted-string as written (`imparams`, RFC 3229 §10.1);
    /// `q` is not a parameter name.
    pub fn with_param(mut self, name: &str, value: Option<&str>) -> Result<Self, InvalidDelta> {
        let valid_value = value.is_none_or(|value| {
            let bytes = value.as_bytes();
            is_token(bytes)
                || (bytes.first() == Some(&b'"') && quoted_end(bytes) == Some(bytes.len()))
        });
        if !is_token(name.as_bytes()) || name.eq_ignore_ascii_case("q") || !valid_value {
            return Err(InvalidDelta);
        }
        self.params
            .push((name.to_ascii_lowercase(), value.map(String::from)));
        Ok(self)
    }

    /// The parameters: names in lowercase, values raw as written (a
    /// quoted-string keeps its quotes and escapes).
    pub fn params(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.params
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_deref()))
    }

    /// Whether this is a delta coding, which takes a base instance: any
    /// manipulation but the compressions, `range` and `identity`, since
    /// RFC 3229 §10.1 counts any other token (`vcdiff`, `diffe`, `gdiff`,
    /// and unknown ones such as `*`) as one.
    pub fn is_delta_coding(&self) -> bool {
        !matches!(self.name.as_str(), GZIP | DEFLATE | RANGE | IDENTITY)
    }

    /// Reads one list element; with `weighted`, a `q` parameter is
    /// returned as the weight instead (`A-IM`), and refused otherwise.
    fn parse(bytes: &[u8], weighted: bool) -> Result<(Self, u16), InvalidDelta> {
        let mut parts = Params::new(bytes);
        let name = parts.next_name().ok_or(InvalidDelta)?;
        let mut manipulation = Self::new(name)?;
        let mut weight = None;
        while let Some((name, value)) = parts.next_param()? {
            // The weight comes last.
            if weight.is_some() {
                return Err(InvalidDelta);
            }
            if name == "q" {
                // No `imparam` may be named `q` (RFC 3229 §10.1).
                if !weighted {
                    return Err(InvalidDelta);
                }
                weight = Some(qvalue(value.ok_or(InvalidDelta)?.as_bytes()).ok_or(InvalidDelta)?);
            } else {
                manipulation.params.push((name, value.map(String::from)));
            }
        }
        Ok((manipulation, weight.unwrap_or(1000)))
    }

    fn write(&self, out: &mut String) {
        out.push_str(&self.name);
        for (name, value) in &self.params {
            out.push(';');
            out.push_str(name);
            if let Some(value) = value {
                out.push('=');
                out.push_str(value);
            }
        }
    }
}

/// The parts of a list element: a token, then `;`-separated parameters.
struct Params<'a> {
    rest: &'a [u8],
}

impl<'a> Params<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: trim_ows(bytes),
        }
    }

    fn token(&mut self) -> Option<&'a str> {
        let end = self
            .rest
            .iter()
            .position(|&b| !is_tchar(b))
            .unwrap_or(self.rest.len());
        let (token, rest) = self.rest.split_at(end);
        self.rest = trim_ows(rest);
        (end > 0).then(|| core::str::from_utf8(token).ok())?
    }

    fn next_name(&mut self) -> Option<&'a str> {
        self.token()
    }

    /// The next `;name[=value]`, or `None` at the end. No whitespace may
    /// surround the `=` (RFC 9110 §5.6.6).
    fn next_param(&mut self) -> Result<Option<Param<'a>>, InvalidDelta> {
        let Some(rest) = self.rest.strip_prefix(b";") else {
            return if self.rest.is_empty() {
                Ok(None)
            } else {
                Err(InvalidDelta)
            };
        };
        self.rest = trim_ows(rest);
        let end = self
            .rest
            .iter()
            .position(|&b| !is_tchar(b))
            .unwrap_or(self.rest.len());
        let (name, rest) = self.rest.split_at(end);
        let name = core::str::from_utf8(name)
            .ok()
            .filter(|name| !name.is_empty())
            .ok_or(InvalidDelta)?
            .to_ascii_lowercase();
        let Some(rest) = rest.strip_prefix(b"=") else {
            self.rest = trim_ows(rest);
            return Ok(Some((name, None)));
        };
        let end = if rest.first() == Some(&b'"') {
            quoted_end(rest).ok_or(InvalidDelta)?
        } else {
            rest.iter()
                .position(|&b| !is_tchar(b))
                .unwrap_or(rest.len())
        };
        if end == 0 {
            return Err(InvalidDelta);
        }
        let value = core::str::from_utf8(&rest[..end]).map_err(|_| InvalidDelta)?;
        self.rest = trim_ows(&rest[end..]);
        Ok(Some((name, Some(value))))
    }
}

/// A parameter: its name in lowercase and its raw value.
type Param<'a> = (String, Option<&'a str>);

/// The `A-IM` field (RFC 3229 §10.5.3): the instance manipulations a
/// client accepts, with weights in thousandths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptIm {
    entries: Vec<(InstanceManipulation, u16)>,
}

impl AcceptIm {
    /// The field for `entries`: manipulations and their weights, in
    /// thousandths from 0 to 1000.
    pub fn new(
        entries: impl IntoIterator<Item = (InstanceManipulation, u16)>,
    ) -> Result<Self, InvalidDelta> {
        let entries: Vec<_> = entries.into_iter().collect();
        if entries.is_empty() || entries.iter().any(|(_, q)| *q > 1000) {
            return Err(InvalidDelta);
        }
        Ok(Self { entries })
    }

    /// Parses a field value; empty list elements are skipped (RFC 9110
    /// §5.6.1).
    pub fn parse(value: &[u8]) -> Result<Self, InvalidDelta> {
        let mut entries = Vec::new();
        for item in split_list(value).ok_or(InvalidDelta)? {
            if !trim_ows(item).is_empty() {
                entries.push(InstanceManipulation::parse(item, true)?);
            }
        }
        Self::new(entries)
    }

    /// The field from all `A-IM` lines of `headers`; `Ok(None)` without
    /// one.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidDelta> {
        let mut entries = Vec::new();
        for value in headers.get_all(HeaderName::A_IM) {
            // A line of empty elements adds nothing (RFC 9110 §5.6.1).
            if !is_empty_list(value.as_bytes()) {
                entries.extend(Self::parse(value.as_bytes())?.entries);
            }
        }
        Ok((!entries.is_empty()).then_some(Self { entries }))
    }

    /// The manipulations and their weights, as listed.
    pub fn entries(&self) -> impl Iterator<Item = (&InstanceManipulation, u16)> {
        self.entries.iter().map(|(im, q)| (im, *q))
    }

    /// The weight of the manipulation `name`: as listed (the first time),
    /// 1000 for an unlisted `identity`, and 0 for others (RFC 3229
    /// §10.5.3).
    pub fn weight(&self, name: &str) -> u16 {
        self.entries
            .iter()
            .find(|(im, _)| im.name.eq_ignore_ascii_case(name))
            .map_or(
                if name.eq_ignore_ascii_case(IDENTITY) {
                    1000
                } else {
                    0
                },
                |(_, q)| *q,
            )
    }

    /// Whether the manipulation `name` is acceptable: its weight is not
    /// 0.
    pub fn accepts(&self, name: &str) -> bool {
        self.weight(name) > 0
    }

    /// Whether some delta coding is acceptable.
    pub fn wants_delta(&self) -> bool {
        self.entries
            .iter()
            .any(|(im, q)| im.is_delta_coding() && *q > 0)
    }

    /// The acceptable delta coding among `supported` (the server's, in
    /// its order of preference) with the highest weight; the server's
    /// order breaks ties.
    pub fn preferred_delta<'a>(&self, supported: &[&'a str]) -> Option<&'a str> {
        let mut best: Option<(&'a str, u16)> = None;
        for &name in supported {
            let is_delta = InstanceManipulation::new(name).is_ok_and(|im| im.is_delta_coding());
            let weight = self.weight(name);
            if is_delta && weight > 0 && best.is_none_or(|(_, q)| weight > q) {
                best = Some((name, weight));
            }
        }
        best.map(|(name, _)| name)
    }

    /// The field value.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut value = String::new();
        for (i, (im, q)) in self.entries.iter().enumerate() {
            if i > 0 {
                value.push_str(", ");
            }
            im.write(&mut value);
            if *q != 1000 {
                value.push_str(";q=");
                write_qvalue(*q, &mut value);
            }
        }
        header_value(value)
    }
}

/// The `IM` field (RFC 3229 §10.5.2): the manipulations applied to the
/// instance in a response, in the order applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Im {
    manipulations: Vec<InstanceManipulation>,
}

impl Im {
    /// The field for `manipulations`, which must not be empty or hold
    /// `identity`, which only `A-IM` names.
    pub fn new(
        manipulations: impl IntoIterator<Item = InstanceManipulation>,
    ) -> Result<Self, InvalidDelta> {
        let manipulations: Vec<_> = manipulations.into_iter().collect();
        if manipulations.is_empty() || manipulations.iter().any(|im| im.name == IDENTITY) {
            return Err(InvalidDelta);
        }
        Ok(Self { manipulations })
    }

    /// Parses a field value.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidDelta> {
        let mut manipulations = Vec::new();
        for item in split_list(value).ok_or(InvalidDelta)? {
            if !trim_ows(item).is_empty() {
                manipulations.push(InstanceManipulation::parse(item, false)?.0);
            }
        }
        Self::new(manipulations)
    }

    /// The field from all `IM` lines of `headers`; `Ok(None)` without
    /// one.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidDelta> {
        let mut manipulations = Vec::new();
        for value in headers.get_all(HeaderName::IM) {
            if !is_empty_list(value.as_bytes()) {
                manipulations.extend(Self::parse(value.as_bytes())?.manipulations);
            }
        }
        Ok((!manipulations.is_empty()).then_some(Self { manipulations }))
    }

    /// The manipulations, in the order applied.
    pub fn manipulations(&self) -> &[InstanceManipulation] {
        &self.manipulations
    }

    /// The delta coding applied, if any.
    pub fn delta_coding(&self) -> Option<&InstanceManipulation> {
        self.manipulations.iter().find(|im| im.is_delta_coding())
    }

    /// The field value.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut value = String::new();
        for (i, im) in self.manipulations.iter().enumerate() {
            if i > 0 {
                value.push_str(", ");
            }
            im.write(&mut value);
        }
        header_value(value)
    }
}

/// A request for a delta-encoded response, as a server sees it: an
/// `A-IM` that accepts a delta coding, and the entity tags of the base
/// instances the client holds, from `If-None-Match` (RFC 3229 §10.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaRequest {
    /// The manipulations the client accepts.
    pub accept: AcceptIm,
    /// The strong entity tags of the client's instances, as written.
    /// Weak ones are left out: a delta needs the exact bytes of its base.
    pub bases: Vec<Vec<u8>>,
}

impl DeltaRequest {
    /// Reads the request fields: `Ok(None)` when they do not ask for a
    /// delta (no `A-IM` with a delta coding, or no strong entity tag in
    /// `If-None-Match`), `Err` for an invalid `A-IM`, or an invalid
    /// `If-None-Match` with an `A-IM` that asks for a delta.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidDelta> {
        let Some(accept) = AcceptIm::from_headers(headers)? else {
            return Ok(None);
        };
        if !accept.wants_delta() {
            return Ok(None);
        }
        let mut bases = Vec::new();
        let mut any = false;
        for value in headers.get_all(IF_NONE_MATCH) {
            for item in split_entity_tags(value.as_bytes()).ok_or(InvalidDelta)? {
                match trim_ows(item) {
                    b"" => {}
                    // `*` stands alone (RFC 9110 §13.1.2).
                    b"*" if !any => any = true,
                    tag if is_entity_tag(tag) && !any => {
                        if !tag.starts_with(b"W/") {
                            bases.push(tag.to_vec());
                        }
                    }
                    _ => return Err(InvalidDelta),
                }
            }
        }
        if any && !bases.is_empty() {
            return Err(InvalidDelta);
        }
        if bases.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self { accept, bases }))
    }
}

/// Adds to a request's `headers` the fields that ask for a delta from
/// the instances whose strong entity tags are `bases`: `A-IM` and
/// `If-None-Match` (RFC 3229 §10.5.3 requires the latter with a delta
/// coding). Replaces any such fields.
pub fn ask(
    headers: &mut HeaderMap,
    accept: &AcceptIm,
    bases: &[&[u8]],
) -> Result<(), InvalidDelta> {
    if bases.is_empty() || !bases.iter().all(|tag| is_strong(tag)) {
        return Err(InvalidDelta);
    }
    headers.insert(HeaderName::A_IM, accept.to_header_value());
    headers.insert(IF_NONE_MATCH, header_value(join(bases)));
    Ok(())
}

/// The head of a 226 (IM Used) answer to a `GET` (RFC 3229 §10.4.1):
/// `ETag` with `etag`, the entity tag of the current instance, which a
/// 226 must carry; `IM`; and, exactly when `im` holds a delta coding,
/// `Delta-Base` with `base`, the strong entity tag of the base instance
/// (§10.5.1 requires it when the request listed more than one; this
/// always sends it, as the RFC advises). The application adds the body.
pub fn im_used(im: &Im, etag: &[u8], base: Option<&[u8]>) -> Result<ResponseHead, InvalidDelta> {
    if !is_entity_tag(etag) || base.is_some() != im.delta_coding().is_some() {
        return Err(InvalidDelta);
    }
    let mut head = ResponseHead::new(StatusCode::IM_USED);
    head.headers.insert(ETAG, header_value(join(&[etag])));
    head.headers.insert(HeaderName::IM, im.to_header_value());
    if let Some(base) = base {
        if !is_strong(base) {
            return Err(InvalidDelta);
        }
        head.headers
            .insert(HeaderName::DELTA_BASE, header_value(join(&[base])));
    }
    Ok(head)
}

/// The `Delta-Base` of a response, if any: an entity tag (one field
/// line, with optional whitespace around it).
pub fn delta_base(headers: &HeaderMap) -> Result<Option<&[u8]>, InvalidDelta> {
    let mut values = headers.get_all(HeaderName::DELTA_BASE);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let tag = trim_ows(value.as_bytes());
    if values.next().is_some() || !is_entity_tag(tag) {
        return Err(InvalidDelta);
    }
    Ok(Some(tag))
}

/// The head of a 406 (Not Acceptable) answer to an `A-IM` that refuses
/// every manipulation the server could apply, `identity` included.
pub fn not_acceptable() -> ResponseHead {
    ResponseHead::new(StatusCode::NOT_ACCEPTABLE)
}

/// Whether `tag` is a strong entity tag.
fn is_strong(tag: &[u8]) -> bool {
    is_entity_tag(tag) && !tag.starts_with(b"W/")
}

/// Whether a list field value has no elements.
fn is_empty_list(value: &[u8]) -> bool {
    split_list(value).is_some_and(|items| items.iter().all(|item| trim_ows(item).is_empty()))
}

fn join(tags: &[&[u8]]) -> String {
    let mut value = String::new();
    for (i, tag) in tags.iter().enumerate() {
        if i > 0 {
            value.push_str(", ");
        }
        // Entity tags are checked to be ASCII.
        value.push_str(core::str::from_utf8(tag).unwrap_or_default());
    }
    value
}

/// A field value from text built of checked parts.
fn header_value(value: String) -> HeaderValue {
    HeaderValue::from_vec(value.into_bytes())
        .unwrap_or_else(|_| unreachable!("checked parts make a valid field value"))
}

#[cfg(test)]
mod tests;
