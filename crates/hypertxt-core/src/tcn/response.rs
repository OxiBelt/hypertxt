//! The response side of RFC 2295: `TCN`, `Variant-Vary`, structured
//! entity tags, and list and choice responses.

use alloc::string::String;
use alloc::vec::Vec;

use super::{Extension, InvalidTcn, header_value, is_neighbor};
use crate::syntax::{is_entity_tag, split_list, trim_ows};
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

/// The `Vary` field (RFC 9110 §12.5.5).
const VARY: HeaderName = HeaderName::from_static("vary");
/// The `ETag` field (RFC 9110 §8.8.3).
const ETAG: HeaderName = HeaderName::from_static("etag");
/// The `Content-Location` field (RFC 9110 §8.7).
const CONTENT_LOCATION: HeaderName = HeaderName::from_static("content-location");

/// The type of a transparently negotiated response (`response-type`,
/// RFC 2295 §8.5, §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponseType {
    /// `list`: the variant list, without variant data.
    List,
    /// `choice`: the best variant, chosen by the server.
    Choice,
    /// `adhoc`: anything else, for compatibility with a broken client.
    Adhoc,
}

/// A server-side override directive (RFC 2295 §8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServerOverride {
    /// `re-choose`: the user agent should choose again from the
    /// `Alternates` the response must carry.
    ReChoose,
    /// `keep`: the user agent should use the response as it is.
    Keep,
}

/// The `TCN` response field (RFC 2295 §8.5), which marks a response from
/// a transparently negotiated resource.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Tcn {
    response_type: Option<ResponseType>,
    server_override: Option<ServerOverride>,
    extensions: Vec<Extension>,
}

impl Tcn {
    /// A field with a response type and a server-side override, each
    /// optional.
    pub fn new(
        response_type: Option<ResponseType>,
        server_override: Option<ServerOverride>,
    ) -> Self {
        Self {
            response_type,
            server_override,
            extensions: Vec::new(),
        }
    }

    /// `self` with an extension (`tcn-extension`), which clients ignore
    /// when they do not know it; one that reads as a response type or an
    /// override is refused.
    pub fn with_extension(mut self, extension: Extension) -> Result<Self, InvalidTcn> {
        if extension.value().is_none() && known(extension.name()).is_some() {
            return Err(InvalidTcn);
        }
        self.extensions.push(extension);
        Ok(self)
    }

    /// Parses one field value; two different response types or
    /// overrides are refused, a repeated one is not.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidTcn> {
        let mut tcn = Self::default();
        tcn.push(value)?;
        Ok(tcn)
    }

    /// Reads every `TCN` line of `headers` as one list. A field with no
    /// elements is still a `TCN` field, which marks the resource as
    /// negotiated.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidTcn> {
        let mut tcn = None;
        for value in headers.get_all(HeaderName::TCN) {
            tcn.get_or_insert_with(Self::default)
                .push(value.as_bytes())?;
        }
        Ok(tcn)
    }

    fn push(&mut self, value: &[u8]) -> Result<(), InvalidTcn> {
        for item in split_list(value).ok_or(InvalidTcn)? {
            let item = trim_ows(item);
            if item.is_empty() {
                continue;
            }
            let extension = Extension::parse(item)?;
            let element = match extension.value() {
                None => known(extension.name()),
                Some(_) => None,
            };
            match element {
                Some(Known::Type(response_type))
                    if self
                        .response_type
                        .is_none_or(|known| known == response_type) =>
                {
                    self.response_type = Some(response_type);
                }
                Some(Known::Override(server_override))
                    if self
                        .server_override
                        .is_none_or(|known| known == server_override) =>
                {
                    self.server_override = Some(server_override);
                }
                Some(_) => return Err(InvalidTcn),
                None => self.extensions.push(extension),
            }
        }
        Ok(())
    }

    /// The response type, if any.
    pub fn response_type(&self) -> Option<ResponseType> {
        self.response_type
    }

    /// The server-side override, if any.
    pub fn server_override(&self) -> Option<ServerOverride> {
        self.server_override
    }

    /// The extensions, in order.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The field value.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut parts: Vec<String> = Vec::new();
        if let Some(response_type) = self.response_type {
            parts.push(String::from(match response_type {
                ResponseType::List => "list",
                ResponseType::Choice => "choice",
                ResponseType::Adhoc => "adhoc",
            }));
        }
        if let Some(server_override) = self.server_override {
            parts.push(String::from(match server_override {
                ServerOverride::ReChoose => "re-choose",
                ServerOverride::Keep => "keep",
            }));
        }
        for extension in &self.extensions {
            let mut part = String::new();
            extension.write(&mut part);
            parts.push(part);
        }
        header_value(parts.join(", "))
    }
}

enum Known {
    Type(ResponseType),
    Override(ServerOverride),
}

fn known(name: &str) -> Option<Known> {
    Some(match name {
        "list" => Known::Type(ResponseType::List),
        "choice" => Known::Type(ResponseType::Choice),
        "adhoc" => Known::Type(ResponseType::Adhoc),
        "re-choose" => Known::Override(ServerOverride::ReChoose),
        "keep" => Known::Override(ServerOverride::Keep),
        _ => return None,
    })
}

/// The `Variant-Vary` field of a choice response (RFC 2295 §8.6): the
/// `Vary` of the variant data it carries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum VariantVary {
    /// `*`.
    Any,
    /// The field names, of which there must be at least one.
    Fields(Vec<HeaderName>),
}

impl VariantVary {
    /// Parses one field value.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidTcn> {
        let mut vary = None;
        push_vary(&mut vary, value)?;
        vary.ok_or(InvalidTcn)
    }

    /// Reads every `Variant-Vary` line of `headers` as one list:
    /// `Ok(None)` when there is none, or only empty ones; `Err` for `*`
    /// with field names.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidTcn> {
        let mut vary = None;
        for value in headers.get_all(HeaderName::VARIANT_VARY) {
            push_vary(&mut vary, value.as_bytes())?;
        }
        Ok(vary)
    }

    /// The field value; `Err` for no field names.
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidTcn> {
        match self {
            Self::Any => Ok(HeaderValue::from_static("*")),
            Self::Fields(names) if names.is_empty() => Err(InvalidTcn),
            Self::Fields(names) => {
                let names: Vec<&str> = names.iter().map(HeaderName::as_str).collect();
                Ok(header_value(names.join(", ")))
            }
        }
    }
}

fn push_vary(vary: &mut Option<VariantVary>, value: &[u8]) -> Result<(), InvalidTcn> {
    for item in split_list(value).ok_or(InvalidTcn)? {
        match (trim_ows(item), &mut *vary) {
            (b"", _) => {}
            (b"*", None) => *vary = Some(VariantVary::Any),
            (b"*", Some(_)) | (_, Some(VariantVary::Any)) => return Err(InvalidTcn),
            (name, fields) => {
                let name = HeaderName::from_bytes(name).map_err(|_| InvalidTcn)?;
                match fields {
                    Some(VariantVary::Fields(names)) => names.push(name),
                    _ => *fields = Some(VariantVary::Fields(alloc::vec![name])),
                }
            }
        }
    }
    Ok(())
}

/// Whether `text` is a variant list validator (RFC 2295 §9.1) that fits
/// an entity tag: one or more `etagc` characters, without `;` and, so
/// that it reads the same as a quoted-string, without `\`.
fn is_validator(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| (b == 0x21 || (0x23..=0x7e).contains(&b)) && b != b';' && b != b'\\')
}

/// The structured entity tag (RFC 2295 §9.2) of the normal entity tag
/// `etag` and the variant list validator `validator`: `"etag"` and
/// `vlv` make `"etag;vlv"`, and `W/"etag"` makes `W/"etag;vlv"`.
pub fn structured_etag(etag: &[u8], validator: &str) -> Result<Vec<u8>, InvalidTcn> {
    if !is_entity_tag(etag) || !is_validator(validator) {
        return Err(InvalidTcn);
    }
    let mut tag = Vec::with_capacity(etag.len() + validator.len() + 1);
    tag.extend_from_slice(&etag[..etag.len() - 1]);
    tag.push(b';');
    tag.extend_from_slice(validator.as_bytes());
    tag.push(b'"');
    Ok(tag)
}

/// Splits a structured entity tag into its normal entity tag and its
/// variant list validator, at the last `;` (RFC 2295 §9.2: the normal
/// tag of `"a;b;c;;1234"` is `"a;b;c;"`). `None` for an entity tag
/// that is not structured.
pub fn split_structured(tag: &[u8]) -> Option<(Vec<u8>, &str)> {
    if !is_entity_tag(tag) {
        return None;
    }
    let opaque_end = tag.len() - 1;
    let semicolon = tag[..opaque_end].iter().rposition(|&b| b == b';')?;
    let validator = core::str::from_utf8(&tag[semicolon + 1..opaque_end]).ok()?;
    if !is_validator(validator) {
        return None;
    }
    let mut normal = tag[..semicolon].to_vec();
    normal.push(b'"');
    Some((normal, validator))
}

/// The head of a 506 (Variant Also Negotiates) answer: the chosen
/// variant is itself transparently negotiated, a configuration error of
/// the origin server (RFC 2295 §8.1).
pub fn variant_also_negotiates() -> ResponseHead {
    ResponseHead::new(StatusCode::VARIANT_ALSO_NEGOTIATES)
}

/// The variant list of a negotiable resource, as an origin server sends
/// it: the `Alternates` field value, its validator and the `Vary` that
/// list and choice responses carry for HTTP/1.1 caches (RFC 2295 §10.1,
/// §10.2; `*` or the request fields the choice depends on, §10.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariantList {
    alternates: HeaderValue,
    validator: String,
    vary: HeaderValue,
    /// `vary`, parsed.
    varies: VariantVary,
}

impl VariantList {
    /// A variant list; `alternates` must not be empty, `vary` must be a
    /// `Vary` value (`*` or field names), and `validator` a variant list
    /// validator that fits an entity tag (no `;`, `"` or `\`).
    pub fn new(
        alternates: HeaderValue,
        validator: &str,
        vary: HeaderValue,
    ) -> Result<Self, InvalidTcn> {
        let varies = VariantVary::parse(vary.as_bytes())?;
        if trim_ows(alternates.as_bytes()).is_empty() || !is_validator(validator) {
            return Err(InvalidTcn);
        }
        Ok(Self {
            alternates,
            validator: String::from(validator),
            vary,
            varies,
        })
    }

    /// The `Alternates` field value.
    pub fn alternates(&self) -> &HeaderValue {
        &self.alternates
    }

    /// The variant list validator.
    pub fn validator(&self) -> &str {
        &self.validator
    }

    /// The head of a list response (RFC 2295 §10.1) with `status`, best
    /// 300 (Multiple Choices) or 200 for old HTTP/1.0 clients: `TCN:
    /// list`, `Alternates`, `Vary` and, given the normal entity tag
    /// `etag` of the list response, its structured `ETag`. The
    /// application adds a body, except for `HEAD`, from which the user
    /// can pick a variant by hand.
    pub fn list(
        &self,
        status: StatusCode,
        etag: Option<&[u8]>,
    ) -> Result<ResponseHead, InvalidTcn> {
        if !is_negotiated_status(status) {
            return Err(InvalidTcn);
        }
        let mut head = ResponseHead::new(status);
        let tcn = Tcn::new(Some(ResponseType::List), None);
        head.headers.insert(HeaderName::TCN, tcn.to_header_value());
        head.headers
            .insert(HeaderName::ALTERNATES, self.alternates.clone());
        head.headers.insert(VARY, self.vary.clone());
        if let Some(etag) = etag {
            let tag = structured_etag(etag, &self.validator)?;
            head.headers.insert(ETAG, header_value_bytes(tag));
        }
        Ok(head)
    }

    /// Turns `variant`, the response of the chosen variant resource at
    /// `location`, into a choice response (RFC 2295 §10.2, steps 3 and 4
    /// of an origin server): `TCN: choice`, `Content-Location`, a
    /// `Variant-Vary` for each `Vary` of the variant, `Alternates` when
    /// `with_list` (which
    /// [`Negotiate::wants_variant_list`](super::Negotiate::wants_variant_list)
    /// requires) or for `re-choose`, a `Vary` with this list's fields and
    /// the variant's (RFC 9110 §12.5.5 needs both for HTTP/1.1 caches),
    /// and the variant's `ETag` made structured. Expires (step f) is left
    /// to the application.
    ///
    /// A choice response may only carry a neighboring variant (§10.2), so
    /// `location` must be relative to the request URI and one path
    /// segment, such as `paper.1` or `paper.1?q=1`; this also keeps
    /// `Content-Location` from naming another resource (§14.2).
    ///
    /// When `variant` carries a `TCN` field, the variant negotiates too,
    /// and the answer is the 506 head of [`variant_also_negotiates`]
    /// instead; the application then drops the variant's body.
    /// `Err` for a 1xx or 304 `variant`, a `location` that is not a
    /// neighbor, an invalid `Vary` or an `ETag` that is not one entity
    /// tag; the variant is consumed either way.
    pub fn choice(
        &self,
        mut variant: ResponseHead,
        location: &str,
        with_list: bool,
        server_override: Option<ServerOverride>,
    ) -> Result<ResponseHead, InvalidTcn> {
        if !is_negotiated_status(variant.status) || !is_neighbor(location) {
            return Err(InvalidTcn);
        }
        if variant.headers.contains(HeaderName::TCN) {
            return Ok(variant_also_negotiates());
        }
        let headers = &mut variant.headers;
        let tag = {
            let mut tags = headers.get_all(ETAG);
            match (tags.next(), tags.next()) {
                (None, _) => None,
                (Some(tag), None) => {
                    Some(structured_etag(trim_ows(tag.as_bytes()), &self.validator)?)
                }
                (Some(_), Some(_)) => return Err(InvalidTcn),
            }
        };
        let mut variant_vary = None;
        for vary in headers.get_all(VARY) {
            push_vary(&mut variant_vary, vary.as_bytes())?;
        }
        let vary = match (&self.varies, variant_vary) {
            (_, None) => self.vary.clone(),
            (VariantVary::Any, _) | (_, Some(VariantVary::Any)) => HeaderValue::from_static("*"),
            (VariantVary::Fields(own), Some(VariantVary::Fields(theirs))) => {
                let mut names = own.clone();
                for name in theirs {
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                VariantVary::Fields(names).to_header_value()?
            }
        };
        let tcn = Tcn::new(Some(ResponseType::Choice), server_override);
        headers.insert(HeaderName::TCN, tcn.to_header_value());
        let location = HeaderValue::from_bytes(location.as_bytes()).map_err(|_| InvalidTcn)?;
        headers.insert(CONTENT_LOCATION, location);
        for vary in headers.remove(VARY) {
            headers.append(HeaderName::VARIANT_VARY, vary);
        }
        headers.remove(HeaderName::ALTERNATES);
        if with_list || server_override == Some(ServerOverride::ReChoose) {
            headers.insert(HeaderName::ALTERNATES, self.alternates.clone());
        }
        headers.insert(VARY, vary);
        if let Some(tag) = tag {
            headers.insert(ETAG, header_value_bytes(tag));
        }
        Ok(variant)
    }
}

/// Whether a response with `status` is one RFC 2295 types (§10): not
/// 1xx, and not 304, which is shortened from one.
fn is_negotiated_status(status: StatusCode) -> bool {
    !status.is_informational() && status != StatusCode::NOT_MODIFIED
}

fn header_value_bytes(bytes: Vec<u8>) -> HeaderValue {
    HeaderValue::from_vec(bytes)
        .unwrap_or_else(|_| unreachable!("checked parts make a valid field value"))
}
