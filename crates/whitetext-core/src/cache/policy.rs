//! Storing, reusing and revalidating responses (RFC 9111 §3, §4).

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use super::{CacheControl, MAX_DELTA_SECONDS, age, parse_date};
use crate::date::HttpDate;
use crate::etag::EntityTag;
use crate::field;
use crate::uri::Reference;
use crate::{
    HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri,
};

/// The status codes that are heuristically cacheable (RFC 9110 §15.1).
const HEURISTICALLY_CACHEABLE: [u16; 12] =
    [200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501];

/// Fields that are not stored (§3.1): those of the connection and those
/// specific to a proxy.
const NOT_STORED: [HeaderName; 9] = [
    HeaderName::CONNECTION,
    HeaderName::KEEP_ALIVE,
    HeaderName::PROXY_CONNECTION,
    HeaderName::TE,
    HeaderName::TRANSFER_ENCODING,
    HeaderName::UPGRADE,
    HeaderName::PROXY_AUTHENTICATE,
    HeaderName::PROXY_AUTHENTICATION_INFO,
    HeaderName::PROXY_AUTHORIZATION,
];

/// Fields that a `304` does not update (§3.2): those describing the
/// stored content as it was received.
const NOT_UPDATED: [HeaderName; 3] = [
    HeaderName::CONTENT_LENGTH,
    HeaderName::CONTENT_RANGE,
    HeaderName::CONTENT_ENCODING,
];

/// How a cache works: shared or private, which methods it stores
/// responses to, and its heuristic freshness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheOptions {
    shared: bool,
    methods: Vec<Method>,
    safe_methods: Vec<Method>,
    heuristic_percent: u8,
    max_heuristic: u64,
    #[cfg(feature = "immutable")]
    pub(super) immutable_over_http: bool,
    /// The targeted fields this cache obeys, most applicable first (RFC
    /// 9213 §2.2).
    #[cfg(feature = "targeted-cache-control")]
    pub(super) targets: Vec<HeaderName>,
}

impl CacheOptions {
    /// A private cache (one user, such as a client's), storing responses
    /// to `GET`, with a heuristic freshness of 10% of the time since
    /// `Last-Modified`, at most a day (§4.2.2).
    pub fn private() -> Self {
        Self {
            shared: false,
            methods: vec![Method::GET],
            safe_methods: Vec::new(),
            heuristic_percent: 10,
            max_heuristic: 86_400,
            #[cfg(feature = "immutable")]
            immutable_over_http: false,
            #[cfg(feature = "targeted-cache-control")]
            targets: Vec::new(),
        }
    }

    /// A shared cache (many users, such as a proxy), otherwise like
    /// [`private`](Self::private).
    pub fn shared() -> Self {
        Self {
            shared: true,
            ..Self::private()
        }
    }

    /// These options with `method` also cacheable. The cache must know
    /// what caching a response to it means: a method with request content
    /// needs a [`CacheKey`] with a digest of that content. Unless the
    /// method is known to be safe ([`Method::is_safe`]), its responses
    /// still invalidate ([`invalidated`]).
    pub fn method(mut self, method: Method) -> Self {
        if !self.methods.contains(&method) {
            self.methods.push(method);
        }
        self
    }

    /// These options with `method` cacheable and known to be safe, for an
    /// extension method that [`Method::is_safe`] does not know, such as
    /// `SEARCH` (RFC 5323), whose responses then invalidate nothing.
    /// `QUERY` (RFC 10008) is known to be safe already.
    pub fn safe_method(mut self, method: Method) -> Self {
        if !self.safe_methods.contains(&method) {
            self.safe_methods.push(method.clone());
        }
        self.method(method)
    }

    /// These options with a heuristic freshness of `percent` (at most
    /// 100) of the time since `Last-Modified`, at most `max_secs` seconds
    /// (and 2^31); 0 turns the heuristic off.
    pub fn heuristic(mut self, percent: u8, max_secs: u64) -> Self {
        self.heuristic_percent = percent.min(100);
        self.max_heuristic = max_secs.min(MAX_DELTA_SECONDS);
        self
    }

    /// Whether the cache is shared.
    pub fn is_shared(&self) -> bool {
        self.shared
    }

    /// The cacheable methods.
    pub fn methods(&self) -> &[Method] {
        &self.methods
    }

    /// Whether `method` is known to be safe: by RFC 9110 or by
    /// [`safe_method`](Self::safe_method).
    pub fn is_safe(&self, method: &Method) -> bool {
        method.is_safe() || self.safe_methods.contains(method)
    }
}

/// What a cache looks a response up by (§2): the target URI, normalized
/// (RFC 3986 §6.2.2: case, percent-encoding, dot segments and the default
/// port; an http(s) empty path being `/`; no fragment), and for a method
/// with request content, a digest of that content.
///
/// Normalization makes `/a/%2e%2e/b` and `/b` one key. A shared cache
/// therefore forwards the request with the key's target
/// ([`uri`](Self::uri)), so that the response it stores is the one the
/// origin gives for that key; forwarding the raw target to an origin that
/// resolves it differently would let a client store a response under
/// another URI (cache poisoning).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    uri: Reference,
    content_digest: Option<Vec<u8>>,
}

impl CacheKey {
    /// The key of `request`, if its scheme, authority and path are known
    /// (a server-side cache fills them in from the connection and `Host`
    /// first).
    pub fn new(request: &RequestHead) -> Option<Self> {
        let uri = Uri::from_parts(
            Some(request.scheme.clone()?),
            Some(request.authority.clone()?),
            request.path.clone()?,
        );
        Self::from_reference(&Reference::from(&uri))
    }

    /// The key of the absolute URI `uri`.
    pub fn from_reference(uri: &Reference) -> Option<Self> {
        if !uri.is_absolute() {
            return None;
        }
        let mut uri = uri.normalized();
        uri.set_fragment(None).ok()?;
        Some(Self {
            uri,
            content_digest: None,
        })
    }

    /// This key for a request whose content has the digest `digest` (of
    /// the caller's choice, the same for equal content).
    pub fn with_content_digest(mut self, digest: impl Into<Vec<u8>>) -> Self {
        self.content_digest = Some(digest.into());
        self
    }

    /// The normalized target URI.
    pub fn uri(&self) -> &Reference {
        &self.uri
    }

    /// The digest of the request content, if any.
    pub fn content_digest(&self) -> Option<&[u8]> {
        self.content_digest.as_deref()
    }
}

/// How a stored response may serve a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BeforeRequest {
    /// Fresh: send [`CachePolicy::response_head`] and the stored content.
    Fresh,
    /// Stale, but the request allows it (`max-stale`): as `Fresh`.
    Stale,
    /// Usable only once the origin validates it: send
    /// [`CachePolicy::revalidation_request`].
    Revalidate,
    /// Not for this request (another method, or fields that `Vary`
    /// names differ): forward the request.
    Mismatch,
    /// Stale, but within the response's `stale-while-revalidate` (RFC
    /// 5861 §3): serve it as `Fresh`, and send
    /// [`CachePolicy::revalidation_request`] without waiting for its
    /// answer.
    #[cfg(feature = "stale-content")]
    StaleWhileRevalidate,
}

/// What to keep after the response to a forwarded request.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Revalidation {
    /// A `304` for the stored response: its updated policy, whose
    /// [`response_head`](CachePolicy::response_head) goes with the stored
    /// content to answer this request. The cache keeps it only if it
    /// [`is_storable`](CachePolicy::is_storable) (the `304` may have added
    /// `no-store` or `private`) and removes the stored response otherwise.
    NotModified(CachePolicy),
    /// A new response: its policy, for the new content.
    Modified(CachePolicy),
    /// A `304` whose validators are not the stored response's: neither
    /// can be used, and the request is forwarded without preconditions.
    Unmatched,
}

/// The request fields that `Vary` names, as the stored response's request
/// had them.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Vary {
    Fields(Vec<(HeaderName, Option<Vec<u8>>)>),
    /// `*`, or a member that is not a field name: never matches.
    Never,
}

impl Vary {
    fn of(response: &HeaderMap, request: &HeaderMap) -> Self {
        let mut fields = Vec::new();
        for value in response.get_all(HeaderName::VARY) {
            for element in field::list(value.as_bytes()) {
                match HeaderName::from_bytes(element) {
                    Ok(name) if element != b"*" => {
                        let value = normalized(request, &name);
                        fields.push((name, value));
                    }
                    _ => return Self::Never,
                }
            }
        }
        Self::Fields(fields)
    }

    fn matches(&self, request: &HeaderMap) -> bool {
        match self {
            Self::Fields(fields) => fields
                .iter()
                .all(|(name, value)| normalized(request, name) == *value),
            Self::Never => false,
        }
    }
}

/// The field lines of `name` as one value, without the whitespace around
/// each line (§4.1); `None` without the field.
fn normalized(headers: &HeaderMap, name: &HeaderName) -> Option<Vec<u8>> {
    let mut lines = headers.get_all(name).peekable();
    lines.peek()?;
    let mut value = Vec::new();
    for (i, line) in lines.enumerate() {
        if i > 0 {
            value.extend_from_slice(b", ");
        }
        value.extend_from_slice(field::trim_ows(line.as_bytes()));
    }
    Some(value)
}

/// Seconds from `from` to `to`, 0 if `to` is earlier.
fn secs_between(from: HttpDate, to: HttpDate) -> u64 {
    let secs = to.unix_secs().saturating_sub(from.unix_secs());
    u64::try_from(secs).unwrap_or(0).min(MAX_DELTA_SECONDS)
}

/// Whether the cache implements what the status code needs: final codes
/// that RFC 9110 defines, except `206` (combining partial content is not
/// implemented) and `304` (§3).
fn understood(status: StatusCode) -> bool {
    !status.is_informational()
        && !matches!(status.as_u16(), 206 | 304)
        && status.canonical_reason().is_some()
}

/// The caching decisions about one stored response (RFC 9111): computed
/// from the request that caused it, the response and when they happened.
///
/// The policy keeps the response head with the fields of §3.1 removed
/// (those of the connection and of a proxy), a `Date` added if it had
/// none (RFC 9110 §6.6.1), and the request fields that `Vary` names; the
/// cache keeps the content beside it.
///
/// A response whose `Cache-Control` does not parse is not stored, and
/// when stored responses have one that does not parse they are
/// revalidated; a request whose `Cache-Control` does not parse is
/// answered after revalidation and its response is not stored. A
/// `no-cache` or `private` that lists field names is treated as the
/// unqualified directive, as §5.2.2.4 and §5.2.2.7 allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachePolicy {
    pub(super) options: CacheOptions,
    method: Method,
    authorized: bool,
    request_no_store: bool,
    vary: Vary,
    pub(super) head: ResponseHead,
    pub(super) control: Option<CacheControl>,
    request_time: HttpDate,
    response_time: HttpDate,
    /// Whether the target was `https`, and the content's end was known
    /// (RFC 8246 §3).
    #[cfg(feature = "immutable")]
    pub(super) immutable_context: super::immutable::Context,
    /// Whether `control` comes from a targeted field (RFC 9213).
    #[cfg(feature = "targeted-cache-control")]
    targeted: bool,
    /// The groups of `Cache-Groups` (RFC 9875 §2).
    #[cfg(feature = "cache-groups")]
    pub(super) groups: Vec<alloc::string::String>,
}

impl CachePolicy {
    /// The policy for `response` to `request`, which was sent at
    /// `request_time` and answered at `response_time`.
    pub fn new(
        options: &CacheOptions,
        request: &RequestHead,
        response: &ResponseHead,
        request_time: HttpDate,
        response_time: HttpDate,
    ) -> Self {
        #[cfg(feature = "immutable")]
        let immutable_context = super::immutable::Context::new(request, response);
        let mut head = response.clone();
        remove_not_stored(&mut head.headers);
        add_date(&mut head.headers, response_time);
        #[cfg_attr(not(feature = "targeted-cache-control"), allow(unused_variables))]
        let (control, targeted) = response_control(options, &head.headers);
        let request_no_store = CacheControl::from_headers(&request.headers)
            .map_or(true, |control| control.contains("no-store"));
        Self {
            options: options.clone(),
            method: request.method.clone(),
            authorized: request.headers.contains(HeaderName::AUTHORIZATION),
            request_no_store,
            vary: Vary::of(&response.headers, &request.headers),
            control,
            head,
            request_time,
            response_time,
            #[cfg(feature = "immutable")]
            immutable_context,
            #[cfg(feature = "targeted-cache-control")]
            targeted,
            #[cfg(feature = "cache-groups")]
            groups: super::groups::groups(&response.headers),
        }
    }

    /// The stored response head (without the fields of §3.1).
    pub fn head(&self) -> &ResponseHead {
        &self.head
    }

    /// When the request was sent, and when the response was received or
    /// last validated.
    pub fn times(&self) -> (HttpDate, HttpDate) {
        (self.request_time, self.response_time)
    }

    /// The method of the request the response answered.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// Whether the cache may store the response (§3, §3.5).
    pub fn is_storable(&self) -> bool {
        let Some(control) = &self.control else {
            return false;
        };
        let shared = self.options.shared;
        let status = self.head.status;
        if !self.options.methods.contains(&self.method) || self.request_no_store {
            return false;
        }
        if status.is_informational() || self.vary == Vary::Never {
            return false;
        }
        // A 226 entry may only answer requests by a cache that knows its
        // instance manipulations (RFC 3229 §10.6); this one knows none, so
        // it also keeps to `no-store` despite an `im` directive (§10.8.2).
        if status == StatusCode::IM_USED {
            return false;
        }
        // `must-understand` replaces `no-store` for an understood status
        // (§5.2.2.3); `206` and `304` are stored only when understood.
        if control.contains("must-understand") || matches!(status.as_u16(), 206 | 304) {
            if !understood(status) {
                return false;
            }
        } else if control.contains("no-store") {
            return false;
        }
        if shared && control.private().is_some() {
            return false;
        }
        if shared
            && self.authorized
            && !["must-revalidate", "public", "s-maxage"]
                .iter()
                .any(|d| control.contains(d))
        {
            return false;
        }
        control.contains("public")
            || (!shared && control.private().is_some())
            || self.expires().is_some()
            || control.contains("max-age")
            || (shared && control.contains("s-maxage"))
            || HEURISTICALLY_CACHEABLE.contains(&status.as_u16())
    }

    /// The freshness lifetime in seconds (§4.2.1, §4.2.2): `s-maxage` in
    /// a shared cache, else `max-age`, else `Expires` minus `Date`, else
    /// the heuristic for heuristically cacheable responses. Freshness
    /// information that does not parse makes the response stale.
    pub fn freshness_lifetime(&self) -> u64 {
        let Some(control) = &self.control else {
            return 0;
        };
        if self.options.shared
            && let Some(secs) = control.s_maxage()
        {
            return secs.unwrap_or(0);
        }
        if let Some(secs) = control.max_age() {
            return secs.unwrap_or(0);
        }
        if let Some(expires) = self.expires() {
            // An invalid date, such as `0`, is in the past (§5.3).
            return parse_date(expires.as_bytes(), self.response_time)
                .map_or(0, |expires| secs_between(self.date_value(), expires));
        }
        let heuristic = HEURISTICALLY_CACHEABLE.contains(&self.head.status.as_u16())
            || control.contains("public");
        let last_modified = self
            .head
            .headers
            .get(HeaderName::LAST_MODIFIED)
            .and_then(|value| parse_date(value.as_bytes(), self.response_time));
        match last_modified {
            Some(modified) if heuristic => {
                let since = secs_between(modified, self.date_value());
                (since * u64::from(self.options.heuristic_percent) / 100)
                    .min(self.options.max_heuristic)
                    .min(MAX_DELTA_SECONDS)
            }
            _ => 0,
        }
    }

    /// The `Expires` of the response, unless a targeted field replaces it
    /// (RFC 9213 §2.2).
    fn expires(&self) -> Option<&HeaderValue> {
        #[cfg(feature = "targeted-cache-control")]
        if self.targeted {
            return None;
        }
        self.head.headers.get(HeaderName::EXPIRES)
    }

    /// The `Date` of the response, or when it was received (RFC 9110
    /// §6.6.1).
    fn date_value(&self) -> HttpDate {
        self.head
            .headers
            .get(HeaderName::DATE)
            .and_then(|value| parse_date(value.as_bytes(), self.response_time))
            .unwrap_or(self.response_time)
    }

    /// The age in seconds at `now` (§4.2.3): the larger of the apparent
    /// age and the received `Age` plus the response delay, plus the time
    /// since the response was received.
    pub fn age(&self, now: HttpDate) -> u64 {
        let apparent = secs_between(self.date_value(), self.response_time);
        let delay = secs_between(self.request_time, self.response_time);
        let corrected = age(&self.head.headers).unwrap_or(0).saturating_add(delay);
        let resident = secs_between(self.response_time, now);
        apparent
            .max(corrected)
            .saturating_add(resident)
            .min(MAX_DELTA_SECONDS)
    }

    /// Whether the response is fresh at `now` (§4.2).
    pub fn is_fresh(&self, now: HttpDate) -> bool {
        self.freshness_lifetime() > self.age(now)
    }

    /// Whether the response must not be served stale (§4.2.4), whatever
    /// the extensions that allow stale responses say:
    /// `must-revalidate`, and in a shared cache `proxy-revalidate` or
    /// `s-maxage`; and `no-cache`, or a `Cache-Control` that does not
    /// parse.
    fn must_revalidate(&self) -> bool {
        let Some(control) = &self.control else {
            return true;
        };
        control.contains("must-revalidate")
            || control.no_cache().is_some()
            || (self.options.shared
                && (control.contains("proxy-revalidate") || control.contains("s-maxage")))
    }

    /// Whether a cache may serve the stale response to `request` at `now`
    /// when revalidation fails (a `5xx` or no answer, §4.3.3), as a
    /// disconnected cache (§4.2.4): not if the response must be
    /// revalidated, nor if the request asks for revalidation (`no-cache`,
    /// a `Cache-Control` that does not parse) or for a younger response
    /// (`max-age`). A cache that may not answers `504 Gateway Timeout`
    /// (§5.2.2.2).
    ///
    /// With the `stale-content` feature, a `stale-if-error` (RFC 5861 §4)
    /// bounds how stale the response may be: the request's if it has a
    /// valid one, else the response's. Without either, the response may
    /// be served however stale, as a disconnected cache may.
    pub fn serves_stale_on_error(&self, request: &RequestHead, now: HttpDate) -> bool {
        let Ok(asked) = CacheControl::from_headers(&request.headers) else {
            return false;
        };
        let age = self.age(now);
        #[cfg(feature = "stale-content")]
        if !self.within_stale_if_error(&asked, age) {
            return false;
        }
        self.can_satisfy(request)
            && self.is_storable()
            && !self.must_revalidate()
            && asked.no_cache().is_none()
            && asked
                .max_age()
                .is_none_or(|max| max.is_ok_and(|max| age <= max))
    }

    /// Whether the response can answer `request` at all (§4): the same
    /// method (or `HEAD` for a stored `GET`) and equal fields where `Vary`
    /// names them (§4.1). The caller has matched the [`CacheKey`].
    pub(super) fn can_satisfy(&self, request: &RequestHead) -> bool {
        let method_ok = request.method == self.method
            || (request.method == Method::HEAD && self.method == Method::GET);
        method_ok
            && self.options.methods.contains(&self.method)
            && self.vary.matches(&request.headers)
    }

    /// How the stored response may serve `request` at `now` (§4, §4.2,
    /// §5.2.1). The request directives `max-age`, `min-fresh`, `max-stale`
    /// and `no-cache` are honoured; `only-if-cached` is the caller's
    /// (answering `504` instead of forwarding).
    pub fn before_request(&self, request: &RequestHead, now: HttpDate) -> BeforeRequest {
        // A response that may not be stored, such as one a `304` made
        // `private` in a shared cache, serves nobody else.
        if !self.can_satisfy(request) || !self.is_storable() {
            return BeforeRequest::Mismatch;
        }
        let Ok(asked) = CacheControl::from_headers(&request.headers) else {
            return BeforeRequest::Revalidate;
        };
        let Some(control) = &self.control else {
            return BeforeRequest::Revalidate;
        };
        if control.no_cache().is_some() || asked.no_cache().is_some() {
            return BeforeRequest::Revalidate;
        }
        let age = self.age(now);
        let lifetime = self.freshness_lifetime();
        // A request `max-age` that is not `delta-seconds` asks for
        // revalidation.
        let too_old = asked
            .max_age()
            .is_some_and(|max| max.map_or(true, |max| age > max));
        let too_short = asked
            .min_fresh()
            .and_then(Result::ok)
            .is_some_and(|min| lifetime < age.saturating_add(min));
        // A reload (`max-age`) does not revalidate a fresh immutable
        // response (RFC 8246 §2); a force reload (`no-cache`) did above.
        #[cfg(feature = "immutable")]
        let too_old = too_old && !(self.is_immutable(now) && !too_short);
        if too_old || too_short {
            return BeforeRequest::Revalidate;
        }
        if lifetime > age {
            return BeforeRequest::Fresh;
        }
        if self.must_revalidate() {
            return BeforeRequest::Revalidate;
        }
        match asked.max_stale() {
            Some(Ok(None)) => BeforeRequest::Stale,
            Some(Ok(Some(max))) if age - lifetime <= max => BeforeRequest::Stale,
            // Without `max-stale`, a request with `max-age` or
            // `min-fresh` wants no stale response (§5.2.1.1, §5.2.1.3).
            #[cfg(feature = "stale-content")]
            _ if !wants_fresh(&asked)
                && control
                    .stale_while_revalidate()
                    .and_then(Result::ok)
                    .is_some_and(|window| age - lifetime <= window) =>
            {
                BeforeRequest::StaleWhileRevalidate
            }
            _ => BeforeRequest::Revalidate,
        }
    }

    /// The stored head to send at `now`, with its `Age` (§4, §5.1).
    pub fn response_head(&self, now: HttpDate) -> ResponseHead {
        let mut head = self.head.clone();
        head.headers
            .insert(HeaderName::AGE, HeaderValue::from_u64(self.age(now)));
        head
    }

    /// `request` with the preconditions that revalidate the stored
    /// response (§4.3.1): `If-None-Match` with its `ETag`, and
    /// `If-Modified-Since` with its `Last-Modified` unless the request asks
    /// for a range. These replace preconditions the request had; a cache
    /// forwards a request with its own preconditions without them.
    pub fn revalidation_request(&self, request: &RequestHead) -> RequestHead {
        let mut request = request.clone();
        let stored = &self.head.headers;
        if let Some(etag) = stored.get(HeaderName::ETAG) {
            request
                .headers
                .insert(HeaderName::IF_NONE_MATCH, etag.clone());
        }
        if let Some(modified) = stored.get(HeaderName::LAST_MODIFIED)
            && !request.headers.contains(HeaderName::RANGE)
        {
            request
                .headers
                .insert(HeaderName::IF_MODIFIED_SINCE, modified.clone());
        }
        request
    }

    /// What to keep after `response` to `request` (normally the
    /// [`revalidation_request`](Self::revalidation_request)), sent at
    /// `request_time` and answered at `response_time` (§4.3.3, §4.3.4).
    /// A `5xx` is a new response too; the caller may instead serve the
    /// stale one if [`serves_stale_on_error`](Self::serves_stale_on_error).
    pub fn after_revalidation(
        &self,
        request: &RequestHead,
        response: &ResponseHead,
        request_time: HttpDate,
        response_time: HttpDate,
    ) -> Revalidation {
        if response.status != StatusCode::NOT_MODIFIED {
            return Revalidation::Modified(Self::new(
                &self.options,
                request,
                response,
                request_time,
                response_time,
            ));
        }
        if !self.validators_match(&response.headers) {
            return Revalidation::Unmatched;
        }
        Revalidation::NotModified(self.updated_by(
            request,
            &response.headers,
            request_time,
            response_time,
        ))
    }

    /// This stored response with the fields of a newer response to
    /// `request` (§3.2): a `304`, or a `200` to `HEAD` (§4.3.5).
    pub(super) fn updated_by(
        &self,
        request: &RequestHead,
        fields: &HeaderMap,
        request_time: HttpDate,
        response_time: HttpDate,
    ) -> Self {
        let mut updated = self.clone();
        update_head(&mut updated.head.headers, fields, response_time);
        // The `304` may change `Vary`: match later requests against the
        // fields of this one.
        updated.vary = Vary::of(&updated.head.headers, &request.headers);
        #[cfg(feature = "cache-groups")]
        {
            updated.groups = super::groups::groups(&updated.head.headers);
        }
        #[cfg_attr(not(feature = "targeted-cache-control"), allow(unused_variables))]
        let (control, targeted) = response_control(&updated.options, &updated.head.headers);
        updated.control = control;
        #[cfg(feature = "targeted-cache-control")]
        {
            updated.targeted = targeted;
        }
        updated.request_time = request_time;
        updated.response_time = response_time;
        updated
    }

    /// Whether a `304` with `fields` is about the stored response
    /// (§4.3.4): the same strong entity tag, else the same weak one, else
    /// the same `Last-Modified`, else neither has a validator.
    fn validators_match(&self, fields: &HeaderMap) -> bool {
        let tag = |headers: &HeaderMap| {
            headers
                .get(HeaderName::ETAG)
                .and_then(|value| EntityTag::parse(value.as_bytes()).ok())
        };
        let stored = &self.head.headers;
        if let Some(new) = tag(fields) {
            return tag(stored).is_some_and(|old| {
                if new.is_weak() {
                    old.weak_eq(&new)
                } else {
                    old.strong_eq(&new)
                }
            });
        }
        if let Some(new) = fields.get(HeaderName::LAST_MODIFIED) {
            return stored
                .get(HeaderName::LAST_MODIFIED)
                .is_some_and(|old| old.as_bytes() == new.as_bytes());
        }
        !stored.contains(HeaderName::ETAG) && !stored.contains(HeaderName::LAST_MODIFIED)
    }
}

/// The directives that rule a stored response: those of the first
/// targeted field of the cache that is valid and not empty (RFC 9213
/// §2.2), else those of `Cache-Control` (`None` if it does not parse);
/// and whether they came from a targeted field.
fn response_control(options: &CacheOptions, headers: &HeaderMap) -> (Option<CacheControl>, bool) {
    #[cfg(feature = "targeted-cache-control")]
    if let Some(control) = super::targeted::select(options, headers) {
        return (Some(control), true);
    }
    #[cfg(not(feature = "targeted-cache-control"))]
    let _ = options;
    (CacheControl::from_headers(headers).ok(), false)
}

/// Whether request directives `asked` refuse stale responses: `max-age`
/// or `min-fresh` without `max-stale` (RFC 9111 §5.2.1.1, §5.2.1.3).
#[cfg(feature = "stale-content")]
fn wants_fresh(asked: &CacheControl) -> bool {
    (asked.max_age().is_some() || asked.min_fresh().is_some())
        && !asked.max_stale().is_some_and(|max| max.is_ok())
}

/// Adds a `Date` of when the response was received to a response
/// without one, as a cache must (RFC 9110 §6.6.1).
fn add_date(headers: &mut HeaderMap, received: HttpDate) {
    if !headers.contains(HeaderName::DATE) {
        headers.append(HeaderName::DATE, received.to_header_value());
    }
}

/// Removes the fields that are not stored (§3.1), with those `Connection`
/// names.
fn remove_not_stored(headers: &mut HeaderMap) {
    let listed: BTreeSet<HeaderName> = headers
        .get_all(HeaderName::CONNECTION)
        .flat_map(|value| field::list(value.as_bytes()).collect::<Vec<_>>())
        .filter_map(|name| HeaderName::from_bytes(name).ok())
        .collect();
    for name in NOT_STORED.iter().chain(&listed) {
        headers.remove(name);
    }
}

/// Updates the stored fields with those of a `304` (§3.2): each field it
/// has replaces the stored lines of that name, except those not stored
/// and those describing the stored content. A stored `Age` is dropped,
/// since the `304` restarts the age, and a `304` without `Date` gets one
/// of when it was `received`, like any response.
fn update_head(stored: &mut HeaderMap, new: &HeaderMap, received: HttpDate) {
    let mut fresh = new.clone();
    remove_not_stored(&mut fresh);
    add_date(&mut fresh, received);
    for name in &NOT_UPDATED {
        fresh.remove(name);
    }
    stored.remove(HeaderName::AGE);
    let names: BTreeSet<&HeaderName> = fresh.iter().map(|(name, _)| name).collect();
    for name in names {
        stored.remove(name);
    }
    for (name, value) in fresh.iter() {
        stored.append(name.clone(), value.clone());
    }
}

/// Whether `a` and `b` have the same origin (RFC 9110 §4.3.1).
pub(super) fn same_origin(a: &Reference, b: &Reference) -> bool {
    fn port(r: &Reference) -> Option<u16> {
        r.port_u16().or(match r.scheme()? {
            s if s.eq_ignore_ascii_case("http") => Some(80),
            s if s.eq_ignore_ascii_case("https") => Some(443),
            _ => None,
        })
    }
    let eq = |x: Option<&str>, y: Option<&str>| match (x, y) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    };
    eq(a.scheme(), b.scheme()) && eq(a.host(), b.host()) && port(a) == port(b)
}

/// The stored responses that `response` to `request` makes stale (§4.4):
/// after a `2xx` or `3xx` to a method that is not known to be safe
/// ([`Method::is_safe`] or [`CacheOptions::safe_method`]), the target URI
/// and the `Location` and `Content-Location` of the same origin. The cache
/// removes, or marks for revalidation, every response whose
/// [`CacheKey::uri`] is one of them.
pub fn invalidated(
    options: &CacheOptions,
    request: &RequestHead,
    response: &ResponseHead,
) -> Vec<CacheKey> {
    let status = response.status;
    if options.is_safe(&request.method) || !(status.is_success() || status.is_redirection()) {
        return Vec::new();
    }
    let Some(target) = CacheKey::new(request) else {
        return Vec::new();
    };
    let mut keys = vec![target.clone()];
    for name in [HeaderName::LOCATION, HeaderName::CONTENT_LOCATION] {
        let Some(value) = response.headers.get(&name) else {
            continue;
        };
        let other = Reference::parse_lenient(value.as_bytes())
            .ok()
            .and_then(|r| r.resolve(target.uri()).ok())
            .filter(|r| same_origin(r, target.uri()))
            .and_then(|r| CacheKey::from_reference(&r));
        if let Some(key) = other
            && !keys.contains(&key)
        {
            keys.push(key);
        }
    }
    keys
}
