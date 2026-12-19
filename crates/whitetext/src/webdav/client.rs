//! A WebDAV client on [`Client`].
//!
//! The methods of the WebDAV extensions live in submodules, each behind
//! the feature of its extension; they share the private helpers here.

#[cfg(feature = "webdav-acl")]
mod acl;
#[cfg(feature = "webdav-add-member")]
mod add_member;
#[cfg(feature = "webdav-mkcol")]
mod mkcol;
#[cfg(feature = "webdav-ordering")]
mod ordering;
#[cfg(feature = "webdav-prefer")]
mod prefer;
#[cfg(feature = "webdav-quota")]
mod quota;
#[cfg(feature = "webdav-redirectref")]
mod redirectref;
#[cfg(feature = "webdav-redirectref")]
pub use redirectref::RedirectTarget;
mod report;
#[cfg(feature = "webdav-search")]
mod search;
#[cfg(feature = "webdav-versioning")]
mod versioning;
#[cfg(feature = "webdav-versioning")]
mod versioning_advanced;

use std::fmt;

use whitetext_core::webdav::xml::{Element, Limits, Name};
use whitetext_core::webdav::{
    Bind, BodyError, ComplianceClass, Condition, Depth, IfCondition, IfGroup, IfHeader, IfState,
    LockDiscovery, LockInfo, MultiStatus, Outcome, PropFind, PropPatch, PropStat, Resource,
    Timeout, is_segment, lock_token_value, overwrite_value, parse_dav, parse_destination,
    parse_lock_token, unbind_element,
};

use crate::client::Client;
use crate::{
    Body, Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead,
    Response, StatusCode, Uri,
};

/// The media type of WebDAV request bodies (RFC 4918 §8.2).
const XML: HeaderValue = HeaderValue::from_static("application/xml; charset=\"utf-8\"");

/// The default limit on the size of a response body the client reads.
const MAX_BODY: usize = 16 * 1024 * 1024;

/// Why a WebDAV request failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum DavError {
    /// The request could not be sent or the response not read.
    Http(Error),
    /// The server answered with an error status, and the conditions of its
    /// `DAV:error` body if it sent one (RFC 4918 §16).
    Status {
        /// The status.
        status: StatusCode,
        /// The failed preconditions or postconditions; empty if the body
        /// named none.
        conditions: Vec<Condition>,
    },
    /// The server answered 207 (Multi-Status) to a request on several
    /// resources, such as `DELETE` of a collection, and some failed; or
    /// a `PROPPATCH` or `MKCALENDAR` failed for some property, and so for
    /// all (RFC 4918 §9.2, §9.6.1, §9.8.5, RFC 4791 §5.3.1.1). The body
    /// says which.
    Partial(MultiStatus),
    /// The server refused a request that sets properties as it creates a
    /// resource, such as an extended `MKCOL` (RFC 5689 §3), and said for
    /// each property why: the ones that failed and those that would
    /// otherwise have been set, with 424 (Failed Dependency).
    Properties {
        /// The status of the response.
        status: StatusCode,
        /// The properties, grouped by status, with their errors.
        propstats: Vec<PropStat>,
    },
    /// The response body is not the XML the method answers with.
    Body(BodyError),
    /// An argument or a response field is invalid: the text names it.
    Invalid(&'static str),
}

impl fmt::Display for DavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(error) => write!(f, "WebDAV request failed: {error}"),
            Self::Status { status, .. } => write!(f, "WebDAV request failed with {status}"),
            Self::Partial(_) => f.write_str("WebDAV request failed for some resources"),
            Self::Properties { status, .. } => {
                write!(f, "WebDAV request failed with {status} for its properties")
            }
            Self::Body(error) => write!(f, "invalid WebDAV response body: {error}"),
            Self::Invalid(what) => write!(f, "invalid WebDAV {what}"),
        }
    }
}

impl std::error::Error for DavError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http(error) => Some(error),
            Self::Body(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for DavError {
    fn from(error: Error) -> Self {
        Self::Http(error)
    }
}

impl From<BodyError> for DavError {
    fn from(error: BodyError) -> Self {
        Self::Body(error)
    }
}

/// The outcome of `COPY`, `MOVE`, `BIND` or `REBIND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// 201 (Created): nothing was at the destination.
    Created,
    /// 204 (No Content), or 200 (OK) for a binding: the destination was
    /// overwritten.
    Replaced,
}

/// A lock the server granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Granted {
    /// The lock token, from the `Lock-Token` field.
    pub token: String,
    /// The locks on the resource as the response body reports them,
    /// the new one among them.
    pub discovery: LockDiscovery,
    /// Whether the request created an empty resource at an unmapped URL
    /// (201, RFC 4918 §9.10.4).
    pub created: bool,
}

/// A WebDAV client (RFC 4918, RFC 5842): the methods of WebDAV on a
/// [`Client`], with their bodies and fields read and written by
/// [`whitetext_core::webdav`].
///
/// URIs are absolute `http` URIs. Write methods take the `If` field
/// that submits lock tokens and makes the request conditional
/// ([`IfHeader`]); [`DavClient::lock_if`] builds the usual one. Response
/// bodies are read up to a size limit and parsed with XML limits.
///
/// [`Client`] sends a request again, once, when a pooled connection
/// turns out to be closed before any response, if its method is
/// idempotent (RFC 9110 §9.2.2). The registry counts `PROPPATCH`,
/// `MKCOL`, `DELETE`, `COPY`, `MOVE`, `UNLOCK`, `BIND`, `UNBIND` and
/// `REBIND` as idempotent, but not `LOCK`. If the server acted on the
/// first attempt, the second reports what it finds instead: 404 (Not
/// Found) for a `DELETE` or `MOVE` that succeeded, 405 (Method Not
/// Allowed) for a `MKCOL`, [`Transfer::Replaced`] for a `COPY` that
/// created its destination. Applications that need to tell these apart
/// check the resource after such an error. `POST` is not sent again;
/// `REPORT`, `MKCALENDAR` and `PUT` are.
///
/// ```no_run
/// # async fn run() -> Result<(), whitetext::webdav::DavError> {
/// use whitetext::webdav::{DavClient, Depth, Resource};
///
/// let dav = DavClient::new(whitetext::client::Client::new());
/// let answer = dav
///     .propfind("http://example.com/docs/", Depth::One, &Resource::propfind())
///     .await?;
/// for resource in Resource::list(&answer) {
///     println!("{} {:?}", resource.href, resource.content_length);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct DavClient {
    client: Client,
    limits: Limits,
    max_body: usize,
    /// Whether requests carry `Apply-To-Redirect-Ref: T` (RFC 4437).
    #[cfg(feature = "webdav-redirectref")]
    apply_to_redirect_refs: bool,
    /// The `Label` field of every request (RFC 3253 §8.3).
    #[cfg(feature = "webdav-versioning")]
    label: Option<HeaderValue>,
}

impl DavClient {
    /// A WebDAV client that sends its requests with `client`.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            limits: Limits::DEFAULT,
            max_body: MAX_BODY,
            #[cfg(feature = "webdav-redirectref")]
            apply_to_redirect_refs: false,
            #[cfg(feature = "webdav-versioning")]
            label: None,
        }
    }

    /// Sets the limits of the XML parser for response bodies.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the largest response body the client reads, 16 MiB by default.
    pub fn with_max_body(mut self, max_body: usize) -> Self {
        self.max_body = max_body;
        self
    }

    /// The `If` field that submits `token`, an absolute URI, for the
    /// request target: `(<token>)`.
    pub fn lock_if(token: &str) -> Result<IfHeader, DavError> {
        let condition = IfCondition {
            negated: false,
            state: IfState::Token(token.to_owned()),
        };
        let group = IfGroup {
            resource: None,
            lists: vec![vec![condition]],
        };
        IfHeader::new(vec![group]).map_err(|_| DavError::Invalid("lock token"))
    }

    /// The compliance classes of the `DAV` fields of an `OPTIONS` response
    /// (RFC 4918 §10.1, §18), such as `1`, `2` and `bind`; empty for a
    /// server without WebDAV.
    pub async fn options(&self, uri: &str) -> Result<Vec<ComplianceClass>, DavError> {
        let response = self
            .send(Method::OPTIONS, uri, HeaderMap::new(), None)
            .await?;
        let response = self.expect(response, &[200, 204]).await?;
        let mut classes = Vec::new();
        for value in response.headers().get_all(HeaderName::DAV) {
            let parsed = parse_dav(value.as_bytes()).map_err(|_| DavError::Invalid("DAV field"))?;
            classes.extend(parsed);
        }
        Ok(classes)
    }

    /// `PROPFIND` (RFC 4918 §9.1): the properties of the resource and, by
    /// `depth`, of its members. Servers may refuse `Depth::Infinity`.
    pub async fn propfind(
        &self,
        uri: &str,
        depth: Depth,
        request: &PropFind,
    ) -> Result<MultiStatus, DavError> {
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        let response = self
            .send(Method::PROPFIND, uri, headers, Some(request.to_element()))
            .await?;
        self.multistatus(response).await
    }

    /// The common properties of the resource and, by `depth`, of its
    /// members: a `PROPFIND` for [`Resource::propfind`], read with
    /// [`Resource::list`].
    pub async fn resources(&self, uri: &str, depth: Depth) -> Result<Vec<Resource>, DavError> {
        let answer = self.propfind(uri, depth, &Resource::propfind()).await?;
        Ok(Resource::list(&answer))
    }

    /// The properties `names` of the resource at `uri` that the server
    /// found: a `PROPFIND` of `Depth: 0` (RFC 4918 §9.1), whose 200 (OK)
    /// property elements are returned in the order of the answer. A
    /// property the server does not report, such as one answered with
    /// 404 (Not Found) or 403 (Forbidden), is left out. A response with a
    /// status instead of properties is an error with that status.
    pub async fn properties(&self, uri: &str, names: &[Name]) -> Result<Vec<Element>, DavError> {
        self.found_properties(uri, names, HeaderMap::new()).await
    }

    /// [`DavClient::properties`] with the fields `headers`.
    async fn found_properties(
        &self,
        uri: &str,
        names: &[Name],
        mut headers: HeaderMap,
    ) -> Result<Vec<Element>, DavError> {
        headers.insert(HeaderName::DEPTH, HeaderValue::from_static("0"));
        let request = PropFind::Prop(names.to_vec()).to_element();
        let response = self
            .send(Method::PROPFIND, uri, headers, Some(request))
            .await?;
        let answer = self.multistatus(response).await?;
        let Some(response) = answer.responses.into_iter().next() else {
            return Err(DavError::Invalid("PROPFIND answer without a response"));
        };
        match response.outcome {
            Outcome::PropStat(propstats) => Ok(propstats
                .into_iter()
                .filter(|p| p.status == StatusCode::OK)
                .flat_map(|p| p.properties)
                .collect()),
            Outcome::Status(status) => Err(DavError::Status {
                status,
                conditions: response.error,
            }),
        }
    }

    /// `PROPPATCH` (RFC 4918 §9.2): sets and removes properties, all or
    /// none. A property that fails makes them all fail, and the answer,
    /// which the server sends with 207 either way, becomes
    /// [`DavError::Partial`]; otherwise it is returned.
    pub async fn proppatch(
        &self,
        uri: &str,
        instructions: &[PropPatch],
        condition: Option<&IfHeader>,
    ) -> Result<MultiStatus, DavError> {
        let headers = if_headers(condition)?;
        let body = PropPatch::to_element(instructions);
        let response = self
            .send(Method::PROPPATCH, uri, headers, Some(body))
            .await?;
        let answer = self.multistatus(response).await?;
        proppatch_answer(answer)
    }

    /// `MKCOL` (RFC 4918 §9.3): creates a collection.
    pub async fn mkcol(&self, uri: &str, condition: Option<&IfHeader>) -> Result<(), DavError> {
        let response = self
            .send(Method::MKCOL, uri, if_headers(condition)?, None)
            .await?;
        self.expect(response, &[201]).await.map(drop)
    }

    /// `DELETE` (RFC 4918 §9.6): removes the resource and, for a
    /// collection, its members.
    pub async fn delete(&self, uri: &str, condition: Option<&IfHeader>) -> Result<(), DavError> {
        let response = self
            .send(Method::DELETE, uri, if_headers(condition)?, None)
            .await?;
        self.expect(response, &[200, 202, 204]).await.map(drop)
    }

    /// `COPY` (RFC 4918 §9.8) to `destination`, a URI on the same server.
    /// `Depth::Zero` copies a collection without its members; `overwrite`
    /// `false` fails with 412 if something is at the destination.
    pub async fn copy(
        &self,
        uri: &str,
        destination: &str,
        depth: Depth,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<Transfer, DavError> {
        if depth == Depth::One {
            return Err(DavError::Invalid("COPY depth"));
        }
        self.transfer(
            if_headers(condition)?,
            Method::COPY,
            uri,
            destination,
            Some(depth),
            overwrite,
        )
        .await
    }

    /// `MOVE` (RFC 4918 §9.9) to `destination`, with all members.
    pub async fn move_to(
        &self,
        uri: &str,
        destination: &str,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<Transfer, DavError> {
        self.transfer(
            if_headers(condition)?,
            Method::MOVE,
            uri,
            destination,
            None,
            overwrite,
        )
        .await
    }

    /// `LOCK` (RFC 4918 §9.10): asks for a new lock of `depth` (0 or
    /// infinity) with the timeouts the client prefers, in order.
    pub async fn lock(
        &self,
        uri: &str,
        info: &LockInfo,
        depth: Depth,
        timeouts: &[Timeout],
        condition: Option<&IfHeader>,
    ) -> Result<Granted, DavError> {
        if depth == Depth::One {
            return Err(DavError::Invalid("lock depth"));
        }
        let mut headers = if_headers(condition)?;
        headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        timeout_header(&mut headers, timeouts)?;
        let response = self
            .send(Method::LOCK, uri, headers, Some(info.to_element()))
            .await?;
        let response = self.expect(response, &[200, 201]).await?;
        let created = response.status().as_u16() == 201;
        let token = response
            .headers()
            .get(HeaderName::LOCK_TOKEN)
            .and_then(|value| parse_lock_token(value.as_bytes()).ok())
            .ok_or(DavError::Invalid("Lock-Token field"))?;
        let body = self.read(response).await?;
        let discovery = LockDiscovery::parse_lock_response(&body, &self.limits)?;
        Ok(Granted {
            token,
            discovery,
            created,
        })
    }

    /// Refreshes the lock with `token` on `uri` (RFC 4918 §9.10.2).
    pub async fn refresh_lock(
        &self,
        uri: &str,
        token: &str,
        timeouts: &[Timeout],
    ) -> Result<LockDiscovery, DavError> {
        let mut headers = if_headers(Some(&Self::lock_if(token)?))?;
        timeout_header(&mut headers, timeouts)?;
        let response = self.send(Method::LOCK, uri, headers, None).await?;
        let response = self.expect(response, &[200]).await?;
        let body = self.read(response).await?;
        Ok(LockDiscovery::parse_lock_response(&body, &self.limits)?)
    }

    /// `UNLOCK` (RFC 4918 §9.11): removes the lock with `token`, whose
    /// scope holds `uri`.
    pub async fn unlock(&self, uri: &str, token: &str) -> Result<(), DavError> {
        let value = lock_token_value(token).map_err(|_| DavError::Invalid("lock token"))?;
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::LOCK_TOKEN, header_value(value)?);
        let response = self.send(Method::UNLOCK, uri, headers, None).await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// `BIND` (RFC 5842 §4): binds `bind.segment` in the collection `uri`
    /// to the resource at `bind.href`.
    pub async fn bind(
        &self,
        uri: &str,
        bind: &Bind,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<Transfer, DavError> {
        let mut headers = if_headers(condition)?;
        headers.insert(
            HeaderName::OVERWRITE,
            HeaderValue::from_static(overwrite_value(overwrite)),
        );
        let response = self
            .send(Method::BIND, uri, headers, Some(binding(bind)?.to_bind()))
            .await?;
        let response = self.expect(response, &[200, 201]).await?;
        Ok(created_or_replaced(&response))
    }

    /// `UNBIND` (RFC 5842 §5): removes the binding `segment` from the
    /// collection `uri`.
    pub async fn unbind(
        &self,
        uri: &str,
        segment: &str,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        if !is_segment(segment) {
            return Err(DavError::Invalid("segment"));
        }
        let body = unbind_element(segment);
        let response = self
            .send(Method::UNBIND, uri, if_headers(condition)?, Some(body))
            .await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// `REBIND` (RFC 5842 §6): moves the binding at `bind.href` to
    /// `bind.segment` in the collection `uri`.
    pub async fn rebind(
        &self,
        uri: &str,
        bind: &Bind,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<Transfer, DavError> {
        let mut headers = if_headers(condition)?;
        headers.insert(
            HeaderName::OVERWRITE,
            HeaderValue::from_static(overwrite_value(overwrite)),
        );
        let response = self
            .send(
                Method::REBIND,
                uri,
                headers,
                Some(binding(bind)?.to_rebind()),
            )
            .await?;
        let response = self.expect(response, &[200, 201]).await?;
        Ok(created_or_replaced(&response))
    }

    /// `COPY` or `MOVE` with the fields `headers` and those of the
    /// transfer.
    async fn transfer(
        &self,
        mut headers: HeaderMap,
        method: Method,
        uri: &str,
        destination: &str,
        depth: Option<Depth>,
        overwrite: bool,
    ) -> Result<Transfer, DavError> {
        let destination = parse_destination(destination.as_bytes())
            .map_err(|_| DavError::Invalid("destination"))?;
        headers.insert(
            HeaderName::DESTINATION,
            header_value(destination.as_str().into())?,
        );
        headers.insert(
            HeaderName::OVERWRITE,
            HeaderValue::from_static(overwrite_value(overwrite)),
        );
        if let Some(depth) = depth {
            headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        }
        let response = self.send(method, uri, headers, None).await?;
        let response = self.expect(response, &[201, 204]).await?;
        Ok(created_or_replaced(&response))
    }

    pub(crate) async fn send(
        &self,
        method: Method,
        uri: &str,
        mut headers: HeaderMap,
        body: Option<Element>,
    ) -> Result<Response<Body>, DavError> {
        let body = match body {
            Some(element) => {
                let document = element
                    .to_document()
                    .map_err(|_| DavError::Invalid("XML name in request body"))?;
                headers.insert(HeaderName::CONTENT_TYPE, XML);
                Body::full(document)
            }
            None => Body::empty(),
        };
        self.send_body(method, uri, headers, body).await
    }

    /// Sends a request with `body` as it is; `headers` describe it.
    pub(crate) async fn send_body(
        &self,
        method: Method,
        uri: &str,
        headers: HeaderMap,
        body: Body,
    ) -> Result<Response<Body>, DavError> {
        let uri = Uri::from_bytes(uri.as_bytes())
            .map_err(|_| DavError::Http(Error::new(ErrorKind::InvalidUri)))?;
        #[cfg(feature = "webdav-redirectref")]
        let headers = redirectref::apply(headers, self.apply_to_redirect_refs);
        #[cfg(feature = "webdav-versioning")]
        let headers = versioning::label(headers, self.label.as_ref(), &method)?;
        let mut head = RequestHead::from_uri(method, uri);
        head.headers = headers;
        Ok(self.client.request(Request::new(head, body)).await?)
    }

    /// Sends a `REPORT` (RFC 3253 §3.6) with `body`, and `Depth` if
    /// given, and returns the body of its 207 (Multi-Status) answer,
    /// read up to the size limit; other statuses are errors as for
    /// [`expect`](Self::expect).
    #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
    pub(crate) async fn report_body(
        &self,
        uri: &str,
        depth: Option<Depth>,
        body: Element,
    ) -> Result<Vec<u8>, DavError> {
        let mut headers = HeaderMap::new();
        if let Some(depth) = depth {
            headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        }
        let response = self.send(Method::REPORT, uri, headers, Some(body)).await?;
        let status = response.status();
        if status.as_u16() != 207 {
            return Err(self.error(response).await);
        }
        self.read(response).await
    }

    /// The XML limits of response bodies.
    #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
    pub(crate) fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Returns the response if its status is one of `expected`; turns a
    /// 207 into [`DavError::Partial`] and other statuses into
    /// [`DavError::Status`].
    pub(crate) async fn expect(
        &self,
        response: Response<Body>,
        expected: &[u16],
    ) -> Result<Response<Body>, DavError> {
        let status = response.status();
        if expected.contains(&status.as_u16()) {
            return Ok(response);
        }
        if status.as_u16() == 207 {
            let body = self.read(response).await?;
            return Err(DavError::Partial(MultiStatus::parse(&body, &self.limits)?));
        }
        // An error body is optional and often a large HTML page: read
        // conditions only from a `DAV:error` element that fits the limit,
        // and report the status whatever the body.
        let conditions = match self.read(response).await {
            Ok(body) => Condition::parse_error(&body, &self.limits).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        Err(DavError::Status { status, conditions })
    }

    /// The error that a response with an unexpected status reports, as
    /// [`expect`](Self::expect) makes it with no status expected.
    pub(crate) async fn error(&self, response: Response<Body>) -> DavError {
        let status = response.status();
        self.expect(response, &[])
            .await
            .err()
            .unwrap_or(DavError::Status {
                status,
                conditions: Vec::new(),
            })
    }

    async fn multistatus(&self, response: Response<Body>) -> Result<MultiStatus, DavError> {
        if response.status().as_u16() != 207 {
            return Err(self.error(response).await);
        }
        let body = self.read(response).await?;
        Ok(MultiStatus::parse(&body, &self.limits)?)
    }

    pub(crate) async fn read(&self, response: Response<Body>) -> Result<Vec<u8>, DavError> {
        Ok(response.body.collect_limited(self.max_body).await?)
    }
}

fn if_headers(condition: Option<&IfHeader>) -> Result<HeaderMap, DavError> {
    let mut headers = HeaderMap::new();
    if let Some(condition) = condition {
        headers.insert(HeaderName::IF, header_value(condition.to_string())?);
    }
    Ok(headers)
}

/// A `PROPPATCH` answer, or [`DavError::Partial`] if some property
/// failed.
fn proppatch_answer(answer: MultiStatus) -> Result<MultiStatus, DavError> {
    let failed = answer
        .responses
        .iter()
        .any(|response| match &response.outcome {
            Outcome::PropStat(propstats) => propstats.iter().any(|p| !p.status.is_success()),
            Outcome::Status(status) => !status.is_success(),
        });
    if failed {
        return Err(DavError::Partial(answer));
    }
    Ok(answer)
}

/// The `Location` field of `response`, resolved against the absolute URI
/// `base`.
#[cfg(any(feature = "webdav-add-member", feature = "webdav-versioning"))]
fn location(response: &Response<Body>, base: &str) -> Result<String, DavError> {
    let location = response
        .headers()
        .get(HeaderName::LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(DavError::Invalid("Location field"))?;
    resolve(base, location)
}

/// `reference` resolved against the absolute URI `base`.
#[cfg(any(feature = "webdav-add-member", feature = "webdav-versioning"))]
fn resolve(base: &str, reference: &str) -> Result<String, DavError> {
    use whitetext_core::uri::Reference;

    let base = Reference::parse(base.as_bytes()).map_err(|_| DavError::Invalid("URI"))?;
    let reference =
        Reference::parse(reference.as_bytes()).map_err(|_| DavError::Invalid("URI reference"))?;
    let target = reference
        .resolve(&base)
        .map_err(|_| DavError::Invalid("URI reference"))?;
    Ok(target.to_string())
}

fn created_or_replaced(response: &Response<Body>) -> Transfer {
    match response.status().as_u16() {
        201 => Transfer::Created,
        _ => Transfer::Replaced,
    }
}

/// `bind`, if its segment is a valid path segment.
fn binding(bind: &Bind) -> Result<&Bind, DavError> {
    if is_segment(&bind.segment) {
        Ok(bind)
    } else {
        Err(DavError::Invalid("segment"))
    }
}

fn timeout_header(headers: &mut HeaderMap, timeouts: &[Timeout]) -> Result<(), DavError> {
    if !timeouts.is_empty() {
        let value = Timeout::list_to_string(timeouts);
        headers.insert(HeaderName::TIMEOUT, header_value(value)?);
    }
    Ok(())
}

fn header_value(value: String) -> Result<HeaderValue, DavError> {
    HeaderValue::from_vec(value.into_bytes()).map_err(|_| DavError::Invalid("field value"))
}
