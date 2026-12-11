//! A WebDAV client on [`Client`].

use std::fmt;

use hypertxt_core::webdav::xml::{Element, Limits};
use hypertxt_core::webdav::{
    Bind, BodyError, ComplianceClass, Condition, Depth, IfHeader, LockDiscovery, LockInfo,
    MultiStatus, PropFind, PropPatch, Resource, Timeout, lock_token_value, overwrite_value,
    parse_dav, parse_destination, parse_lock_token, unbind_element,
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
    /// resources, such as `DELETE` of a collection: some failed, and the
    /// body says which (RFC 4918 §9.6.1, §9.8.5).
    Partial(MultiStatus),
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

/// The outcome of `COPY` or `MOVE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// 201 (Created): nothing was at the destination.
    Created,
    /// 204 (No Content): the destination was overwritten.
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
/// [`hypertxt_core::webdav`].
///
/// URIs are absolute `http` URIs. Write methods take the `If` field
/// that submits lock tokens and makes the request conditional
/// ([`IfHeader`]); [`DavClient::lock_if`] builds the usual one. Response
/// bodies are read up to a size limit and parsed with XML limits.
///
/// ```no_run
/// # async fn run() -> Result<(), hypertxt::webdav::DavError> {
/// use hypertxt::webdav::{DavClient, Depth, Resource};
///
/// let dav = DavClient::new(hypertxt::client::Client::new());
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
}

impl DavClient {
    /// A WebDAV client that sends its requests with `client`.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            limits: Limits::DEFAULT,
            max_body: MAX_BODY,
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

    /// The `If` field that submits `token` for the request target:
    /// `(<token>)`.
    pub fn lock_if(token: &str) -> Result<IfHeader, DavError> {
        let value = format!("(<{token}>)");
        IfHeader::parse(value.as_bytes()).map_err(|_| DavError::Invalid("lock token"))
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

    /// `PROPPATCH` (RFC 4918 §9.2): sets and removes properties, all or
    /// none. The answer has the status of each property.
    pub async fn proppatch(
        &self,
        uri: &str,
        instructions: &[PropPatch],
        condition: Option<&IfHeader>,
    ) -> Result<MultiStatus, DavError> {
        let headers = if_headers(condition);
        let body = PropPatch::to_element(instructions);
        let response = self
            .send(Method::PROPPATCH, uri, headers, Some(body))
            .await?;
        self.multistatus(response).await
    }

    /// `MKCOL` (RFC 4918 §9.3): creates a collection.
    pub async fn mkcol(&self, uri: &str, condition: Option<&IfHeader>) -> Result<(), DavError> {
        let response = self
            .send(Method::MKCOL, uri, if_headers(condition), None)
            .await?;
        self.expect(response, &[201]).await.map(drop)
    }

    /// `DELETE` (RFC 4918 §9.6): removes the resource and, for a
    /// collection, its members.
    pub async fn delete(&self, uri: &str, condition: Option<&IfHeader>) -> Result<(), DavError> {
        let response = self
            .send(Method::DELETE, uri, if_headers(condition), None)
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
            Method::COPY,
            uri,
            destination,
            Some(depth),
            overwrite,
            condition,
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
        self.transfer(Method::MOVE, uri, destination, None, overwrite, condition)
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
        let mut headers = if_headers(condition);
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
        let mut headers = if_headers(Some(&Self::lock_if(token)?));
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
    /// to the resource at `bind.href`. Returns whether a binding was
    /// created (201) rather than replaced (200).
    pub async fn bind(
        &self,
        uri: &str,
        bind: &Bind,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<bool, DavError> {
        let mut headers = if_headers(condition);
        headers.insert(
            HeaderName::OVERWRITE,
            HeaderValue::from_static(overwrite_value(overwrite)),
        );
        let response = self
            .send(Method::BIND, uri, headers, Some(bind.to_bind()))
            .await?;
        let response = self.expect(response, &[200, 201]).await?;
        Ok(response.status().as_u16() == 201)
    }

    /// `UNBIND` (RFC 5842 §5): removes the binding `segment` from the
    /// collection `uri`.
    pub async fn unbind(
        &self,
        uri: &str,
        segment: &str,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let body = unbind_element(segment);
        let response = self
            .send(Method::UNBIND, uri, if_headers(condition), Some(body))
            .await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// `REBIND` (RFC 5842 §6): moves the binding at `bind.href` to
    /// `bind.segment` in the collection `uri`. Returns whether a binding
    /// was created (201) rather than replaced (200).
    pub async fn rebind(
        &self,
        uri: &str,
        bind: &Bind,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<bool, DavError> {
        let mut headers = if_headers(condition);
        headers.insert(
            HeaderName::OVERWRITE,
            HeaderValue::from_static(overwrite_value(overwrite)),
        );
        let response = self
            .send(Method::REBIND, uri, headers, Some(bind.to_rebind()))
            .await?;
        let response = self.expect(response, &[200, 201]).await?;
        Ok(response.status().as_u16() == 201)
    }

    async fn transfer(
        &self,
        method: Method,
        uri: &str,
        destination: &str,
        depth: Option<Depth>,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<Transfer, DavError> {
        let mut headers = if_headers(condition);
        parse_destination(destination.as_bytes()).map_err(|_| DavError::Invalid("destination"))?;
        headers.insert(HeaderName::DESTINATION, header_value(destination.into())?);
        headers.insert(
            HeaderName::OVERWRITE,
            HeaderValue::from_static(overwrite_value(overwrite)),
        );
        if let Some(depth) = depth {
            headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        }
        let response = self.send(method, uri, headers, None).await?;
        let response = self.expect(response, &[201, 204]).await?;
        Ok(match response.status().as_u16() {
            201 => Transfer::Created,
            _ => Transfer::Replaced,
        })
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        mut headers: HeaderMap,
        body: Option<Element>,
    ) -> Result<Response<Body>, DavError> {
        let uri = Uri::from_bytes(uri.as_bytes())
            .map_err(|_| DavError::Http(Error::new(ErrorKind::InvalidUri)))?;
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
        let mut head = RequestHead::from_uri(method, uri);
        head.headers = headers;
        Ok(self.client.request(Request::new(head, body)).await?)
    }

    /// Returns the response if its status is one of `expected`; turns a
    /// 207 into [`DavError::Partial`] and other statuses into
    /// [`DavError::Status`].
    async fn expect(
        &self,
        response: Response<Body>,
        expected: &[u16],
    ) -> Result<Response<Body>, DavError> {
        let status = response.status();
        if expected.contains(&status.as_u16()) {
            return Ok(response);
        }
        let body = self.read(response).await?;
        if status.as_u16() == 207 {
            return Err(DavError::Partial(MultiStatus::parse(&body, &self.limits)?));
        }
        // An error body is optional and often HTML: read conditions only
        // from a `DAV:error` element.
        let conditions = Condition::parse_error(&body, &self.limits).unwrap_or_default();
        Err(DavError::Status { status, conditions })
    }

    async fn multistatus(&self, response: Response<Body>) -> Result<MultiStatus, DavError> {
        let status = response.status();
        if status.as_u16() != 207 {
            return Err(self
                .expect(response, &[])
                .await
                .err()
                .unwrap_or(DavError::Status {
                    status,
                    conditions: Vec::new(),
                }));
        }
        let body = self.read(response).await?;
        Ok(MultiStatus::parse(&body, &self.limits)?)
    }

    async fn read(&self, response: Response<Body>) -> Result<Vec<u8>, DavError> {
        Ok(response.body.collect_limited(self.max_body).await?)
    }
}

fn if_headers(condition: Option<&IfHeader>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(condition) = condition
        && let Ok(value) = HeaderValue::from_vec(condition.to_string().into_bytes())
    {
        headers.insert(HeaderName::IF, value);
    }
    headers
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
