//! A service that requires a `Bearer` token (RFC 6750).

use std::fmt;
use std::future::Future;

use whitetext_core::media_type::MediaType;
use whitetext_core::{HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};
use whitetext_security::bearer::{self, BearerChallenge, BearerToken, ErrorCode, TokenSources};

use super::Service;
use super::auth::{self, AuthenticatedService};
use crate::body::Body;
use crate::error::ErrorKind;

/// Wraps an [`AuthenticatedService`] so that only requests with a
/// `Bearer` token (RFC 6750) that the caller's check accepts reach it,
/// with the identity the check returned.
///
/// The token is read from `Authorization` (§2.1). The form-encoded body
/// (§2.2) and the URI query (§2.3) are read only after
/// [`accept_form_body`](Self::accept_form_body) and
/// [`accept_uri_query`](Self::accept_uri_query); a request that uses more
/// than one of the accepted ways is refused, except that the body of a
/// request with a `Bearer` `Authorization` is not read for a second token.
///
/// Refused requests get no content and a `Bearer` challenge in
/// `WWW-Authenticate` with the wrapper's `realm` (and `scope`, if set),
/// with the status of its error code (§3.1):
///
/// - no token: `401 (Unauthorized)` without an error code;
/// - a malformed token: `401` with `error="invalid_token"`;
/// - a malformed request (a repeated or unparsable `Authorization`, a
///   token sent in two ways, a form body with `GET` or not in ASCII):
///   `400 (Bad Request)` with `error="invalid_request"`;
/// - a token the check refuses: the challenge it returns, such as
///   `invalid_token` (`401`) for an expired or revoked token or
///   `insufficient_scope` (`403 (Forbidden)`) with the `scope` the
///   request needs; the wrapper's realm is added if it has none.
///
/// The check is an async function from the [`BearerToken`] to `Ok` with
/// the identity, or `Err` with the [`BearerChallenge`] to answer with.
/// Validating the token (its signature or introspection, expiry,
/// audience and scope) is its job; compare a token with a stored one
/// with [`BearerToken::ct_eq`].
///
/// Bearer tokens must only travel over TLS (RFC 6750 §5.3, RFC 9700
/// §4.3.2); the server speaks only `http` until the TLS integration, so
/// use the scheme only where eavesdroppers are not a concern.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::security::bearer::{BearerChallenge, BearerToken, ErrorCode};
/// use whitetext::server::{RequireBearer, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let service = RequireBearer::new(
///     "example",
///     |token: BearerToken| async move {
///         if token.ct_eq("mF_9.B5f-4.1JqM") {
///             Ok("client-1")
///         } else {
///             Err(BearerChallenge::new().with_error(ErrorCode::InvalidToken))
///         }
///     },
///     |_request: Request<Body>, client: &'static str| async move {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from(client))
///     },
/// )?;
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
pub struct RequireBearer<S, F> {
    inner: S,
    check: F,
    realm: Vec<u8>,
    /// The challenge without an error code: the realm and the scope.
    challenge: BearerChallenge,
    /// The longest form body read, when the form body is accepted.
    form_body: Option<usize>,
    uri_query: bool,
}

impl<S, F> RequireBearer<S, F> {
    /// Requires a `Bearer` token for `realm` that `check` accepts before
    /// `inner` answers.
    ///
    /// Fails with [`bearer::Error::InvalidChallenge`] if `realm` holds a
    /// control character other than tab, or DEL, which a quoted string
    /// cannot carry.
    pub fn new(realm: impl Into<Vec<u8>>, check: F, inner: S) -> Result<Self, bearer::Error> {
        let realm = realm.into();
        let challenge = BearerChallenge::new().with_realm(realm.clone())?;
        Ok(Self {
            inner,
            check,
            realm,
            challenge,
            form_body: None,
            uri_query: false,
        })
    }

    /// The `scope` that the wrapper's own challenges announce (§3):
    /// scope tokens separated by single spaces. It goes in the challenges
    /// of requests without a token and in those with
    /// `error="invalid_request"` or `error="invalid_token"` that the
    /// wrapper makes; a challenge the check returns keeps its own.
    pub fn scope(mut self, scope: impl Into<String>) -> Result<Self, bearer::Error> {
        self.challenge = self.challenge.with_scope(scope)?;
        Ok(self)
    }

    /// Accepts the `access_token` of an
    /// `application/x-www-form-urlencoded` request body (§2.2), which
    /// servers MAY support.
    ///
    /// The body of such a request without `Content-Encoding` and without
    /// `Bearer` credentials in `Authorization` is read into memory before
    /// the check, up to `max_len` octets (a longer one gets `413 (Content
    /// Too Large)`), and handed to the service in memory, without its
    /// trailers. The head is passed on unchanged, so its fields still
    /// describe the body as received (`Content-Length` or
    /// `Transfer-Encoding: chunked`, for instance), while the body is now
    /// whole. The bound and the buffering apply only to those requests:
    /// the body of a request with a `Bearer` `Authorization` is not read
    /// and streams to the service as usual, so a token that such a
    /// request also carries in its body is neither used nor refused as a
    /// second method (§2).
    pub fn accept_form_body(mut self, max_len: usize) -> Self {
        self.form_body = Some(max_len);
        self
    }

    /// Whether the `access_token` of the URI query (§2.3) is accepted
    /// (default `false`). RFC 9700 §4.3.2 says that clients MUST NOT send
    /// tokens there, since URIs end up in logs, histories and `Referer`:
    /// accept it only for clients that cannot be changed. Responses to
    /// requests with a token there get `Cache-Control: private`, as §2.3
    /// asks: the directive is appended as a field line of its own, which
    /// adds it to the list of any `Cache-Control` the service set (RFC
    /// 9110 §5.3).
    ///
    /// The request reaches the service with its target unchanged, so the
    /// token stays visible to it, to its logs and to anything it passes
    /// the URI on to: keep such URIs out of logs.
    pub fn accept_uri_query(mut self, accept: bool) -> Self {
        self.uri_query = accept;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// A refusal with `challenge`, with the wrapper's realm if it has
    /// none, and the status of its error code.
    fn refuse(&self, challenge: BearerChallenge) -> Response<Body> {
        let challenge = match challenge.realm() {
            Some(_) => challenge,
            // The realm was checked when the wrapper was built.
            None => challenge
                .clone()
                .with_realm(self.realm.clone())
                .unwrap_or(challenge),
        };
        let built = challenge.to_challenge().or_else(|_| {
            // An error code with characters §3 does not allow.
            self.challenge
                .clone()
                .with_error(ErrorCode::InvalidToken)
                .to_challenge()
        });
        match built {
            Ok(built) => auth::challenge(challenge.status(), &[built]),
            Err(_) => Response::new(ResponseHead::new(StatusCode::UNAUTHORIZED), Body::empty()),
        }
    }

    /// The refusal for `code`.
    fn refuse_with(&self, code: ErrorCode) -> Response<Body> {
        self.refuse(self.challenge.clone().with_error(code))
    }

    /// Takes the form body of `request` if it is accepted and the request
    /// has one: `Ok(None)` if not, and the response to refuse the request
    /// with if it is too large or cannot be read. The caller puts the
    /// body back with [`FormBody::restore`].
    async fn read_form(
        &self,
        request: &mut Request<Body>,
    ) -> Result<Option<FormBody>, Response<Body>> {
        let Some(max_len) = self.form_body else {
            return Ok(None);
        };
        let headers = request.headers();
        let is_form = headers
            .get(HeaderName::CONTENT_TYPE)
            .and_then(|v| MediaType::parse(v.as_bytes()).ok())
            .is_some_and(|m| m.is(MediaType::APPLICATION_FORM_URLENCODED));
        if !is_form || headers.contains(HeaderName::CONTENT_ENCODING) {
            return Ok(None);
        }
        let too_large = || {
            Response::new(
                ResponseHead::new(StatusCode::CONTENT_TOO_LARGE),
                Body::empty(),
            )
        };
        if request.body.length().is_some_and(|n| n > max_len as u64) {
            return Err(too_large());
        }
        let informational = request.body.informational().cloned();
        let body = std::mem::take(&mut request.body);
        match body.collect_limited(max_len).await {
            Ok(data) => Ok(Some(FormBody {
                data,
                informational,
            })),
            Err(e) if matches!(e.kind(), ErrorKind::BodyTooLarge) => Err(too_large()),
            Err(_) => Err(Response::new(
                ResponseHead::new(StatusCode::BAD_REQUEST),
                Body::empty(),
            )),
        }
    }
}

/// A form body read into memory, with what the body it came from carried
/// besides its content.
struct FormBody {
    data: Vec<u8>,
    informational: Option<tokio::sync::mpsc::Sender<ResponseHead>>,
}

impl FormBody {
    /// Puts the body back into `request`, in memory.
    fn restore(self, request: &mut Request<Body>) {
        let mut body = Body::full(self.data);
        if let Some(informational) = self.informational {
            body.set_informational(informational);
        }
        request.body = body;
    }
}

impl<S, F, Fut, I> Service for RequireBearer<S, F>
where
    S: AuthenticatedService<I>,
    F: Fn(BearerToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<I, BearerChallenge>> + Send,
    I: Send,
{
    async fn call(&self, mut request: Request<Body>) -> Response<Body> {
        let Ok(credentials) = auth::authorization(request.headers()) else {
            return self.refuse_with(ErrorCode::InvalidRequest);
        };
        // A request with a token in `Authorization` keeps its body
        // unread: buffering it would only look for a second token.
        let has_bearer = credentials
            .as_ref()
            .is_some_and(|c| c.scheme_is(bearer::SCHEME));
        let form = if has_bearer {
            None
        } else {
            match self.read_form(&mut request).await {
                Ok(form) => form,
                Err(response) => return response,
            }
        };
        let head = &request.head;
        let query = head
            .path
            .as_ref()
            .and_then(|p| p.query())
            .filter(|_| self.uri_query)
            .map(str::as_bytes);
        let content_type = head
            .headers
            .get(HeaderName::CONTENT_TYPE)
            .map_or(&[][..], HeaderValue::as_bytes);
        let mut sources = TokenSources::new().authorization(credentials.as_ref());
        if let Some(form) = &form {
            sources = sources.form_body(&head.method, content_type, &form.data);
        }
        if let Some(query) = query {
            sources = sources.accept_uri_query(query);
        }
        // §2.3: a response to a request with the token in the query
        // is private.
        let private = query.is_some_and(|q| {
            matches!(
                TokenSources::new().accept_uri_query(q).extract(),
                Ok(Some(_))
            )
        });
        let token = match sources.extract() {
            Ok(Some(token)) => token,
            Ok(None) => return self.refuse(self.challenge.clone()),
            Err(error) => {
                let code = error.error_code().unwrap_or(ErrorCode::InvalidRequest);
                return self.refuse_with(code);
            }
        };
        if let Some(form) = form {
            form.restore(&mut request);
        }
        let mut response = match (self.check)(token).await {
            Ok(identity) => self.inner.call(request, identity).await,
            Err(challenge) => self.refuse(challenge),
        };
        if private {
            // Appended as a field line of its own: the same as adding
            // the directive to the list (RFC 9110 §5.3).
            response.headers_mut().append(
                HeaderName::CACHE_CONTROL,
                HeaderValue::from_static("private"),
            );
        }
        response
    }
}

impl<S: fmt::Debug, F> fmt::Debug for RequireBearer<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireBearer")
            .field("inner", &self.inner)
            .field("challenge", &self.challenge)
            .field("form_body", &self.form_body)
            .field("uri_query", &self.uri_query)
            .finish_non_exhaustive()
    }
}
