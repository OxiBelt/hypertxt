//! The integrity fields of messages: `Content-Digest` and `Repr-Digest`
//! (RFC 9530) and `Unencoded-Digest` (draft-ietf-httpbis-unencoded-digest-05),
//! added to bodies as they are sent and checked as they are read.
//!
//! [`Integrity`] adds the fields to a request or a response
//! ([`add_to_request`](Integrity::add_to_request),
//! [`add_to_response`](Integrity::add_to_response)), or the ones a request
//! asks for in its `Want-*` fields
//! ([`answer_preferences`](Integrity::answer_preferences)), and checks the
//! fields of a received message while its body is read
//! ([`verify_request`](Integrity::verify_request),
//! [`verify_response`](Integrity::verify_response)).
//!
//! A body held in memory gets the fields in its header section. A streamed
//! body is hashed as it is sent and gets them in its trailer section, which
//! RFC 9530 §6.4 and the draft (§3) allow; an HTTP/1.1 peer receives them
//! only if the body is sent chunked.
//!
//! # Which fields apply
//!
//! whitetext applies no content coding, so the bytes of a message's
//! content are all it can digest:
//!
//! - `Content-Digest` always covers them.
//! - `Repr-Digest` covers them when they are the whole selected
//!   representation: not for a response to `HEAD`, nor a 206 (Partial
//!   Content), 204 (No Content) or 304 (Not Modified), nor a request with
//!   `Content-Range`.
//! - `Unencoded-Digest` covers them when they are the whole representation
//!   and it has no content coding ([`is_unencoded`]). A message whose
//!   `Content-Encoding` names a coding is not decoded, so its
//!   `Unencoded-Digest` is not added and cannot be checked here; a sender
//!   that knows the digest of the decoded representation adds it with
//!   [`Digests::to_header_value`]. It is never added to an `aes128gcm`
//!   message, where it would reveal information about the plaintext (draft
//!   §7).
//!
//! # Verification
//!
//! A checked body passes its data on as it arrives, hashing it with every
//! algorithm the provider supports, and checks the fields of the header and
//! trailer sections at its end. A digest that does not match ends the body
//! with [`ErrorKind::Integrity`] instead of its end, so the data read so
//! far must not be trusted until the body ends without an error. A field
//! that does not apply to the message, cannot be parsed (RFC 9651 §4.2) or
//! has no supported algorithm is ignored, unless it is
//! [required](Integrity::require). The fields protect against accidental
//! corruption, not against an attacker on the path who can change both
//! the content and the fields (RFC 9530 §6.1).
//!
//! The wrappers spawn a task on the current Tokio runtime that moves the
//! data; outside a runtime, the body fails with [`ErrorKind::Integrity`].
//!
//! [`is_unencoded`]: whitetext_security::digest_fields::is_unencoded
//! [`Digests::to_header_value`]: whitetext_security::digest_fields::Digests::to_header_value

use std::fmt;
use std::future::Future;

use whitetext_core::{HeaderMap, Method, Request, Response, StatusCode};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::digest_fields::{
    self, Algorithm, DigestHasher, Digests, IntegrityField, VerifyError, is_unencoded,
    unencoded_digest_is_sensitive,
};

use crate::body::{Body, Frame};
use crate::error::{Error, ErrorKind};

/// Frames buffered between a checked or digested body and its reader.
const CHANNEL: usize = 8;

/// Why a body failed its integrity check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IntegrityError {
    /// A digest of the field does not match the content.
    Mismatch(IntegrityField),
    /// A required field is absent, cannot be parsed or has no digest of a
    /// supported algorithm.
    Missing(IntegrityField),
    /// A required field does not apply to the message (see the [module
    /// documentation](self)), so it cannot be checked.
    NotApplicable(IntegrityField),
    /// No Tokio runtime was there to move the body.
    NoRuntime,
}

impl fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch(field) => write!(f, "{} does not match", field.name()),
            Self::Missing(field) => write!(f, "no usable {}", field.name()),
            Self::NotApplicable(field) => {
                write!(f, "{} cannot be checked on this message", field.name())
            }
            Self::NoRuntime => f.write_str("no Tokio runtime to check the body"),
        }
    }
}

impl std::error::Error for IntegrityError {}

/// What a message's content is, for deciding which fields apply.
#[derive(Clone, Copy, Debug)]
struct Scope {
    /// The content is the whole selected representation.
    whole: bool,
    /// The representation has no content coding.
    unencoded: bool,
    /// The representation has an encrypting content coding.
    sensitive: bool,
    /// The message has no content whatever its body: a response to
    /// `HEAD`, a 1xx, 204 or 304 response (RFC 9530 §2, Appendix B.2).
    no_content: bool,
}

impl Scope {
    fn of_request(headers: &HeaderMap) -> Self {
        Self::new(
            !headers.contains(whitetext_core::HeaderName::CONTENT_RANGE),
            headers,
        )
    }

    fn of_response(method: &Method, status: StatusCode, headers: &HeaderMap) -> Self {
        let no_content = *method == Method::HEAD
            || matches!(status.as_u16(), 204 | 304)
            || status.is_informational();
        let mut scope = Self::new(!no_content && status.as_u16() != 206, headers);
        scope.no_content = no_content;
        scope
    }

    fn new(whole: bool, headers: &HeaderMap) -> Self {
        Self {
            whole,
            unencoded: is_unencoded(headers),
            sensitive: unencoded_digest_is_sensitive(headers),
            no_content: false,
        }
    }

    /// Whether the content's digest is the field's value.
    fn applies(self, field: IntegrityField) -> bool {
        match field {
            IntegrityField::Content => true,
            IntegrityField::Representation => self.whole,
            IntegrityField::Unencoded => self.whole && self.unencoded,
        }
    }

    /// Whether the field may be added.
    fn may_add(self, field: IntegrityField) -> bool {
        self.applies(field) && !(field == IntegrityField::Unencoded && self.sensitive)
    }
}

/// Adds and checks the integrity fields of messages with the hashes of a
/// crypto provider (see the [module documentation](self)).
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), whitetext::Error> {
/// use whitetext::client::Client;
/// use whitetext::integrity::Integrity;
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::digest_fields::IntegrityField;
/// use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, Uri};
///
/// let integrity = Integrity::new(provider()).require(IntegrityField::Unencoded);
/// let uri = Uri::from_bytes(b"http://example.com/report").expect("a valid URI");
/// let mut head = RequestHead::from_uri(Method::GET, uri);
/// head.headers.insert(
///     IntegrityField::Unencoded.preference_name(),
///     HeaderValue::from_static("sha-256=10"),
/// );
/// let response = Client::new().request(Request::new(head, Body::empty())).await?;
/// let response = integrity.verify_response(&Method::GET, response);
/// // Fails with ErrorKind::Integrity if the digest is wrong or missing.
/// let report = response.body.collect().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Integrity {
    provider: &'static CryptoProvider,
    algorithms: Vec<Algorithm>,
    required: Vec<IntegrityField>,
}

impl fmt::Debug for Integrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Integrity")
            .field("algorithms", &self.algorithms)
            .field("required", &self.required)
            .finish_non_exhaustive()
    }
}

impl Integrity {
    /// Integrity fields with the hashes of `provider`, sent with `sha-256`
    /// and requiring nothing.
    pub fn new(provider: &'static CryptoProvider) -> Self {
        Self {
            provider,
            algorithms: vec![Algorithm::Sha256],
            required: Vec::new(),
        }
    }

    /// Sends digests of `algorithms` instead. Fails with
    /// [`digest_fields::Error::Deprecated`] for a deprecated algorithm and
    /// with [`digest_fields::Error::NoAlgorithm`] for none.
    pub fn algorithms(mut self, algorithms: &[Algorithm]) -> Result<Self, digest_fields::Error> {
        DigestHasher::new(self.provider, algorithms)?;
        self.algorithms = algorithms.to_vec();
        Ok(self)
    }

    /// Requires `field` on checked messages: a message without a usable
    /// one, or on which it does not apply, fails the check.
    pub fn require(mut self, field: IntegrityField) -> Self {
        if !self.required.contains(&field) {
            self.required.push(field);
        }
        self
    }

    /// Adds `fields` to `request`, those that apply to it.
    pub fn add_to_request(
        &self,
        request: Request<Body>,
        fields: &[IntegrityField],
    ) -> Request<Body> {
        let scope = Scope::of_request(request.headers());
        let plan = self.plan(scope, fields.iter().map(|&f| (f, self.algorithms.clone())));
        let (mut head, body) = request.into_parts();
        let body = add(
            self.provider,
            &mut head.headers,
            body,
            plan,
            scope.no_content,
        );
        Request::new(head, body)
    }

    /// Adds `fields` to `response`, an answer to a `method` request, those
    /// that apply to it.
    pub fn add_to_response(
        &self,
        method: &Method,
        response: Response<Body>,
        fields: &[IntegrityField],
    ) -> Response<Body> {
        let scope = Scope::of_response(method, response.status(), response.headers());
        let plan = self.plan(scope, fields.iter().map(|&f| (f, self.algorithms.clone())));
        let (mut head, body) = response.into_parts();
        let body = add(
            self.provider,
            &mut head.headers,
            body,
            plan,
            scope.no_content,
        );
        Response::new(head, body)
    }

    /// Adds to `response` the fields that `request` asks for with
    /// `Want-Content-Digest`, `Want-Repr-Digest` and
    /// `Want-Unencoded-Digest`, each with the request's most preferred
    /// algorithm that the provider supports. Preferences are hints (RFC
    /// 9530 §4): a field whose preference names no such algorithm, or that
    /// does not apply to the response, is not added.
    pub fn answer_preferences(
        &self,
        request: &whitetext_core::RequestHead,
        response: Response<Body>,
    ) -> Response<Body> {
        let scope = Scope::of_response(&request.method, response.status(), response.headers());
        let wanted = IntegrityField::ALL.into_iter().filter_map(|field| {
            let want = field.preference_from_headers(&request.headers)?.ok()?;
            let supported: Vec<Algorithm> = Algorithm::SUPPORTED
                .iter()
                .copied()
                .filter(|&a| DigestHasher::new(self.provider, &[a]).is_ok())
                .collect();
            let algorithm = want.preferred_among(&supported)?;
            Some((field, vec![algorithm]))
        });
        let plan = self.plan(scope, wanted);
        let (mut head, body) = response.into_parts();
        let body = add(
            self.provider,
            &mut head.headers,
            body,
            plan,
            scope.no_content,
        );
        Response::new(head, body)
    }

    /// Checks the integrity fields of a received `request` while its body
    /// is read (see the [module documentation](self#verification)).
    pub fn verify_request(&self, request: Request<Body>) -> Request<Body> {
        let scope = Scope::of_request(request.headers());
        let (head, body) = request.into_parts();
        let body = self.verify(scope, head.headers.clone(), body);
        Request::new(head, body)
    }

    /// Checks the integrity fields of `response`, an answer to a `method`
    /// request, while its body is read.
    pub fn verify_response(&self, method: &Method, response: Response<Body>) -> Response<Body> {
        let scope = Scope::of_response(method, response.status(), response.headers());
        let (head, body) = response.into_parts();
        let body = self.verify(scope, head.headers.clone(), body);
        Response::new(head, body)
    }

    /// The fields to add and their algorithms, those that may be added.
    fn plan(
        &self,
        scope: Scope,
        fields: impl Iterator<Item = (IntegrityField, Vec<Algorithm>)>,
    ) -> Vec<(IntegrityField, Vec<Algorithm>)> {
        let mut plan: Vec<(IntegrityField, Vec<Algorithm>)> = Vec::new();
        for (field, algorithms) in fields {
            if scope.may_add(field) && !plan.iter().any(|(f, _)| *f == field) {
                plan.push((field, algorithms));
            }
        }
        plan
    }

    fn verify(&self, scope: Scope, headers: HeaderMap, body: Body) -> Body {
        let length = body.length();
        let provider = self.provider;
        let check = Check {
            required: self.required.clone(),
            scope,
            headers,
        };
        spawn_relay(body, length, move |mut body, mut tx| async move {
            // A provider without any supported hash checks nothing: every
            // field is then unusable, which only a requirement refuses.
            let mut hasher = DigestHasher::supported_by(provider).ok();
            let mut trailers = None;
            while let Some(frame) = body.frame().await {
                match frame {
                    Ok(Frame::Data(data)) => {
                        if let Some(hasher) = &mut hasher {
                            hasher.update(&data);
                        }
                        if tx.send_data(data).await.is_err() {
                            return;
                        }
                    }
                    Ok(Frame::Trailers(fields)) => trailers = Some(fields),
                    Err(error) => return tx.abort(error).await,
                }
            }
            match check.finish(hasher.map(DigestHasher::finish), trailers.as_ref()) {
                Err(error) => tx.abort(Error::new(ErrorKind::Integrity(error))).await,
                Ok(()) => match trailers {
                    Some(trailers) => {
                        let _ = tx.send_trailers(trailers).await;
                    }
                    None => tx.finish(),
                },
            }
        })
    }
}

/// The check of a received body's fields at its end.
struct Check {
    required: Vec<IntegrityField>,
    scope: Scope,
    headers: HeaderMap,
}

impl Check {
    fn finish(
        &self,
        computed: Option<Digests>,
        trailers: Option<&HeaderMap>,
    ) -> Result<(), IntegrityError> {
        for field in IntegrityField::ALL {
            let required = self.required.contains(&field);
            let sections = [Some(&self.headers), trailers];
            let mut usable = false;
            for section in sections.into_iter().flatten() {
                let Some(Ok(received)) = field.from_headers(section) else {
                    continue;
                };
                if !received.has_supported() {
                    continue;
                }
                if !self.scope.applies(field) {
                    continue;
                }
                let Some(computed) = &computed else {
                    continue;
                };
                match received.verify(computed) {
                    Ok(_) => usable = true,
                    Err(VerifyError::Mismatch(_)) => return Err(IntegrityError::Mismatch(field)),
                    // Digests this side cannot compute (`NotComputed`,
                    // `NoSupportedDigest`) are ignored (RFC 9530 §6.6).
                    Err(_) => {}
                }
            }
            if required && !usable {
                return Err(if self.scope.applies(field) {
                    IntegrityError::Missing(field)
                } else {
                    IntegrityError::NotApplicable(field)
                });
            }
        }
        Ok(())
    }
}

/// Adds the fields of `plan` to `headers` (a body in memory) or to the
/// trailers of `body` (a streamed one).
fn add(
    provider: &'static CryptoProvider,
    headers: &mut HeaderMap,
    body: Body,
    plan: Vec<(IntegrityField, Vec<Algorithm>)>,
    no_content: bool,
) -> Body {
    if plan.is_empty() {
        return body;
    }
    let all: Vec<Algorithm> = plan.iter().flat_map(|(_, a)| a.iter().copied()).collect();
    let Ok(mut hasher) = DigestHasher::new(provider, &all) else {
        return body;
    };
    if no_content {
        // The body is never sent: the content is empty.
        insert(headers, &hasher.finish(), &plan);
        return body;
    }
    if let Some(data) = body.full_data() {
        hasher.update(data);
        insert(headers, &hasher.finish(), &plan);
        return body;
    }
    // Trailers need a body of unknown length: chunked in HTTP/1.1.
    spawn_relay(body, None, move |mut body, mut tx| async move {
        let mut trailers = HeaderMap::new();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(Frame::Data(data)) => {
                    hasher.update(&data);
                    if tx.send_data(data).await.is_err() {
                        return;
                    }
                }
                Ok(Frame::Trailers(fields)) => trailers = fields,
                Err(error) => return tx.abort(error).await,
            }
        }
        insert(&mut trailers, &hasher.finish(), &plan);
        let _ = tx.send_trailers(trailers).await;
    })
}

/// Inserts each field of `plan` with its algorithms' digests.
fn insert(headers: &mut HeaderMap, digests: &Digests, plan: &[(IntegrityField, Vec<Algorithm>)]) {
    for (field, algorithms) in plan {
        let known: Vec<(Algorithm, &[u8])> = algorithms
            .iter()
            .filter_map(|&a| digests.get(a).map(|d| (a, d)))
            .collect();
        let value = Digests::from_known(&known).and_then(|d| d.to_header_value());
        if let Ok(value) = value {
            headers.insert(field.name(), value);
        }
    }
}

/// A body fed by `relay`, which a task on the current runtime runs with
/// `body` and the new body's sender. Outside a runtime, the new body fails.
fn spawn_relay<F, Fut>(body: Body, length: Option<u64>, relay: F) -> Body
where
    F: FnOnce(Body, crate::body::BodySender) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (tx, out) = Body::channel_with_length(CHANNEL, length);
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(relay(body, tx));
        }
        Err(_) => tx.fail(Error::new(ErrorKind::Integrity(IntegrityError::NoRuntime))),
    }
    out
}
