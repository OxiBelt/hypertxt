//! The upload resource of a server (§4 to §10), without I/O.

use alloc::boxed::Box;
use core::fmt;

use super::fields::{
    has_interop_version, set_interop_version, set_upload_complete, set_upload_length,
    set_upload_offset, upload_complete, upload_length, upload_offset,
};
use super::{Limits, PARTIAL_UPLOAD, problem};
use crate::problem_details::{self, ProblemDetails};
use crate::syntax::media_type_essence;
use crate::{HeaderMap, HeaderName, HeaderValue, RequestHead, ResponseHead, StatusCode};

/// Whether the server may send 104 (Upload Resumption Supported) interim
/// responses to `request`: only when it carries this draft's interop
/// version (Appendix B).
pub fn sends_interim(request: &RequestHead) -> bool {
    has_interop_version(&request.headers)
}

/// Sets `Upload-Complete: ?1` on the response of the target resource to a
/// request that completed an upload (§6.2, §8.2): the response then comes
/// from the target resource, not from the upload protocol.
pub fn mark_complete(headers: &mut HeaderMap) {
    set_upload_complete(headers, true);
}

/// The state of an upload resource on the server (§4): its offset, the
/// representation's length once known, whether it is complete, its limits,
/// and its URI (`Location`).
///
/// Every request that creates the upload ([`create`](Self::create)),
/// retrieves the offset ([`offset_response`](Self::offset_response)),
/// appends ([`begin_append`](Self::begin_append)) or cancels
/// ([`cancel`](Self::cancel)) supersedes the transfer in progress (§10):
/// data of an earlier [`Append`] is refused, so the server never answers
/// with an outdated offset, and the I/O layer ends the earlier request.
#[derive(Clone, Debug)]
pub struct Upload {
    location: HeaderValue,
    offset: u64,
    length: Option<u64>,
    limits: Limits,
    state: State,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Active,
    Complete,
    Deactivated,
}

/// One request that transfers representation data to an [`Upload`]: the
/// creation request or an append request.
#[derive(Clone, Debug)]
pub struct Append {
    generation: u64,
    creation: bool,
    completes: bool,
    start: u64,
    received: u64,
    content_length: Option<u64>,
}

impl Append {
    /// Whether the request is the one that created the upload.
    pub fn is_creation(&self) -> bool {
        self.creation
    }

    /// Whether the request completes the upload once its content is
    /// processed (`Upload-Complete: ?1`).
    pub fn completes(&self) -> bool {
        self.completes
    }

    /// The bytes of content processed so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// The offset at which the request's content starts.
    pub fn start(&self) -> u64 {
        self.start
    }
}

/// Why a request was refused, with the response that says so.
#[derive(Clone, Debug)]
pub struct Rejection {
    kind: RejectionKind,
    parts: Box<(ResponseHead, Option<ProblemDetails>)>,
}

/// The reason of a [`Rejection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionKind {
    /// The upload resource was deactivated (cancelled, overrun or lost
    /// state, §4.1): 404 (Not Found).
    Deactivated,
    /// The append request's content is not `application/partial-upload`
    /// (§8.2): 415 (Unsupported Media Type) with `Accept-Patch`.
    MediaType,
    /// The append request has `Content-Encoding` (§8.2): 415.
    ContentEncoding,
    /// The append request lacks a valid `Upload-Offset` or
    /// `Upload-Complete` (§8.2): 400 (Bad Request).
    MissingFields,
    /// The upload is already complete (§8.2): 400 with
    /// `Upload-Complete: ?0`, unless the server replays the final response
    /// to a valid request instead.
    Completed,
    /// The request's offset is not the upload's (§8.2): 409 (Conflict)
    /// with the right `Upload-Offset`.
    MismatchingOffset,
    /// The length indicators disagree (§4.3): 400.
    InconsistentLength,
    /// The representation is larger than `max-size`, or the content would
    /// pass the representation's length; the upload resource is
    /// deactivated (§5.1.1, §8.2): 413 (Content Too Large).
    TooLarge,
    /// The request's content is outside `min-append-size` and
    /// `max-append-size` (§5.1.3, §5.1.4): 413 when too large, 400 when
    /// too small. Data appended before the limit was reached stays.
    AppendSize,
    /// The method is not one of an upload resource: 405 (Method Not
    /// Allowed) with `Allow`.
    Method,
}

impl fmt::Display for RejectionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Deactivated => "upload resource deactivated",
            Self::MediaType => "append content is not application/partial-upload",
            Self::ContentEncoding => "append request has a content coding",
            Self::MissingFields => "append request lacks Upload-Offset or Upload-Complete",
            Self::Completed => "upload already complete",
            Self::MismatchingOffset => "mismatching upload offset",
            Self::InconsistentLength => "inconsistent upload length",
            Self::TooLarge => "upload larger than allowed",
            Self::AppendSize => "request content outside the append limits",
            Self::Method => "method not allowed on an upload resource",
        })
    }
}

/// Why a request with `Upload-Complete` did not create an upload resource
/// ([`Upload::create`]).
#[derive(Clone, Debug)]
pub enum NotCreated {
    /// The request has no valid `Upload-Complete` field: it is a
    /// conventional request.
    NotRequested,
    /// The server does not offer resumption for this representation: its
    /// length is below `min-size`, or `min-size` is set and no length can
    /// be deduced (§5.1.2). The target resource processes the request as
    /// a conventional upload.
    NotOffered,
    /// The request cannot be accepted; send the rejection.
    Rejected(Rejection),
}

/// How the content of an [`Append`] ended (the I/O layer knows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyEnd {
    /// The content was received entirely.
    Complete,
    /// The transfer was interrupted (connection or stream lost, request
    /// cancelled).
    Interrupted,
}

/// The outcome of [`Upload::finish`].
#[derive(Clone, Debug)]
pub enum Finished {
    /// The transfer was interrupted or superseded: the upload keeps what
    /// was processed and stays incomplete (§6.2, §8.2). No response is
    /// sent.
    Interrupted,
    /// All content was appended and the upload continues: send this
    /// response (201 with `Location` for the creation request, 204
    /// otherwise; `Upload-Complete: ?0`).
    Appended(ResponseHead),
    /// The upload is complete: the target resource of the creation request
    /// processes the representation and answers, with
    /// [`mark_complete`] on its response.
    Completed,
    /// The content ended with a length that contradicts the recorded one
    /// (§4.3); the upload stays incomplete.
    Rejected(Rejection),
}

impl Rejection {
    fn new(kind: RejectionKind, status: StatusCode) -> Self {
        let mut head = ResponseHead::new(status);
        set_upload_complete(&mut head.headers, false);
        Self {
            kind,
            parts: Box::new((head, None)),
        }
    }

    /// What was wrong.
    pub fn kind(&self) -> RejectionKind {
        self.kind
    }

    /// The response head, with `Upload-Complete: ?0` where the draft asks
    /// for it and `Content-Type` when there is a problem document.
    pub fn head(&self) -> &ResponseHead {
        &self.parts.0
    }

    /// The problem details (RFC 9457) to send as content, if any; its
    /// [`to_json`](ProblemDetails::to_json) is the content.
    pub fn problem(&self) -> Option<&ProblemDetails> {
        self.parts.1.as_ref()
    }

    /// The response head and the problem details.
    pub fn into_parts(self) -> (ResponseHead, Option<ProblemDetails>) {
        *self.parts
    }

    fn headers(&mut self) -> &mut HeaderMap {
        &mut self.parts.0.headers
    }

    fn with_problem(mut self, problem: ProblemDetails) -> Self {
        self.headers().insert(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static(problem_details::MEDIA_TYPE),
        );
        self.parts.1 = Some(problem);
        self
    }

    fn with_limits(mut self, limits: &Limits) -> Self {
        if let Some(value) = limits.to_header_value() {
            self.headers().insert(HeaderName::UPLOAD_LIMIT, value);
        }
        self
    }

    fn inconsistent() -> Self {
        Self::new(RejectionKind::InconsistentLength, StatusCode::BAD_REQUEST)
            .with_problem(problem::inconsistent_length())
    }
}

/// The length indicators of a creation or append request (§4.3): its
/// `Upload-Length`, and the offset plus the content length when it
/// completes the upload. `Err` when they disagree.
fn indicated_length(
    headers: &HeaderMap,
    offset: u64,
    completes: bool,
    content_length: Option<u64>,
) -> Result<Option<u64>, Rejection> {
    let declared = upload_length(headers);
    let implied = match (completes, content_length) {
        (true, Some(length)) => Some(
            offset
                .checked_add(length)
                .ok_or_else(Rejection::inconsistent)?,
        ),
        _ => None,
    };
    match (declared, implied) {
        (Some(a), Some(b)) if a != b => Err(Rejection::inconsistent()),
        (Some(length), _) | (None, Some(length)) => Ok(Some(length)),
        (None, None) => Ok(None),
    }
}

impl Upload {
    /// Creates the upload resource for `request`, which has
    /// `Upload-Complete` (§6.2), with the server's `limits`, at
    /// `location` (an unguessable URI, §20.1). `content_length` is the
    /// request content's length when the framing gives it.
    ///
    /// The I/O layer then sends [`creation_interim`](Self::creation_interim)
    /// when [`sends_interim`] allows, feeds the content to
    /// [`accept`](Self::accept) and ends with [`finish`](Self::finish).
    pub fn create(
        request: &RequestHead,
        content_length: Option<u64>,
        limits: Limits,
        location: HeaderValue,
    ) -> Result<(Self, Append), NotCreated> {
        let Some(completes) = upload_complete(&request.headers) else {
            return Err(NotCreated::NotRequested);
        };
        let length = indicated_length(&request.headers, 0, completes, content_length)
            .map_err(NotCreated::Rejected)?;
        if let Some(length) = length
            && !limits.allows_length(length)
        {
            let rejection = Rejection::new(RejectionKind::TooLarge, StatusCode::CONTENT_TOO_LARGE);
            return Err(NotCreated::Rejected(rejection.with_limits(&limits)));
        }
        if !limits.offers_resumption(length) {
            return Err(NotCreated::NotOffered);
        }
        if let Some(size) = content_length
            && !limits.allows_append(size, completes)
        {
            return Err(NotCreated::Rejected(append_size(size, &limits)));
        }
        let upload = Self {
            location,
            offset: 0,
            length,
            limits,
            state: State::Active,
            generation: 0,
        };
        let append = Append {
            generation: 0,
            creation: true,
            completes,
            start: 0,
            received: 0,
            content_length,
        };
        Ok((upload, append))
    }

    /// The URI of the upload resource.
    pub fn location(&self) -> &HeaderValue {
        &self.location
    }

    /// The offset: the bytes of representation data processed (§4.1).
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The representation's length, once known (§4.3).
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// The limits of the upload (§5).
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Sets the remaining lifetime announced in `max-age`, which the I/O
    /// layer counts down with its clock (§5.1.5); the end of the lifetime
    /// should not move earlier (§5.3).
    pub fn set_max_age(&mut self, seconds: Option<u64>) {
        self.limits.max_age = seconds;
    }

    /// Whether the upload is complete (§4.2).
    pub fn is_complete(&self) -> bool {
        self.state == State::Complete
    }

    /// Whether the upload resource was deactivated: it rejects every
    /// further request (§4.1, §8.2, §9.2).
    pub fn is_deactivated(&self) -> bool {
        self.state == State::Deactivated
    }

    /// Deactivates the upload resource, for example after losing part of
    /// its state (§4.1) or when its lifetime ended (§5.1.5).
    pub fn deactivate(&mut self) {
        self.state = State::Deactivated;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Whether `append` is still the transfer in progress: a later request
    /// superseded it otherwise (§10), and the I/O layer ends it.
    pub fn is_current(&self, append: &Append) -> bool {
        append.generation == self.generation && self.state == State::Active
    }

    fn deactivated() -> Rejection {
        let mut rejection = Rejection::new(RejectionKind::Deactivated, StatusCode::NOT_FOUND);
        rejection.headers().remove(HeaderName::UPLOAD_COMPLETE);
        no_store(rejection.headers());
        rejection
    }

    /// The 104 (Upload Resumption Supported) interim response that
    /// announces the upload resource to the creation request (§6.2): its
    /// `Location`, its `Upload-Limit` if any, and the interop version.
    pub fn creation_interim(&self) -> ResponseHead {
        let mut head = ResponseHead::new(StatusCode::UPLOAD_RESUMPTION_SUPPORTED);
        head.headers
            .insert(HeaderName::LOCATION, self.location.clone());
        if let Some(value) = self.limits.to_header_value() {
            head.headers.insert(HeaderName::UPLOAD_LIMIT, value);
        }
        set_interop_version(&mut head.headers);
        head
    }

    /// A 104 interim response with the current offset, sent while content
    /// is processed (§6.2, §8.2); it has no `Location`.
    pub fn progress_interim(&self) -> ResponseHead {
        let mut head = ResponseHead::new(StatusCode::UPLOAD_RESUMPTION_SUPPORTED);
        set_upload_offset(&mut head.headers, self.offset);
        set_interop_version(&mut head.headers);
        head
    }

    /// The response to a `HEAD` or `GET` request to the upload resource
    /// (§7.2): 204 (No Content) with `Upload-Offset`, `Upload-Complete`,
    /// `Upload-Length` when known, `Upload-Limit` if any and
    /// `Cache-Control: no-store`; 404 (Not Found) once deactivated. The
    /// transfer in progress is superseded first (§10), so the offset is
    /// final.
    pub fn offset_response(&mut self) -> ResponseHead {
        if self.state == State::Deactivated {
            return Self::deactivated().into_parts().0;
        }
        self.generation = self.generation.wrapping_add(1);
        let mut head = ResponseHead::new(StatusCode::NO_CONTENT);
        set_upload_offset(&mut head.headers, self.offset);
        set_upload_complete(&mut head.headers, self.state == State::Complete);
        if let Some(length) = self.length {
            set_upload_length(&mut head.headers, length);
        }
        if let Some(value) = self.limits.to_header_value() {
            head.headers.insert(HeaderName::UPLOAD_LIMIT, value);
        }
        no_store(&mut head.headers);
        head
    }

    /// The response to a `DELETE` request (§9.2): deactivates the upload
    /// resource, superseding any transfer, and answers 204 (No Content);
    /// 404 when it was already deactivated.
    pub fn cancel(&mut self) -> ResponseHead {
        if self.state == State::Deactivated {
            return Self::deactivated().into_parts().0;
        }
        self.deactivate();
        ResponseHead::new(StatusCode::NO_CONTENT)
    }

    /// The response to another method: 405 (Method Not Allowed) with
    /// `Allow`.
    pub fn method_not_allowed() -> Rejection {
        let mut rejection = Rejection::new(RejectionKind::Method, StatusCode::METHOD_NOT_ALLOWED);
        rejection.headers().insert(
            HeaderName::ALLOW,
            HeaderValue::from_static("GET, HEAD, PATCH, DELETE"),
        );
        rejection
    }

    /// Starts an append (`PATCH`, §8.2) after checking the request: its
    /// media type, the absence of `Content-Encoding`, its `Upload-Offset`
    /// against the upload's offset, its length indicators and the append
    /// limits. `content_length` is the content's length when the framing
    /// gives it. The transfer in progress is superseded first (§10).
    pub fn begin_append(
        &mut self,
        request: &RequestHead,
        content_length: Option<u64>,
    ) -> Result<Append, Rejection> {
        if self.state == State::Deactivated {
            return Err(Self::deactivated());
        }
        self.generation = self.generation.wrapping_add(1);
        let headers = &request.headers;
        let media_type = headers
            .get(HeaderName::CONTENT_TYPE)
            .and_then(|value| media_type_essence(value.as_bytes()));
        if media_type.as_deref() != Some(PARTIAL_UPLOAD) {
            let mut rejection =
                Rejection::new(RejectionKind::MediaType, StatusCode::UNSUPPORTED_MEDIA_TYPE);
            rejection.headers().insert(
                HeaderName::ACCEPT_PATCH,
                HeaderValue::from_static(PARTIAL_UPLOAD),
            );
            return Err(rejection);
        }
        if headers.contains(HeaderName::CONTENT_ENCODING) {
            return Err(Rejection::new(
                RejectionKind::ContentEncoding,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ));
        }
        let (Some(offset), Some(completes)) = (upload_offset(headers), upload_complete(headers))
        else {
            return Err(Rejection::new(
                RejectionKind::MissingFields,
                StatusCode::BAD_REQUEST,
            ));
        };
        if self.state == State::Complete {
            return Err(Rejection::new(
                RejectionKind::Completed,
                StatusCode::BAD_REQUEST,
            ));
        }
        if offset != self.offset {
            let mut rejection =
                Rejection::new(RejectionKind::MismatchingOffset, StatusCode::CONFLICT)
                    .with_problem(problem::mismatching_offset(self.offset, offset));
            set_upload_offset(rejection.headers(), self.offset);
            return Err(rejection);
        }
        let indicated = indicated_length(headers, offset, completes, content_length)?;
        let length = match (self.length, indicated) {
            (Some(known), Some(new)) if known != new => return Err(Rejection::inconsistent()),
            (known, new) => known.or(new),
        };
        if let Some(length) = length {
            if length < self.offset {
                return Err(Rejection::inconsistent());
            }
            if !self.limits.allows_length(length) {
                self.deactivate();
                let rejection =
                    Rejection::new(RejectionKind::TooLarge, StatusCode::CONTENT_TOO_LARGE);
                return Err(rejection.with_limits(&self.limits));
            }
            if let Some(size) = content_length
                && offset.saturating_add(size) > length
            {
                self.deactivate();
                let rejection =
                    Rejection::new(RejectionKind::TooLarge, StatusCode::CONTENT_TOO_LARGE);
                return Err(rejection.with_limits(&self.limits));
            }
        }
        if let Some(size) = content_length
            && !self.limits.allows_append(size, completes)
        {
            return Err(append_size(size, &self.limits));
        }
        self.length = length;
        Ok(Append {
            generation: self.generation,
            creation: false,
            completes,
            start: offset,
            received: 0,
            content_length,
        })
    }

    /// The bytes `append` may still add before it passes the length, the
    /// `max-size` or the `max-append-size` (`None`: no bound).
    pub fn room(&self, append: &Append) -> Option<u64> {
        let to_length = self.length.map(|length| length.saturating_sub(self.offset));
        let to_max = self
            .limits
            .max_size
            .map(|max| max.saturating_sub(self.offset));
        let to_append = self
            .limits
            .max_append_size
            .map(|max| max.saturating_sub(append.received));
        [to_length, to_max, to_append].into_iter().flatten().min()
    }

    /// Records that `n` more bytes of `append`'s content were processed
    /// (stored), and returns the new offset. Call it before storing: when
    /// the bytes would pass the representation's length or `max-size`,
    /// the upload resource is deactivated (§8.2, §5.1.1); when they would
    /// pass `max-append-size`, the request is refused, the data appended
    /// so far stays and `finish` takes the transfer for interrupted.
    /// Either way the bytes are not to be stored, and the I/O layer sends
    /// the rejection and ends the request. A
    /// superseded transfer gets a 404-style deactivated rejection, which
    /// is not sent. The I/O layer frames the content: `n` counts bytes of
    /// the request's content only.
    pub fn accept(&mut self, append: &mut Append, n: u64) -> Result<u64, Rejection> {
        if !self.is_current(append) {
            return Err(Self::deactivated());
        }
        let end = self.offset.checked_add(n);
        let past_length = self
            .length
            .is_some_and(|length| end.is_none_or(|end| end > length));
        // Offsets past the largest Structured Field Integer cannot be
        // written in `Upload-Offset`.
        let past_max = end.is_none_or(|end| end > crate::sf::MAX_INTEGER as u64)
            || self
                .limits
                .max_size
                .is_some_and(|max| end.is_none_or(|end| end > max));
        let Some(end) = end.filter(|_| !past_length && !past_max) else {
            self.deactivate();
            let rejection = Rejection::new(RejectionKind::TooLarge, StatusCode::CONTENT_TOO_LARGE);
            return Err(rejection.with_limits(&self.limits));
        };
        let received = append.received.saturating_add(n);
        if self
            .limits
            .max_append_size
            .is_some_and(|max| received > max)
        {
            // The request ends here: `finish` must not take its content
            // for complete (§8.2).
            self.generation = self.generation.wrapping_add(1);
            return Err(append_size(received, &self.limits));
        }
        append.received = received;
        self.offset = end;
        Ok(end)
    }

    /// Ends `append`: an interrupted transfer keeps what was processed and
    /// leaves the upload incomplete; a complete one either completes the
    /// upload or answers that the data was appended (§6.2, §8.2).
    pub fn finish(&mut self, append: Append, end: BodyEnd) -> Finished {
        if !self.is_current(&append) {
            return Finished::Interrupted;
        }
        // A new generation ends the request's hold on the upload.
        self.generation = self.generation.wrapping_add(1);
        let short = append
            .content_length
            .is_some_and(|length| append.received != length);
        if end == BodyEnd::Interrupted || short {
            return Finished::Interrupted;
        }
        if !append.completes {
            return Finished::Appended(self.appended(&append));
        }
        if self.length.is_some_and(|length| length != self.offset) {
            return Finished::Rejected(Rejection::inconsistent());
        }
        self.length = Some(self.offset);
        self.state = State::Complete;
        Finished::Completed
    }

    fn appended(&self, append: &Append) -> ResponseHead {
        let mut head = if append.creation {
            let mut head = ResponseHead::new(StatusCode::CREATED);
            head.headers
                .insert(HeaderName::LOCATION, self.location.clone());
            if let Some(value) = self.limits.to_header_value() {
                head.headers.insert(HeaderName::UPLOAD_LIMIT, value);
            }
            head
        } else {
            ResponseHead::new(StatusCode::NO_CONTENT)
        };
        set_upload_complete(&mut head.headers, false);
        set_upload_offset(&mut head.headers, self.offset);
        head
    }
}

/// The rejection of content of `size` bytes outside the append limits.
fn append_size(size: u64, limits: &Limits) -> Rejection {
    let too_large = limits.max_append_size.is_some_and(|max| size > max);
    let status = if too_large {
        StatusCode::CONTENT_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    Rejection::new(RejectionKind::AppendSize, status).with_limits(limits)
}

fn no_store(headers: &mut HeaderMap) {
    headers.insert(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
}
