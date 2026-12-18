//! The client side of a resumable upload (§6.1, §7.1, §8.1, §9.1, §11),
//! without I/O.

use core::fmt;

use super::fields::{
    has_interop_version, set_interop_version, set_upload_complete, set_upload_length,
    set_upload_offset, upload_complete, upload_length, upload_offset,
};
use super::{Limits, PARTIAL_UPLOAD};
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

/// What the client does after a response ([`ClientUpload::on_final`],
/// [`ClientUpload::on_offset`], [`ClientUpload::on_interrupted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// The upload is complete and the last response comes from the target
    /// resource of the creation request (§4.2.1): it is the response for
    /// the whole upload, success or not.
    Done,
    /// Append the representation data from this offset (§8.1).
    Append(u64),
    /// Retrieve the offset from the upload resource (`HEAD`, §7.1), then
    /// resume.
    RetrieveOffset,
    /// Retry after a delay (429, §11): retrieve the offset, then resume.
    RetryLater,
    /// The content was too large (413, §5.4, §11): retrieve the offset,
    /// then resume with smaller requests within the append limits.
    Shrink,
    /// The server completed the upload but its final response was lost
    /// (§8.2): append nothing with `Upload-Complete: ?1` to ask for a
    /// replay, or give up.
    CompletedElsewhere,
    /// The upload failed; [`ClientUpload::should_cancel`] says whether to
    /// cancel it (`DELETE`, §9.1).
    Failed(Failure),
}

/// Why an upload failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The server did not announce an upload resource, so nothing can be
    /// resumed (§17.1).
    NoResource,
    /// The upload resource answered with an error that resumption cannot
    /// fix (§11), or a redirect (§4).
    Refused,
    /// The upload resource's URI changed (§6.2).
    LocationChanged,
    /// The limits no longer allow the representation (§5.3, §6.1).
    Limits,
    /// The server's offset or length contradicts what it said before
    /// (§4.1, §4.3).
    Inconsistent,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoResource => "no upload resource to resume",
            Self::Refused => "upload refused",
            Self::LocationChanged => "upload resource URI changed",
            Self::Limits => "upload limits exceeded",
            Self::Inconsistent => "inconsistent upload offset or length",
        })
    }
}

impl core::error::Error for Failure {}

/// What an interim response told the client ([`ClientUpload::on_interim`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interim {
    /// Not a 104 (Upload Resumption Supported) response of this draft's
    /// interop version: ignored (Appendix B).
    Ignored,
    /// The upload resource was announced (or confirmed).
    Resource,
    /// The server processed the data up to this offset; the client can
    /// release it.
    Progress(u64),
}

/// The request in flight that transfers data.
#[derive(Clone, Copy, Debug)]
struct Sent {
    creation: bool,
    offset: u64,
    size: Option<u64>,
    completes: bool,
}

/// The client's view of one resumable upload: the upload resource's URI
/// once announced, the offset the server acknowledged, the
/// representation's length when known and the latest limits.
///
/// The I/O layer sends the creation request with
/// [`creation_headers`](Self::creation_headers), passes every interim
/// response to [`on_interim`](Self::on_interim) and the final one to
/// [`on_final`](Self::on_final) (or calls
/// [`on_interrupted`](Self::on_interrupted)), and follows the returned
/// [`Next`] step with [`offset_headers`](Self::offset_headers) and
/// [`append_headers`](Self::append_headers). It resolves
/// [`resource`](Self::resource) against the creation request's URI, keeps
/// count of retries (§11) and treats the upload resource's origin as its
/// own (§20.7).
#[derive(Clone, Debug, Default)]
pub struct ClientUpload {
    resource: Option<HeaderValue>,
    offset: u64,
    length: Option<u64>,
    limits: Option<Limits>,
    sent: Option<Sent>,
}

impl ClientUpload {
    /// An upload of a representation of `length` bytes, if known.
    pub fn new(length: Option<u64>) -> Self {
        Self {
            length,
            ..Self::default()
        }
    }

    /// The upload resource's URI (a URI reference relative to the creation
    /// request's target), once announced.
    pub fn resource(&self) -> Option<&HeaderValue> {
        self.resource.as_ref()
    }

    /// The offset the server acknowledged: data before it need not be
    /// sent again (§4.1).
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The representation's length, when known.
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// Records the representation's length once the client learns it
    /// (§4.3); the next request announces it.
    pub fn set_length(&mut self, length: u64) {
        self.length = Some(length);
    }

    /// The latest valid limits the server announced (§5).
    pub fn limits(&self) -> Option<&Limits> {
        self.limits.as_ref()
    }

    /// Whether a failed upload should be cancelled: the upload resource is
    /// known (§9.1, §11).
    pub fn should_cancel(&self) -> bool {
        self.resource.is_some()
    }

    /// The content size of the next request for `remaining` bytes (or an
    /// unknown amount), within the known append limits (§5.1.3).
    pub fn next_append_size(&self, remaining: Option<u64>) -> Option<u64> {
        match &self.limits {
            Some(limits) => limits.next_append_size(remaining),
            None => remaining,
        }
    }

    /// Sets the fields of the creation request (§6.1), whose content of
    /// `size` bytes (if known) `completes` the representation or not:
    /// `Upload-Complete`, `Upload-Length` when known and the interop
    /// version. Use it for any method with content (`POST`, `PUT`,
    /// `PATCH`), also to upgrade a conventional upload (§17.1.1).
    pub fn creation_headers(
        &mut self,
        headers: &mut HeaderMap,
        size: Option<u64>,
        completes: bool,
    ) {
        if completes && self.length.is_none() {
            self.length = size;
        }
        set_upload_complete(headers, completes);
        if let Some(length) = self.length {
            set_upload_length(headers, length);
        }
        set_interop_version(headers);
        self.sent = Some(Sent {
            creation: true,
            offset: 0,
            size,
            completes,
        });
    }

    /// Sets the fields of the `HEAD` request that retrieves the offset
    /// (§7.1). Not while a request transfers data (§7.1): the server would
    /// end it.
    pub fn offset_headers(&mut self, headers: &mut HeaderMap) {
        set_interop_version(headers);
        self.sent = None;
    }

    /// Sets the fields of the `DELETE` request that cancels the upload
    /// (§9.1): the interop version (Appendix B). No request is in flight
    /// afterwards.
    pub fn cancel_headers(&mut self, headers: &mut HeaderMap) {
        set_interop_version(headers);
        self.sent = None;
    }

    /// Sets the fields of the `PATCH` request to the upload resource
    /// (§8.1) that appends `size` bytes (if known) at the acknowledged
    /// offset and `completes` the upload or not: `Content-Type:
    /// application/partial-upload`, `Upload-Offset`, `Upload-Complete`,
    /// `Upload-Length` when known and the interop version. Any
    /// `Content-Encoding` is removed: codings belong to the creation
    /// request (§15).
    pub fn append_headers(&mut self, headers: &mut HeaderMap, size: Option<u64>, completes: bool) {
        if completes
            && self.length.is_none()
            && let Some(size) = size
        {
            self.length = self.offset.checked_add(size);
        }
        headers.insert(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static(PARTIAL_UPLOAD),
        );
        headers.remove(HeaderName::CONTENT_ENCODING);
        set_upload_offset(headers, self.offset);
        set_upload_complete(headers, completes);
        if let Some(length) = self.length {
            set_upload_length(headers, length);
        }
        set_interop_version(headers);
        self.sent = Some(Sent {
            creation: false,
            offset: self.offset,
            size,
            completes,
        });
    }

    /// Takes the `Upload-Limit` of `head`, if valid (§5.1): the
    /// representation must still fit (§6.1).
    fn take_limits(&mut self, head: &ResponseHead) -> Result<(), Failure> {
        let Some(Ok(limits)) = Limits::from_headers(&head.headers) else {
            return Ok(());
        };
        // What was acknowledged, or the whole length when known, must
        // still fit.
        let needed = self.length.unwrap_or(self.offset).max(self.offset);
        if !limits.allows_length(needed) {
            return Err(Failure::Limits);
        }
        self.limits = Some(limits);
        Ok(())
    }

    /// Records the upload resource's URI from `head`, which must not
    /// change (§6.2).
    fn take_location(&mut self, head: &ResponseHead) -> Result<bool, Failure> {
        let Some(location) = head.headers.get(HeaderName::LOCATION) else {
            return Ok(false);
        };
        match &self.resource {
            Some(known) if known != location => Err(Failure::LocationChanged),
            Some(_) => Ok(true),
            None => {
                self.resource = Some(location.clone());
                Ok(true)
            }
        }
    }

    /// Records an offset the server reported; it never decreases (§4.1).
    fn advance(&mut self, offset: u64) -> Result<(), Failure> {
        if offset < self.offset || self.length.is_some_and(|length| offset > length) {
            return Err(Failure::Inconsistent);
        }
        self.offset = offset;
        Ok(())
    }

    /// Takes an interim response to the request in flight (§6.1, §8.1,
    /// §12). Only 104 responses with this draft's interop version count;
    /// an `Err` means the client stops the request and cancels the upload.
    pub fn on_interim(&mut self, head: &ResponseHead) -> Result<Interim, Failure> {
        if head.status != StatusCode::UPLOAD_RESUMPTION_SUPPORTED
            || !has_interop_version(&head.headers)
        {
            return Ok(Interim::Ignored);
        }
        let creation = self.sent.is_some_and(|sent| sent.creation);
        let announced = creation && self.take_location(head)?;
        self.take_limits(head)?;
        if let Some(offset) = upload_offset(&head.headers) {
            // A progress offset beyond the data sent is not credible.
            let sent_end = self
                .sent
                .and_then(|sent| sent.size.map(|size| sent.offset.saturating_add(size)));
            if sent_end.is_none_or(|end| offset <= end) && offset >= self.offset {
                self.advance(offset)?;
                return Ok(Interim::Progress(offset));
            }
        }
        Ok(if announced {
            Interim::Resource
        } else {
            Interim::Ignored
        })
    }

    /// Takes the final response to the creation or append request in
    /// flight and says what to do next (§6.1, §8.1, §11).
    pub fn on_final(&mut self, head: &ResponseHead) -> Next {
        let Some(sent) = self.sent.take() else {
            return Next::Failed(Failure::Refused);
        };
        let status = head.status.as_u16();
        let complete = upload_complete(&head.headers);
        if complete == Some(true) {
            return Next::Done;
        }
        if complete.is_none() && sent.completes && sent.creation {
            // §6.1: a response without the field completes the upload when
            // it is a success or when no upload resource was announced.
            if (200..300).contains(&status) || self.resource.is_none() {
                return Next::Done;
            }
        }
        if (200..300).contains(&status) {
            return self.appended(head, sent, complete);
        }
        if let Err(failure) = self.take_limits(head) {
            return Next::Failed(failure);
        }
        if self.resource.is_none() {
            return Next::Failed(Failure::NoResource);
        }
        match status {
            409 if complete == Some(false) => match upload_offset(&head.headers) {
                Some(offset) => self.resume_at(offset),
                None => Next::RetrieveOffset,
            },
            413 => Next::Shrink,
            429 => Next::RetryLater,
            500..=599 => Next::RetrieveOffset,
            _ => Next::Failed(Failure::Refused),
        }
    }

    /// A 2xx final response that does not complete the upload: the whole
    /// content was appended (§4.1.1).
    fn appended(&mut self, head: &ResponseHead, sent: Sent, complete: Option<bool>) -> Next {
        if sent.completes {
            // Any 2xx response to a completing request marks the upload
            // complete (§6.2, §8.2); this one does not.
            return Next::Failed(Failure::Inconsistent);
        }
        if complete != Some(false) {
            // §6.1 and §8.1: a successful response that leaves the upload
            // incomplete says so with `Upload-Complete: ?0`. Without it, a
            // creation response comes from a resource that does not
            // support resumable uploads, whose `Location` is no upload
            // resource.
            return Next::Failed(if sent.creation {
                Failure::NoResource
            } else {
                Failure::Inconsistent
            });
        }
        if sent.creation {
            match self.take_location(head) {
                Ok(true) => {}
                Ok(false) => return Next::Failed(Failure::NoResource),
                Err(failure) => return Next::Failed(failure),
            }
        }
        if let Err(failure) = self.take_limits(head) {
            return Next::Failed(failure);
        }
        let inferred = sent.size.and_then(|size| sent.offset.checked_add(size));
        let offset = match (inferred, upload_offset(&head.headers)) {
            (Some(inferred), Some(reported)) if inferred != reported => {
                return Next::Failed(Failure::Inconsistent);
            }
            (Some(offset), _) | (None, Some(offset)) => offset,
            (None, None) => return Next::RetrieveOffset,
        };
        self.resume_at(offset)
    }

    fn resume_at(&mut self, offset: u64) -> Next {
        match self.advance(offset) {
            Ok(()) => Next::Append(offset),
            Err(failure) => Next::Failed(failure),
        }
    }

    /// The request in flight got no final response (§11): retrieve the
    /// offset when the upload resource is known.
    pub fn on_interrupted(&mut self) -> Next {
        self.sent = None;
        if self.resource.is_some() {
            Next::RetrieveOffset
        } else {
            Next::Failed(Failure::NoResource)
        }
    }

    /// Takes the response to the offset retrieval (§7.1). A 2xx response
    /// with a valid `Upload-Offset` lets the client append; others are
    /// retried with [`Next::RetrieveOffset`] (the client limits the
    /// retries), except 404 (Not Found) and 410 (Gone), which no retry
    /// fixes, and redirects (§7.2).
    pub fn on_offset(&mut self, head: &ResponseHead) -> Next {
        let status = head.status.as_u16();
        if !(200..300).contains(&status) {
            return match status {
                300..=399 | 404 | 410 => Next::Failed(Failure::Refused),
                _ => Next::RetrieveOffset,
            };
        }
        let Some(offset) = upload_offset(&head.headers) else {
            return Next::RetrieveOffset;
        };
        if let Err(failure) = self.take_limits(head) {
            return Next::Failed(failure);
        }
        if let Some(length) = upload_length(&head.headers) {
            // A length below an offset is as inconsistent as a changed one.
            let below = length < self.offset.max(offset);
            match self.length {
                Some(known) if known != length => return Next::Failed(Failure::Inconsistent),
                _ if below => return Next::Failed(Failure::Inconsistent),
                _ => self.length = Some(length),
            }
        }
        if upload_complete(&head.headers) == Some(true) {
            return match self.advance(offset) {
                Ok(()) => Next::CompletedElsewhere,
                Err(failure) => Next::Failed(failure),
            };
        }
        self.resume_at(offset)
    }
}
