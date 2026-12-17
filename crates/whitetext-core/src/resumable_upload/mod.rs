//! Resumable uploads (draft-ietf-httpbis-resumable-upload-16), without I/O.
//!
//! A client that uploads a representation in a request (`POST`, `PUT`,
//! `PATCH`, any method with content) adds `Upload-Complete`; a server that
//! supports resumption creates an *upload resource* for it and names it in
//! a 104 (Upload Resumption Supported) interim response, or in a 201
//! (Created) response when the client sends the representation in parts.
//! After an interruption, the client asks the upload resource for the
//! offset the server reached (`HEAD`), appends the rest (`PATCH` with
//! `application/partial-upload`), or cancels the upload (`DELETE`):
//!
//! ```text
//! POST /files            Upload-Complete: ?1, Upload-Length: 1000
//!   104                  Location: /uploads/x, Upload-Limit: max-size=…
//!   (connection lost after 400 bytes)
//! HEAD /uploads/x        → 204, Upload-Offset: 400
//! PATCH /uploads/x       Upload-Offset: 400, Upload-Complete: ?1, 600 bytes
//!   → 201 Created        Upload-Complete: ?1 (the answer of POST /files)
//! ```
//!
//! This module has:
//!
//! - the fields of the upload state: `Upload-Offset`, `Upload-Complete`,
//!   `Upload-Length` ([`upload_offset`], [`upload_complete`],
//!   [`upload_length`] and their setters; §4), each a Structured Field Item
//!   that the recipient ignores when its value is not of the right type,
//!   and `Upload-Draft-Interop-Version` ([`INTEROP_VERSION`], Appendix B),
//!   which clients send and servers check before sending 104;
//! - the limits of `Upload-Limit` ([`Limits`], §5), checked as a whole;
//! - the media type [`PARTIAL_UPLOAD`] of appended data (§13), and the
//!   status code [`StatusCode::UPLOAD_RESUMPTION_SUPPORTED`] (always
//!   available);
//! - the problem types of §14 ([`problem`]);
//! - the upload resource of a server ([`server::Upload`]): creation,
//!   offset retrieval, append and cancellation with the checks of §6.2 to
//!   §9.2, the concurrency rule of §10 (a new request supersedes the
//!   transfer in progress) and the responses to send;
//! - the client's view of an upload ([`client::ClientUpload`]): the
//!   fields of its requests, the checks of interim and final responses,
//!   and the next step after each (§6.1 to §9.1, the heuristics of §11).
//!
//! The draft registers 104 as a suggested value and is not final: this
//! module implements revision 16 (interop version 11) and changes with the
//! draft.
//!
//! [`StatusCode::UPLOAD_RESUMPTION_SUPPORTED`]: crate::StatusCode::UPLOAD_RESUMPTION_SUPPORTED

pub mod client;
#[cfg(test)]
mod client_tests;
mod fields;
mod limits;
pub mod problem;
pub mod server;
#[cfg(test)]
mod server_tests;
#[cfg(test)]
mod tests;

pub use fields::{
    INTEROP_VERSION, has_interop_version, interop_version, set_interop_version,
    set_upload_complete, set_upload_length, set_upload_offset, upload_complete, upload_length,
    upload_offset,
};
pub use limits::{InvalidLimits, Limits};

/// The media type of the content of an upload append request (§13): a
/// contiguous block of the representation data.
pub const PARTIAL_UPLOAD: &str = "application/partial-upload";

/// Whether a request with `headers` asks for an upload resource: it has a
/// valid `Upload-Complete` field (§6). An `OPTIONS` request with the field
/// would be such a request too, so a client discovering limits leaves it
/// out (§5.2).
pub fn is_upload_creation(headers: &crate::HeaderMap) -> bool {
    upload_complete(headers).is_some()
}
