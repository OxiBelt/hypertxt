//! The problem types of §14 (RFC 9457).

use alloc::string::String;

use crate::StatusCode;
use crate::problem_details::ProblemDetails;

/// The problem type of an append whose `Upload-Offset` is not the upload's
/// offset (§14.1), recommended with 409 (Conflict).
pub const MISMATCHING_UPLOAD_OFFSET: &str =
    "https://iana.org/assignments/http-problem-types#mismatching-upload-offset";

/// The problem type of a request with inconsistent length values (§14.2),
/// with 400 (Bad Request).
pub const INCONSISTENT_UPLOAD_LENGTH: &str =
    "https://iana.org/assignments/http-problem-types#inconsistent-upload-length";

/// The problem details of a mismatching offset, with the upload's
/// `expected-offset` and the request's `provided-offset` (§14.1).
pub fn mismatching_offset(expected: u64, provided: u64) -> ProblemDetails {
    let problem = ProblemDetails::new()
        .with_type(MISMATCHING_UPLOAD_OFFSET)
        .with_status(StatusCode::CONFLICT)
        .with_title("offset from request does not match offset of resource");
    // The member names are not reserved by RFC 9457 §3.1.
    let problem = match problem.clone().with_extension("expected-offset", expected) {
        Ok(problem) => problem,
        Err(_) => problem,
    };
    match problem.clone().with_extension("provided-offset", provided) {
        Ok(problem) => problem,
        Err(_) => problem,
    }
}

/// The problem details of inconsistent length values (§14.2).
pub fn inconsistent_length() -> ProblemDetails {
    ProblemDetails::new()
        .with_type(INCONSISTENT_UPLOAD_LENGTH)
        .with_status(StatusCode::BAD_REQUEST)
        .with_title(String::from("inconsistent length values for upload"))
}
