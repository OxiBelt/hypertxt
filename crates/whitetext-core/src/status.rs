//! Response status codes (RFC 9110 §15).

use core::fmt;
use core::num::NonZeroU16;

/// A response status code (RFC 9110 §15).
///
/// Any three-digit code from 100 to 999 is representable; RFC 9110 defines
/// the classes 1xx to 5xx, and a recipient treats an unknown code as the
/// `x00` code of its class.
///
/// The codes of RFC 9110 and of the extensions that whitetext implements
/// have constants. 102 (Processing) has none: RFC 2518 defined it and
/// RFC 4918, which obsoletes RFC 2518, removed it (RFC 4918 §21.4 and
/// Appendix F.3), so it is handled as any other unknown 1xx code.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode(NonZeroU16);

macro_rules! status_codes {
    ($($(#[$doc:meta])* ($code:literal, $name:ident, $reason:literal);)+) => {
        impl StatusCode {
            $(
                $(#[$doc])*
                pub const $name: Self = match NonZeroU16::new($code) {
                    Some(code) => Self(code),
                    None => unreachable!(),
                };
            )+

            /// The reason phrase that RFC 9110 (or the RFC that registered
            /// the code) gives the code, if it is a known one.
            pub const fn canonical_reason(self) -> Option<&'static str> {
                match self.0.get() {
                    $($code => Some($reason),)+
                    _ => None,
                }
            }
        }
    };
}

status_codes! {
    /// 100 Continue (RFC 9110 §15.2.1).
    (100, CONTINUE, "Continue");
    /// 101 Switching Protocols (RFC 9110 §15.2.2).
    (101, SWITCHING_PROTOCOLS, "Switching Protocols");
    /// 103 Early Hints (RFC 8297 §2).
    (103, EARLY_HINTS, "Early Hints");
    /// 104 Upload Resumption Supported
    /// (draft-ietf-httpbis-resumable-upload-16 §12), a value the draft
    /// suggests and that is provisional until it is published.
    (104, UPLOAD_RESUMPTION_SUPPORTED, "Upload Resumption Supported");
    /// 200 OK (RFC 9110 §15.3.1).
    (200, OK, "OK");
    /// 201 Created (RFC 9110 §15.3.2).
    (201, CREATED, "Created");
    /// 202 Accepted (RFC 9110 §15.3.3).
    (202, ACCEPTED, "Accepted");
    /// 203 Non-Authoritative Information (RFC 9110 §15.3.4).
    (203, NON_AUTHORITATIVE_INFORMATION, "Non-Authoritative Information");
    /// 204 No Content (RFC 9110 §15.3.5).
    (204, NO_CONTENT, "No Content");
    /// 205 Reset Content (RFC 9110 §15.3.6).
    (205, RESET_CONTENT, "Reset Content");
    /// 206 Partial Content (RFC 9110 §15.3.7).
    (206, PARTIAL_CONTENT, "Partial Content");
    /// 207 Multi-Status (RFC 4918 §11.1).
    (207, MULTI_STATUS, "Multi-Status");
    /// 208 Already Reported (RFC 5842 §7.1).
    (208, ALREADY_REPORTED, "Already Reported");
    /// 226 IM Used (RFC 3229 §10.4.1).
    (226, IM_USED, "IM Used");
    /// 300 Multiple Choices (RFC 9110 §15.4.1).
    (300, MULTIPLE_CHOICES, "Multiple Choices");
    /// 301 Moved Permanently (RFC 9110 §15.4.2).
    (301, MOVED_PERMANENTLY, "Moved Permanently");
    /// 302 Found (RFC 9110 §15.4.3).
    (302, FOUND, "Found");
    /// 303 See Other (RFC 9110 §15.4.4).
    (303, SEE_OTHER, "See Other");
    /// 304 Not Modified (RFC 9110 §15.4.5).
    (304, NOT_MODIFIED, "Not Modified");
    /// 307 Temporary Redirect (RFC 9110 §15.4.8).
    (307, TEMPORARY_REDIRECT, "Temporary Redirect");
    /// 308 Permanent Redirect (RFC 9110 §15.4.9).
    (308, PERMANENT_REDIRECT, "Permanent Redirect");
    /// 400 Bad Request (RFC 9110 §15.5.1).
    (400, BAD_REQUEST, "Bad Request");
    /// 401 Unauthorized (RFC 9110 §15.5.2).
    (401, UNAUTHORIZED, "Unauthorized");
    /// 403 Forbidden (RFC 9110 §15.5.4).
    (403, FORBIDDEN, "Forbidden");
    /// 404 Not Found (RFC 9110 §15.5.5).
    (404, NOT_FOUND, "Not Found");
    /// 405 Method Not Allowed (RFC 9110 §15.5.6).
    (405, METHOD_NOT_ALLOWED, "Method Not Allowed");
    /// 406 Not Acceptable (RFC 9110 §15.5.7).
    (406, NOT_ACCEPTABLE, "Not Acceptable");
    /// 408 Request Timeout (RFC 9110 §15.5.9).
    (408, REQUEST_TIMEOUT, "Request Timeout");
    /// 409 Conflict (RFC 9110 §15.5.10).
    (409, CONFLICT, "Conflict");
    /// 410 Gone (RFC 9110 §15.5.11).
    (410, GONE, "Gone");
    /// 411 Length Required (RFC 9110 §15.5.12).
    (411, LENGTH_REQUIRED, "Length Required");
    /// 412 Precondition Failed (RFC 9110 §15.5.13).
    (412, PRECONDITION_FAILED, "Precondition Failed");
    /// 413 Content Too Large (RFC 9110 §15.5.14).
    (413, CONTENT_TOO_LARGE, "Content Too Large");
    /// 414 URI Too Long (RFC 9110 §15.5.15).
    (414, URI_TOO_LONG, "URI Too Long");
    /// 415 Unsupported Media Type (RFC 9110 §15.5.16).
    (415, UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type");
    /// 416 Range Not Satisfiable (RFC 9110 §15.5.17).
    (416, RANGE_NOT_SATISFIABLE, "Range Not Satisfiable");
    /// 417 Expectation Failed (RFC 9110 §15.5.18).
    (417, EXPECTATION_FAILED, "Expectation Failed");
    /// 419 Purpose Declined (draft-ietf-httpbis-pre-denied-01 §2),
    /// provisional until the draft is published.
    (419, PURPOSE_DECLINED, "Purpose Declined");
    /// 421 Misdirected Request (RFC 9110 §15.5.20).
    (421, MISDIRECTED_REQUEST, "Misdirected Request");
    /// 422 Unprocessable Content (RFC 9110 §15.5.21).
    (422, UNPROCESSABLE_CONTENT, "Unprocessable Content");
    /// 423 Locked (RFC 4918 §11.3).
    (423, LOCKED, "Locked");
    /// 424 Failed Dependency (RFC 4918 §11.4).
    (424, FAILED_DEPENDENCY, "Failed Dependency");
    /// 425 Too Early (RFC 8470 §5.2).
    (425, TOO_EARLY, "Too Early");
    /// 426 Upgrade Required (RFC 9110 §15.5.22).
    (426, UPGRADE_REQUIRED, "Upgrade Required");
    /// 428 Precondition Required (RFC 6585 §3).
    (428, PRECONDITION_REQUIRED, "Precondition Required");
    /// 429 Too Many Requests (RFC 6585 §4).
    (429, TOO_MANY_REQUESTS, "Too Many Requests");
    /// 431 Request Header Fields Too Large (RFC 6585 §5).
    (431, REQUEST_HEADER_FIELDS_TOO_LARGE, "Request Header Fields Too Large");
    /// 451 Unavailable For Legal Reasons (RFC 7725 §3).
    (451, UNAVAILABLE_FOR_LEGAL_REASONS, "Unavailable For Legal Reasons");
    /// 500 Internal Server Error (RFC 9110 §15.6.1).
    (500, INTERNAL_SERVER_ERROR, "Internal Server Error");
    /// 501 Not Implemented (RFC 9110 §15.6.2).
    (501, NOT_IMPLEMENTED, "Not Implemented");
    /// 502 Bad Gateway (RFC 9110 §15.6.3).
    (502, BAD_GATEWAY, "Bad Gateway");
    /// 503 Service Unavailable (RFC 9110 §15.6.4).
    (503, SERVICE_UNAVAILABLE, "Service Unavailable");
    /// 504 Gateway Timeout (RFC 9110 §15.6.5).
    (504, GATEWAY_TIMEOUT, "Gateway Timeout");
    /// 505 HTTP Version Not Supported (RFC 9110 §15.6.6).
    (505, HTTP_VERSION_NOT_SUPPORTED, "HTTP Version Not Supported");
    /// 506 Variant Also Negotiates (RFC 2295 §8.1).
    (506, VARIANT_ALSO_NEGOTIATES, "Variant Also Negotiates");
    /// 507 Insufficient Storage (RFC 4918 §11.5).
    (507, INSUFFICIENT_STORAGE, "Insufficient Storage");
    /// 508 Loop Detected (RFC 5842 §7.2).
    (508, LOOP_DETECTED, "Loop Detected");
    /// 511 Network Authentication Required (RFC 6585 §6).
    (511, NETWORK_AUTHENTICATION_REQUIRED, "Network Authentication Required");
}

impl StatusCode {
    /// The status code `code`, which must be from 100 to 999.
    pub const fn from_u16(code: u16) -> Result<Self, InvalidStatusCode> {
        if code < 100 || code > 999 {
            return Err(InvalidStatusCode);
        }
        match NonZeroU16::new(code) {
            Some(code) => Ok(Self(code)),
            None => Err(InvalidStatusCode),
        }
    }

    /// Parses the three ASCII digits of a status code, as in an HTTP/1.1
    /// status line or the HTTP/2 `:status` pseudo-header field.
    pub const fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidStatusCode> {
        let [a, b, c] = *bytes else {
            return Err(InvalidStatusCode);
        };
        if !a.is_ascii_digit() || !b.is_ascii_digit() || !c.is_ascii_digit() {
            return Err(InvalidStatusCode);
        }
        let code = (a - b'0') as u16 * 100 + (b - b'0') as u16 * 10 + (c - b'0') as u16;
        Self::from_u16(code)
    }

    /// The numeric code.
    pub const fn as_u16(self) -> u16 {
        self.0.get()
    }

    /// The three ASCII digits of the code.
    pub const fn as_digits(self) -> [u8; 3] {
        let code = self.0.get();
        [
            b'0' + (code / 100) as u8,
            b'0' + (code / 10 % 10) as u8,
            b'0' + (code % 10) as u8,
        ]
    }

    /// Whether the code is 1xx, interim (RFC 9110 §15.2).
    pub const fn is_informational(self) -> bool {
        matches!(self.0.get(), 100..=199)
    }

    /// Whether the code is 2xx (RFC 9110 §15.3).
    pub const fn is_success(self) -> bool {
        matches!(self.0.get(), 200..=299)
    }

    /// Whether the code is 3xx (RFC 9110 §15.4).
    pub const fn is_redirection(self) -> bool {
        matches!(self.0.get(), 300..=399)
    }

    /// Whether the code is 4xx (RFC 9110 §15.5).
    pub const fn is_client_error(self) -> bool {
        matches!(self.0.get(), 400..=499)
    }

    /// Whether the code is 5xx (RFC 9110 §15.6).
    pub const fn is_server_error(self) -> bool {
        matches!(self.0.get(), 500..=599)
    }
}

impl Default for StatusCode {
    fn default() -> Self {
        Self::OK
    }
}

impl TryFrom<u16> for StatusCode {
    type Error = InvalidStatusCode;

    fn try_from(code: u16) -> Result<Self, Self::Error> {
        Self::from_u16(code)
    }
}

impl From<StatusCode> for u16 {
    fn from(status: StatusCode) -> Self {
        status.as_u16()
    }
}

impl PartialEq<u16> for StatusCode {
    fn eq(&self, other: &u16) -> bool {
        self.as_u16() == *other
    }
}

impl fmt::Debug for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0.get(), f)
    }
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        if let Some(reason) = self.canonical_reason() {
            write!(f, " {reason}")?;
        }
        Ok(())
    }
}

/// The value is not a status code from 100 to 999.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidStatusCode;

impl fmt::Display for InvalidStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP status code")
    }
}

impl core::error::Error for InvalidStatusCode {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn range() {
        assert_eq!(StatusCode::from_u16(99), Err(InvalidStatusCode));
        assert_eq!(StatusCode::from_u16(1000), Err(InvalidStatusCode));
        assert_eq!(StatusCode::from_u16(0), Err(InvalidStatusCode));
        assert_eq!(StatusCode::from_u16(999).unwrap().as_u16(), 999);
    }

    #[test]
    fn digits() {
        assert_eq!(StatusCode::from_bytes(b"404"), Ok(StatusCode::NOT_FOUND));
        assert_eq!(StatusCode::NOT_FOUND.as_digits(), *b"404");
        for bad in [&b"40"[..], b"4040", b"4o4", b"+44", b"099", b""] {
            assert_eq!(StatusCode::from_bytes(bad), Err(InvalidStatusCode));
        }
    }

    #[test]
    fn classes_and_reasons() {
        assert!(StatusCode::CONTINUE.is_informational());
        assert!(StatusCode::NO_CONTENT.is_success());
        assert!(StatusCode::FOUND.is_redirection());
        assert!(StatusCode::GONE.is_client_error());
        assert!(StatusCode::BAD_GATEWAY.is_server_error());
        assert_eq!(StatusCode::OK.to_string(), "200 OK");
        let unknown = StatusCode::from_u16(799).unwrap();
        assert_eq!(unknown.canonical_reason(), None);
        assert_eq!(unknown.to_string(), "799");
    }

    #[test]
    fn extension_codes() {
        for (status, code, reason) in [
            (StatusCode::EARLY_HINTS, 103, "Early Hints"),
            (
                StatusCode::UPLOAD_RESUMPTION_SUPPORTED,
                104,
                "Upload Resumption Supported",
            ),
            (StatusCode::MULTI_STATUS, 207, "Multi-Status"),
            (StatusCode::ALREADY_REPORTED, 208, "Already Reported"),
            (StatusCode::IM_USED, 226, "IM Used"),
            (StatusCode::LOCKED, 423, "Locked"),
            (StatusCode::FAILED_DEPENDENCY, 424, "Failed Dependency"),
            (StatusCode::PURPOSE_DECLINED, 419, "Purpose Declined"),
            (StatusCode::TOO_EARLY, 425, "Too Early"),
            (
                StatusCode::PRECONDITION_REQUIRED,
                428,
                "Precondition Required",
            ),
            (StatusCode::TOO_MANY_REQUESTS, 429, "Too Many Requests"),
            (
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                431,
                "Request Header Fields Too Large",
            ),
            (
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                451,
                "Unavailable For Legal Reasons",
            ),
            (
                StatusCode::VARIANT_ALSO_NEGOTIATES,
                506,
                "Variant Also Negotiates",
            ),
            (
                StatusCode::INSUFFICIENT_STORAGE,
                507,
                "Insufficient Storage",
            ),
            (StatusCode::LOOP_DETECTED, 508, "Loop Detected"),
            (
                StatusCode::NETWORK_AUTHENTICATION_REQUIRED,
                511,
                "Network Authentication Required",
            ),
        ] {
            assert_eq!(status.as_u16(), code);
            assert_eq!(StatusCode::from_u16(code), Ok(status));
            assert_eq!(status.canonical_reason(), Some(reason));
        }
        let processing = StatusCode::from_u16(102).unwrap();
        assert!(processing.is_informational());
        assert_eq!(processing.canonical_reason(), None);
    }
}
