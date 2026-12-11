//! Serialization of message heads (RFC 9112 §2 to §5).
//!
//! The writers emit what the head holds. Choosing the framing fields
//! (`Content-Length`, `Transfer-Encoding`) and the connection options is
//! the job of the connection state machines, which call these writers.

use hypertxt_core::{HeaderMap, HeaderName, Method, RequestHead, ResponseHead, Version};

use crate::error::{Error, UserError};

/// How the request target is written (RFC 9112 §3.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TargetForm {
    /// `GET /path` with the authority in `Host`: for origin servers.
    #[default]
    Origin,
    /// `GET http://host/path`: for forward proxies. A request without a
    /// scheme or authority is still written in origin form.
    Absolute,
}

/// Appends a request line and the header section, with its final empty
/// line, to `out`.
///
/// A `Host` field is written first from the head's authority unless the
/// fields have one. `CONNECT` is written in authority form, and `*` in
/// asterisk form.
pub fn write_request_head(
    head: &RequestHead,
    form: TargetForm,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let invalid = Error::user(UserError::InvalidHead);
    let version = version_str(head.version).ok_or(invalid.clone())?;
    let has_host = head.headers.contains(HeaderName::HOST);
    if !has_host && head.authority.is_none() && head.version == Version::Http11 {
        return Err(invalid);
    }

    out.extend_from_slice(head.method.as_str().as_bytes());
    out.push(b' ');
    if head.method == Method::CONNECT {
        let authority = head.authority.as_ref().ok_or(invalid.clone())?;
        out.extend_from_slice(authority.as_str().as_bytes());
    } else {
        let path = head.path.as_ref().ok_or(invalid)?;
        if let (TargetForm::Absolute, Some(scheme), Some(authority), false) =
            (form, &head.scheme, &head.authority, path.is_asterisk())
        {
            out.extend_from_slice(scheme.as_str().as_bytes());
            out.extend_from_slice(b"://");
            out.extend_from_slice(authority.as_str().as_bytes());
        }
        out.extend_from_slice(path.as_str().as_bytes());
    }
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(b"\r\n");

    if let (false, Some(authority)) = (has_host, &head.authority) {
        out.extend_from_slice(b"host: ");
        out.extend_from_slice(authority.as_str().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    write_fields(&head.headers, out);
    out.extend_from_slice(b"\r\n");
    Ok(())
}

/// Appends a status line and the header section, with its final empty
/// line, to `out`. The reason phrase is the status code's canonical one,
/// or empty.
pub fn write_response_head(head: &ResponseHead, out: &mut Vec<u8>) -> Result<(), Error> {
    let version = version_str(head.version).ok_or(Error::user(UserError::InvalidHead))?;
    out.extend_from_slice(version.as_bytes());
    out.push(b' ');
    out.extend_from_slice(&head.status.as_digits());
    out.push(b' ');
    if let Some(reason) = head.status.canonical_reason() {
        out.extend_from_slice(reason.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    write_fields(&head.headers, out);
    out.extend_from_slice(b"\r\n");
    Ok(())
}

/// Appends field lines to `out`. Names and values are valid by
/// construction: tokens, and values without CR, LF or NUL.
pub(crate) fn write_fields(fields: &HeaderMap, out: &mut Vec<u8>) {
    for (name, value) in fields {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

fn version_str(version: Version) -> Option<&'static str> {
    match version {
        Version::Http11 => Some("HTTP/1.1"),
        Version::Http10 => Some("HTTP/1.0"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::parse::{parse_request, parse_response};
    use hypertxt_core::{Authority, HeaderValue, PathAndQuery, StatusCode, Uri};

    fn written(head: &RequestHead, form: TargetForm) -> Result<String, Error> {
        let mut out = Vec::new();
        write_request_head(head, form, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn request_forms() {
        let uri = Uri::from_bytes(b"http://h:8/p?q").unwrap();
        let mut head = RequestHead::from_uri(Method::GET, uri);
        head.headers
            .append(HeaderName::ACCEPT, HeaderValue::from_static("*/*"));
        assert_eq!(
            written(&head, TargetForm::Origin).unwrap(),
            "GET /p?q HTTP/1.1\r\nhost: h:8\r\naccept: */*\r\n\r\n"
        );
        assert_eq!(
            written(&head, TargetForm::Absolute).unwrap(),
            "GET http://h:8/p?q HTTP/1.1\r\nhost: h:8\r\naccept: */*\r\n\r\n"
        );
        let mut connect = RequestHead::new(Method::CONNECT, PathAndQuery::ROOT);
        connect.path = None;
        connect.authority = Some(Authority::from_bytes(b"h:443").unwrap());
        assert_eq!(
            written(&connect, TargetForm::Origin).unwrap(),
            "CONNECT h:443 HTTP/1.1\r\nhost: h:443\r\n\r\n"
        );
    }

    #[test]
    fn request_needs_host() {
        let mut head = RequestHead::new(Method::GET, PathAndQuery::ROOT);
        assert_eq!(
            written(&head, TargetForm::Origin).unwrap_err().kind(),
            crate::ErrorKind::User(UserError::InvalidHead)
        );
        head.headers
            .append(HeaderName::HOST, HeaderValue::from_static("x"));
        assert_eq!(
            written(&head, TargetForm::Absolute).unwrap(),
            "GET / HTTP/1.1\r\nhost: x\r\n\r\n"
        );
        head.version = Version::Http2;
        assert!(written(&head, TargetForm::Origin).is_err());
    }

    #[test]
    fn round_trips() {
        let uri = Uri::from_bytes(b"http://h/x").unwrap();
        let mut head = RequestHead::from_uri(Method::PUT, uri);
        head.scheme = None;
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(3));
        let mut out = Vec::new();
        write_request_head(&head, TargetForm::Origin, &mut out).unwrap();
        let (parsed, len) = parse_request(&out, &Limits::DEFAULT).unwrap().unwrap();
        assert_eq!(len, out.len());
        assert_eq!(parsed.path, head.path);
        assert_eq!(parsed.authority, head.authority);
        assert_eq!(parsed.headers.get("content-length").unwrap(), "3");

        let mut response = ResponseHead::new(StatusCode::NOT_FOUND);
        response
            .headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
        let mut out = Vec::new();
        write_response_head(&response, &mut out).unwrap();
        assert_eq!(out, b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n");
        let (parsed, _) = parse_response(&out, &Limits::DEFAULT).unwrap().unwrap();
        assert_eq!(parsed, response);
    }
}
