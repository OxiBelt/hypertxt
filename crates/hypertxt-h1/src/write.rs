//! Serialization of message heads (RFC 9112 §2 to §5).
//!
//! The writers emit what the head holds. Choosing the framing fields
//! (`Content-Length`, `Transfer-Encoding`) and the connection options is
//! the job of the connection state machines, which call these writers.

use whitetext_core::{
    Authority, HeaderMap, HeaderName, Method, RequestHead, ResponseHead, Version,
};

use crate::error::{Error, UserError};
use crate::parse::is_field_byte;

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
/// asterisk form. Nothing is appended when the head is refused
/// ([`UserError::InvalidHead`]): a version other than HTTP/1.0 and
/// HTTP/1.1, no target, `CONNECT` without a port, `*` with a method other
/// than `OPTIONS`, no authority and no `Host` in HTTP/1.1, several `Host`
/// fields, one that is not an authority or that differs from the head's
/// authority, a field value that HTTP/1.1 cannot carry (see
/// [`check_fields`]), or a [`protocol`](RequestHead::protocol), which only
/// extended `CONNECT` in HTTP/2 carries (RFC 8441).
pub fn write_request_head(
    head: &RequestHead,
    form: TargetForm,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let invalid = || Error::user(UserError::InvalidHead);
    let version = version_str(head.version).ok_or_else(invalid)?;
    if head.protocol.is_some() {
        return Err(invalid());
    }
    let mut hosts = head.headers.get_all(HeaderName::HOST);
    let has_host = match (hosts.next(), hosts.next()) {
        (None, _) => false,
        (Some(host), None) => {
            let host = host.as_bytes();
            let valid = match &head.authority {
                // The Host field must be identical to the authority
                // (RFC 9112 §3.2).
                Some(authority) => host.eq_ignore_ascii_case(authority.as_str().as_bytes()),
                None => host.is_empty() || Authority::from_bytes(host).is_ok(),
            };
            if !valid {
                return Err(invalid());
            }
            true
        }
        (Some(_), Some(_)) => return Err(invalid()),
    };
    if !has_host && head.authority.is_none() && head.version == Version::Http11 {
        return Err(invalid());
    }
    check_fields(&head.headers)?;

    let mut line = Vec::with_capacity(64);
    line.extend_from_slice(head.method.as_str().as_bytes());
    line.push(b' ');
    if head.method == Method::CONNECT {
        let authority = head.authority.as_ref().ok_or_else(invalid)?;
        if authority.port().is_none() {
            return Err(invalid());
        }
        line.extend_from_slice(authority.as_str().as_bytes());
    } else {
        let path = head.path.as_ref().ok_or_else(invalid)?;
        if path.is_asterisk() && head.method != Method::OPTIONS {
            return Err(invalid());
        }
        if let (TargetForm::Absolute, Some(scheme), Some(authority), false) =
            (form, &head.scheme, &head.authority, path.is_asterisk())
        {
            line.extend_from_slice(scheme.as_str().as_bytes());
            line.extend_from_slice(b"://");
            line.extend_from_slice(authority.as_str().as_bytes());
        }
        line.extend_from_slice(path.as_str().as_bytes());
    }
    line.push(b' ');
    line.extend_from_slice(version.as_bytes());
    line.extend_from_slice(b"\r\n");

    out.extend_from_slice(&line);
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
/// or empty. Nothing is appended when the head is refused: a version other
/// than HTTP/1.0 and HTTP/1.1, or a field value that HTTP/1.1 cannot carry.
pub fn write_response_head(head: &ResponseHead, out: &mut Vec<u8>) -> Result<(), Error> {
    let version = version_str(head.version).ok_or(Error::user(UserError::InvalidHead))?;
    check_fields(&head.headers)?;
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

/// Checks that every field value is one HTTP/1.1 can carry and reads back
/// unchanged: no control characters other than HTAB, and no leading or
/// trailing whitespace (RFC 9110 §5.5). [`HeaderValue`] allows more, for
/// the other HTTP versions.
///
/// [`HeaderValue`]: whitetext_core::HeaderValue
pub fn check_fields(fields: &HeaderMap) -> Result<(), Error> {
    for (_, value) in fields {
        let bytes = value.as_bytes();
        let valid = bytes.iter().all(|&b| is_field_byte(b))
            && !matches!(bytes.first(), Some(b' ' | b'\t'))
            && !matches!(bytes.last(), Some(b' ' | b'\t'));
        if !valid {
            return Err(Error::user(UserError::InvalidHead));
        }
    }
    Ok(())
}

/// Appends field lines to `out`. The caller checked them with
/// [`check_fields`].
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
    use whitetext_core::{Authority, HeaderValue, PathAndQuery, StatusCode, Uri};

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
        head.authority = Some(Authority::from_bytes(b"X").unwrap());
        assert_eq!(
            written(&head, TargetForm::Origin).unwrap(),
            "GET / HTTP/1.1\r\nhost: x\r\n\r\n"
        );
        head.version = Version::Http2;
        assert!(written(&head, TargetForm::Origin).is_err());
    }

    #[test]
    fn refused_heads_write_nothing() {
        let invalid = crate::ErrorKind::User(UserError::InvalidHead);
        let ok = RequestHead::from_uri(Method::GET, Uri::from_bytes(b"http://h/").unwrap());
        let mut cases = Vec::new();
        let mut head = ok.clone();
        head.method = Method::CONNECT;
        cases.push(head.clone());
        head.authority = Some(Authority::from_bytes(b"h").unwrap());
        cases.push(head);
        let mut head = ok.clone();
        head.path = Some(PathAndQuery::ASTERISK);
        cases.push(head);
        let mut head = ok.clone();
        head.path = None;
        cases.push(head);
        let mut head = ok.clone();
        head.method = Method::CONNECT;
        head.protocol = Some(whitetext_core::Protocol::WEBSOCKET);
        cases.push(head);
        for value in [&b"a\x01"[..], b" a", b"a\t", b"a\x7f"] {
            let mut head = ok.clone();
            head.headers.append(
                HeaderName::from_static("x"),
                HeaderValue::from_bytes(value).unwrap(),
            );
            cases.push(head);
        }
        for hosts in [&["a", "a"][..], &["a b"], &["u@h"], &["other"], &[""]] {
            let mut head = ok.clone();
            for &host in hosts {
                head.headers.append(
                    HeaderName::HOST,
                    HeaderValue::from_bytes(host.as_bytes()).unwrap(),
                );
            }
            cases.push(head);
        }
        for head in cases {
            let mut out = Vec::new();
            let error = write_request_head(&head, TargetForm::Origin, &mut out).unwrap_err();
            assert_eq!((error.kind(), out.len()), (invalid, 0), "{head:?}");
        }
        let mut response = ResponseHead::new(StatusCode::OK);
        response
            .headers
            .append(HeaderName::SERVER, HeaderValue::from_static("x\x02"));
        let mut out = Vec::new();
        assert!(write_response_head(&response, &mut out).is_err());
        assert!(out.is_empty());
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
