//! HTTP/2 field sections: validation of received fields and conversion
//! between field lists and `whitetext-core` heads (RFC 9113 §8.2, §8.3).

use whitetext_core::{
    Authority, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, Protocol, RequestHead,
    ResponseHead, Scheme, StatusCode, Version,
};

use std::collections::BTreeSet;

use crate::hpack::{FieldRef, HeaderField};

/// Why a received field section is malformed (RFC 9113 §8.1.1). A
/// malformed message is a stream error of type `PROTOCOL_ERROR`.
pub(super) type Malformed = &'static str;

/// Connection-specific fields, which HTTP/2 does not carry (RFC 9113
/// §8.2.2). `te` is allowed with the value `trailers` only.
const CONNECTION_SPECIFIC: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Checks a field value as RFC 9113 §8.2.1 requires beyond what
/// `HeaderValue` checks: no leading or trailing space or tab.
fn value_ok(value: &[u8]) -> bool {
    let ws = |b: &u8| *b == b' ' || *b == b'\t';
    !(value.first().is_some_and(ws) || value.last().is_some_and(ws))
}

fn header_value(value: Vec<u8>, sensitive: bool) -> Result<HeaderValue, Malformed> {
    if !value_ok(&value) {
        return Err("field value with leading or trailing whitespace");
    }
    let mut v = HeaderValue::from_vec(value).map_err(|_| "invalid field value")?;
    v.set_sensitive(sensitive);
    Ok(v)
}

/// Adds the regular (non-pseudo) field `field` to `headers`, checking it.
fn push_regular(headers: &mut HeaderMap, field: HeaderField) -> Result<(), Malformed> {
    let name = HeaderName::from_lowercase(&field.name).map_err(|_| "invalid field name")?;
    if CONNECTION_SPECIFIC.contains(&name.as_str()) {
        return Err("connection-specific field");
    }
    if name.as_str() == "te" && field.value != b"trailers" {
        return Err("te field other than trailers");
    }
    headers.append(name, header_value(field.value, field.sensitive)?);
    Ok(())
}

/// Splits a field list into its pseudo-header fields, which must all come
/// first (RFC 9113 §8.3), and checks the regular fields.
fn split(
    fields: Vec<HeaderField>,
    mut pseudo: impl FnMut(&[u8], Vec<u8>) -> Result<(), Malformed>,
) -> Result<HeaderMap, Malformed> {
    let mut headers = HeaderMap::with_capacity(fields.len());
    let mut regular = false;
    for field in fields {
        if field.name.first() == Some(&b':') {
            if regular {
                return Err("pseudo-header field after a regular field");
            }
            pseudo(&field.name, field.value)?;
        } else {
            regular = true;
            push_regular(&mut headers, field)?;
        }
    }
    Ok(headers)
}

fn set_once(slot: &mut Option<Vec<u8>>, value: Vec<u8>) -> Result<(), Malformed> {
    if slot.replace(value).is_some() {
        return Err("repeated pseudo-header field");
    }
    Ok(())
}

/// Builds a request head from a received field list. With
/// `extended_connect`, this endpoint enabled extended `CONNECT` (RFC 8441
/// §3) and the `:protocol` pseudo-header field is allowed.
pub(super) fn request_head(
    fields: Vec<HeaderField>,
    extended_connect: bool,
) -> Result<RequestHead, Malformed> {
    let (mut method, mut scheme, mut authority, mut path) = (None, None, None, None);
    let mut protocol = None;
    let mut headers = split(fields, |name, value| match name {
        b":method" => set_once(&mut method, value),
        b":scheme" => set_once(&mut scheme, value),
        b":authority" => set_once(&mut authority, value),
        b":path" => set_once(&mut path, value),
        b":protocol" if extended_connect => set_once(&mut protocol, value),
        _ => Err("unknown or response pseudo-header field in a request"),
    })?;
    let method =
        Method::from_bytes(&method.ok_or("missing :method")?).map_err(|_| "invalid :method")?;
    let host = match headers.get("host") {
        Some(h) => Some(Authority::from_bytes(h.as_bytes()).map_err(|_| "invalid host")?),
        None => None,
    };
    let authority = match authority {
        Some(a) => Some(Authority::from_bytes(&a).map_err(|_| "invalid :authority")?),
        None => None,
    };
    // RFC 9113 §8.3.1: a host field that differs from :authority makes the
    // request malformed; without :authority, host stands in for it.
    if let (Some(a), Some(h)) = (&authority, &host)
        && !a.as_str().eq_ignore_ascii_case(h.as_str())
    {
        return Err("host differs from :authority");
    }
    if headers.get_all("host").nth(1).is_some() {
        return Err("repeated host field");
    }
    let authority = authority.or(host);
    headers.remove("host");
    join_cookies(&mut headers)?;

    let protocol = match protocol {
        // RFC 8441 §4: :protocol comes with CONNECT, which then has a
        // :scheme, a :path and an :authority like other requests.
        Some(p) if method == Method::CONNECT && authority.is_some() => {
            Some(Protocol::from_bytes(&p).map_err(|_| "invalid :protocol")?)
        }
        Some(_) if method == Method::CONNECT => return Err("CONNECT without :authority"),
        Some(_) => return Err(":protocol in a request other than CONNECT"),
        None => None,
    };
    if method == Method::CONNECT && protocol.is_none() {
        // RFC 9113 §8.5: CONNECT has :authority only. Without extended
        // CONNECT enabled, :protocol was refused above.
        if scheme.is_some() || path.is_some() {
            return Err("CONNECT with :scheme or :path");
        }
        // RFC 9113 §8.5: the authority of a plain CONNECT is a host and a
        // port.
        match &authority {
            None => return Err("CONNECT without :authority"),
            Some(a) if a.port().is_none() => return Err("CONNECT without a port"),
            Some(_) => {}
        }
        return Ok(RequestHead {
            method,
            scheme: None,
            authority,
            path: None,
            protocol: None,
            version: Version::Http2,
            headers,
        });
    }
    let scheme =
        Scheme::from_bytes(&scheme.ok_or("missing :scheme")?).map_err(|_| "invalid :scheme")?;
    let path = path.ok_or("missing :path")?;
    if path.is_empty() {
        return Err("empty :path");
    }
    let path = PathAndQuery::from_bytes(&path).map_err(|_| "invalid :path")?;
    // RFC 9113 §8.3.1: a scheme with a mandatory authority needs
    // :authority or host.
    if authority.is_none() && needs_authority(&scheme) {
        return Err("http or https request without :authority or host");
    }
    // RFC 9113 §8.3.1: for http and https, :path is an absolute path or
    // `*` for OPTIONS.
    if path.is_asterisk() && method != Method::OPTIONS {
        return Err(":path * for a method other than OPTIONS");
    }
    Ok(RequestHead {
        method,
        scheme: Some(scheme),
        authority,
        path: Some(path),
        protocol,
        version: Version::Http2,
        headers,
    })
}

/// Whether URIs of `scheme` have a mandatory authority (RFC 9110 §4.2).
fn needs_authority(scheme: &Scheme) -> bool {
    *scheme == Scheme::HTTP || *scheme == Scheme::HTTPS
}

/// Joins the `cookie` fields, which HTTP/2 may split into several, into
/// one with `; ` before the request reaches an application (RFC 9113
/// §8.2.3).
fn join_cookies(headers: &mut HeaderMap) -> Result<(), Malformed> {
    if headers.get_all("cookie").nth(1).is_none() {
        return Ok(());
    }
    let mut joined = Vec::new();
    let mut sensitive = false;
    for value in headers.get_all("cookie") {
        sensitive |= value.is_sensitive();
        if value.as_bytes().is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.extend_from_slice(b"; ");
        }
        joined.extend_from_slice(value.as_bytes());
    }
    headers.remove("cookie");
    headers.append(HeaderName::COOKIE, header_value(joined, sensitive)?);
    Ok(())
}

/// Builds a response head from a received field list.
pub(super) fn response_head(fields: Vec<HeaderField>) -> Result<ResponseHead, Malformed> {
    let mut status = None;
    let headers = split(fields, |name, value| match name {
        b":status" => set_once(&mut status, value),
        _ => Err("unknown or request pseudo-header field in a response"),
    })?;
    let status = status.ok_or("missing :status")?;
    if status.len() != 3 {
        return Err("invalid :status");
    }
    let status = StatusCode::from_bytes(&status).map_err(|_| "invalid :status")?;
    // RFC 9113 §8.6: HTTP/2 has no 101 (Switching Protocols).
    if status.as_u16() == 101 {
        return Err("101 status in HTTP/2");
    }
    Ok(ResponseHead {
        status,
        version: Version::Http2,
        headers,
    })
}

/// Builds a trailer section from a received field list, which must not
/// have pseudo-header fields (RFC 9113 §8.1).
pub(super) fn trailers(fields: Vec<HeaderField>) -> Result<HeaderMap, Malformed> {
    split(fields, |_, _| Err("pseudo-header field in trailers"))
}

/// The value of a valid `content-length` field section, if any (RFC 9110
/// §8.6): repeated fields must agree.
pub(super) fn content_length(headers: &HeaderMap) -> Result<Option<u64>, Malformed> {
    let mut length = None;
    for value in headers.get_all("content-length") {
        for part in value.as_bytes().split(|&b| b == b',') {
            let part = part.trim_ascii();
            if part.is_empty() || !part.iter().all(u8::is_ascii_digit) || part.len() > 19 {
                return Err("invalid content-length");
            }
            let n = part.iter().fold(0u64, |n, &d| n * 10 + u64::from(d - b'0'));
            if length.replace(n).is_some_and(|prev| prev != n) {
                return Err("conflicting content-length values");
            }
        }
    }
    Ok(length)
}

/// Why a head cannot be sent.
pub(super) type Invalid = &'static str;

fn check_outgoing(name: &HeaderName, value: &HeaderValue) -> Result<bool, Invalid> {
    let n = name.as_str();
    if CONNECTION_SPECIFIC.contains(&n) {
        // Dropped, as an intermediary converting from HTTP/1.1 must.
        return Ok(false);
    }
    if n == "te" && value.as_bytes() != b"trailers" {
        return Ok(false);
    }
    if !value_ok(value.as_bytes()) {
        return Err("field value with leading or trailing whitespace");
    }
    Ok(true)
}

/// The field names that `connection` options of `headers` name, which
/// are connection-specific too (RFC 9110 §7.6.1), lowercase.
fn connection_options(headers: &HeaderMap) -> BTreeSet<Vec<u8>> {
    let mut options = BTreeSet::new();
    for value in headers.get_all("connection") {
        options.extend(
            value
                .as_bytes()
                .split(|&b| b == b',')
                .map(|option| option.trim_ascii().to_ascii_lowercase())
                .filter(|option| !option.is_empty()),
        );
    }
    options
}

fn push_headers<'a>(
    out: &mut Vec<FieldRef<'a>>,
    headers: &'a HeaderMap,
    skip_host: bool,
) -> Result<(), Invalid> {
    // Fields that `connection` names are dropped like it (RFC 9113
    // §8.2.2).
    let options = connection_options(headers);
    for (name, value) in headers.iter() {
        if (skip_host && name.as_str() == "host") || options.contains(name.as_str().as_bytes()) {
            continue;
        }
        if check_outgoing(name, value)? {
            out.push(FieldRef {
                name: name.as_str().as_bytes(),
                value: value.as_bytes(),
                sensitive: value.is_sensitive(),
            });
        }
    }
    Ok(())
}

/// The field list of a request head, pseudo-header fields first.
///
/// Connection-specific fields are dropped. The authority comes from
/// `head.authority`, or else from a `host` field, which is then not sent.
/// The caller checked that the peer allows a `protocol` (RFC 8441 §3).
pub(super) fn request_fields(head: &RequestHead) -> Result<Vec<FieldRef<'_>>, Invalid> {
    let mut out = Vec::with_capacity(head.headers.len() + 5);
    out.push(FieldRef::new(b":method", head.method.as_str().as_bytes()));
    let host = head.headers.get("host");
    let authority = match (&head.authority, host) {
        (Some(a), _) => Some(a.as_str().as_bytes()),
        (None, Some(h)) => Some(h.as_bytes()),
        (None, None) => None,
    };
    if let Some(protocol) = &head.protocol {
        // RFC 8441 §4: CONNECT with :protocol, :scheme, :path and
        // :authority.
        if head.method != Method::CONNECT {
            return Err("protocol in a request other than CONNECT");
        }
        out.push(FieldRef::new(b":protocol", protocol.as_str().as_bytes()));
        let authority = authority.ok_or("extended CONNECT request without an authority")?;
        out.push(FieldRef::new(b":authority", authority));
    }
    if head.method == Method::CONNECT && head.protocol.is_none() {
        if head.scheme.is_some() || head.path.is_some() {
            return Err("CONNECT request with a scheme or path");
        }
        let authority = authority.ok_or("CONNECT request without an authority")?;
        if Authority::from_bytes(authority).map_or(true, |a| a.port().is_none()) {
            return Err("CONNECT request without a port");
        }
        out.push(FieldRef::new(b":authority", authority));
    } else {
        let scheme = head.scheme.as_ref().ok_or("request without a scheme")?;
        let path = head.path.as_ref().ok_or("request without a path")?;
        if authority.is_none() && needs_authority(scheme) {
            return Err("http or https request without an authority");
        }
        if head.protocol.is_some() && path.is_asterisk() {
            return Err("extended CONNECT request with the path *");
        }
        out.push(FieldRef::new(b":scheme", scheme.as_str().as_bytes()));
        if let (Some(a), None) = (authority, &head.protocol) {
            out.push(FieldRef::new(b":authority", a));
        }
        out.push(FieldRef::new(b":path", path.as_str().as_bytes()));
    }
    push_headers(&mut out, &head.headers, true)?;
    Ok(out)
}

/// The field list of a response head, `:status` first.
pub(super) fn response_fields<'a>(
    head: &'a ResponseHead,
    status: &'a [u8; 3],
) -> Result<Vec<FieldRef<'a>>, Invalid> {
    if head.status.as_u16() == 101 {
        return Err("101 status in HTTP/2");
    }
    let mut out = Vec::with_capacity(head.headers.len() + 1);
    out.push(FieldRef::new(b":status", status));
    push_headers(&mut out, &head.headers, false)?;
    Ok(out)
}

/// The field list of a trailer section.
pub(super) fn trailer_fields(trailers: &HeaderMap) -> Result<Vec<FieldRef<'_>>, Invalid> {
    let mut out = Vec::with_capacity(trailers.len());
    push_headers(&mut out, trailers, false)?;
    Ok(out)
}

/// Whether a comma-separated list field of `headers` has `token`, case
/// insensitively.
fn has_token(headers: &HeaderMap, name: &str, token: &str) -> bool {
    headers.get_all(name).any(|value| {
        value
            .as_bytes()
            .split(|&b| b == b',')
            .any(|item| item.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
    })
}

/// Checks that an HTTP/1.1 request asks for an upgrade to `h2c` that can
/// be taken (RFC 7540 §3.2, RFC 9110 §7.8) and returns its
/// `HTTP2-Settings` value: `None` when the request has none or several.
pub(super) fn upgrade_request(head: &RequestHead) -> Result<Option<&[u8]>, Invalid> {
    if head.version != Version::Http11 {
        return Err("upgrade outside HTTP/1.1");
    }
    if !has_token(&head.headers, "upgrade", "h2c") {
        return Err("no upgrade to h2c");
    }
    if !has_token(&head.headers, "connection", "upgrade")
        || !has_token(&head.headers, "connection", "http2-settings")
    {
        return Err("connection does not list upgrade and http2-settings");
    }
    // The content would be read in HTTP/1.1 while the HTTP/2 stream says
    // it has none: such requests stay in HTTP/1.1.
    if head.headers.contains(HeaderName::TRANSFER_ENCODING)
        || content_length(&head.headers)
            .map_err(|_| "invalid content-length")?
            .is_some_and(|n| n > 0)
    {
        return Err("request with content");
    }
    let mut values = head.headers.get_all("http2-settings");
    match (values.next(), values.next()) {
        (Some(value), None) => Ok(Some(value.as_bytes())),
        _ => Ok(None),
    }
}

/// Converts the head of an HTTP/1.1 request that was upgraded to HTTP/2
/// into the head of an HTTP/2 request (RFC 7540 §3.2): the authority comes
/// from `host` when the target had none, the scheme is `http` when absent,
/// and connection-specific fields, the fields that `connection` names and
/// `http2-settings` are dropped.
pub(super) fn upgraded_request_head(mut head: RequestHead) -> Result<RequestHead, Invalid> {
    if head.method == Method::CONNECT || head.protocol.is_some() {
        return Err("CONNECT request cannot be upgraded");
    }
    if head.path.is_none() {
        return Err("request without a path");
    }
    if head.authority.is_none() {
        if head.headers.get_all("host").nth(1).is_some() {
            return Err("repeated host field");
        }
        head.authority = match head.headers.get("host") {
            Some(h) => Some(Authority::from_bytes(h.as_bytes()).map_err(|_| "invalid host")?),
            None => None,
        };
    }
    head.scheme.get_or_insert(Scheme::HTTP);
    // The options of `connection` name more connection-specific fields
    // (RFC 9110 §7.6.1).
    let mut drop = connection_options(&head.headers);
    drop.extend([b"host".to_vec(), b"http2-settings".to_vec()]);
    let mut headers = HeaderMap::with_capacity(head.headers.len());
    for (name, value) in head.headers.iter() {
        if drop.contains(name.as_str().as_bytes()) || !check_outgoing(name, value)? {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    head.headers = headers;
    head.version = Version::Http2;
    Ok(head)
}
