//! Parsing of message heads: the start line and the header section (RFC
//! 9112 §2 to §5).
//!
//! The parsers are strict where leniency would let two implementations
//! read one message differently: every line ends with CRLF (a bare LF or
//! CR is an error, RFC 9112 §2.2), a field name is followed by its colon
//! without whitespace (§5.1), obsolete line folding is refused in requests
//! and trailers and replaced with SP in responses (§5.2), and field values
//! hold no control characters other than HTAB.

use whitetext_core::{
    Authority, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, ResponseHead,
    StatusCode, Uri, Version,
};

use crate::error::{Error, ErrorKind};
use crate::limits::Limits;

/// The result of parsing a head: the head and the number of bytes it took,
/// or `None` if `buf` does not hold a whole head yet.
pub type Parsed<T> = Result<Option<(T, usize)>, Error>;

/// Parses a request head from the start of `buf`.
///
/// Empty lines before the request line are skipped (RFC 9112 §2.2) and
/// count toward the bytes taken. The request target is mapped to the
/// components of [`RequestHead`]; the authority comes from the target in
/// absolute and authority form and from `Host` otherwise. An HTTP/1.1
/// request needs exactly one valid `Host` field (RFC 9112 §3.2).
pub fn parse_request(buf: &[u8], limits: &Limits) -> Parsed<RequestHead> {
    let mut skipped = 0;
    while buf[skipped..].starts_with(b"\r\n") {
        skipped += 2;
        if skipped >= limits.max_head_size {
            return Err(ErrorKind::HeadTooLarge.into());
        }
    }
    if buf[skipped..].first() == Some(&b'\n') {
        return Err(ErrorKind::LineEnding.into());
    }
    // The skipped lines count toward the head size limit.
    let rest_limits = Limits {
        max_head_size: limits.max_head_size - skipped,
        ..*limits
    };
    let rest = &buf[skipped..];
    // Bytes that cannot begin a request line fail at once instead of
    // waiting for a head that never ends, such as a TLS record a client
    // sent before its `Upgrade` was refused (RFC 9931 §6.1).
    let scan = &rest[..rest.len().min(rest_limits.max_head_size)];
    let method_len = scan
        .iter()
        .position(|&b| matches!(b, b' ' | b'\r' | b'\n'))
        .unwrap_or(scan.len());
    if let Some(&bad) = scan[..method_len].iter().find(|&&b| !is_tchar(b)) {
        // Whitespace other than SP makes a malformed request line; any
        // other byte a malformed method. Both are 400 (Bad Request).
        return Err(if bad.is_ascii_whitespace() {
            ErrorKind::StartLine
        } else {
            ErrorKind::Method
        }
        .into());
    }
    let lines = match split_head(rest, &rest_limits) {
        Ok(Some(lines)) => lines,
        Ok(None) => return Ok(None),
        // A request line that alone exceeds the limit: 414 rather than
        // 431 (RFC 9112 §3).
        Err(error) if error.kind() == ErrorKind::HeadTooLarge => {
            // The request line fills most of the limit, not the empty
            // lines before it.
            let window = &buf[skipped..buf.len().min(limits.max_head_size)];
            if !window.contains(&b'\n') && window.len() > skipped {
                return Err(ErrorKind::RequestLineTooLong.into());
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let head = request_head(&lines, limits)?;
    Ok(Some((head, skipped + lines.len)))
}

/// Whether `byte` is a `tchar` (RFC 9110 §5.6.2), a byte of a method.
const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parses a response head from the start of `buf`.
///
/// The reason phrase is checked and dropped.
pub fn parse_response(buf: &[u8], limits: &Limits) -> Parsed<ResponseHead> {
    let Some(lines) = split_head(buf, limits)? else {
        return Ok(None);
    };
    let head = response_head(&lines, limits)?;
    Ok(Some((head, lines.len)))
}

/// Parses a trailer section (RFC 9112 §7.1.2): field lines up to an empty
/// line, from the start of `buf`.
pub fn parse_trailers(buf: &[u8], limits: &Limits) -> Parsed<HeaderMap> {
    if buf.starts_with(b"\r\n") {
        return Ok(Some((HeaderMap::new(), 2)));
    }
    let Some(end) = find_head_end(buf, limits)? else {
        return Ok(None);
    };
    let fields = parse_fields(&buf[..end - 2], limits)?;
    Ok(Some((fields, end)))
}

/// A head split into its start line and field lines.
struct Lines<'a> {
    start: &'a [u8],
    /// The field lines, CRLFs included, without the final empty line.
    fields: &'a [u8],
    /// Bytes taken, the final empty line included.
    len: usize,
}

fn split_head<'a>(buf: &'a [u8], limits: &Limits) -> Result<Option<Lines<'a>>, Error> {
    let Some(end) = find_head_end(buf, limits)? else {
        return Ok(None);
    };
    let head = &buf[..end - 2];
    let start_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or(ErrorKind::StartLine)?;
    Ok(Some(Lines {
        start: &head[..start_end],
        fields: &head[start_end + 2..],
        len: end,
    }))
}

/// Finds the end of a head: the offset just after the empty line that
/// ends it, checking line endings on the way.
fn find_head_end(buf: &[u8], limits: &Limits) -> Result<Option<usize>, Error> {
    let window = &buf[..buf.len().min(limits.max_head_size)];
    let mut line_start = 0;
    for (i, &b) in window.iter().enumerate() {
        match b {
            b'\n' => {
                if i == 0 || window[i - 1] != b'\r' {
                    return Err(ErrorKind::LineEnding.into());
                }
                if i == line_start + 1 && i > 1 {
                    return Ok(Some(i + 1));
                }
                line_start = i + 1;
            }
            b'\r' if window.get(i + 1).is_some_and(|&next| next != b'\n') => {
                return Err(ErrorKind::LineEnding.into());
            }
            _ => {}
        }
    }
    if buf.len() >= limits.max_head_size {
        return Err(ErrorKind::HeadTooLarge.into());
    }
    Ok(None)
}

fn request_head(lines: &Lines<'_>, limits: &Limits) -> Result<RequestHead, Error> {
    let mut parts = lines.start.split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ErrorKind::StartLine.into());
    };
    let method = Method::from_bytes(method).map_err(|_| ErrorKind::Method)?;
    let version = parse_version(version)?;
    let headers = parse_fields(lines.fields, limits)?;

    let host_authority = {
        let mut hosts = headers.get_all(HeaderName::HOST);
        match (hosts.next(), hosts.next()) {
            (Some(host), None) if host.as_bytes().is_empty() => None,
            (Some(host), None) => {
                Some(Authority::from_bytes(host.as_bytes()).map_err(|_| ErrorKind::Host)?)
            }
            (None, None) if version == Version::Http10 => None,
            _ => return Err(ErrorKind::Host.into()),
        }
    };

    let (scheme, authority, path) = if method == Method::CONNECT {
        // Authority form (RFC 9112 §3.2.3), with the port that CONNECT
        // requires (RFC 9110 §9.3.6).
        let authority = Authority::from_bytes(target).map_err(|_| ErrorKind::Target)?;
        if authority.port().is_none() {
            return Err(ErrorKind::Target.into());
        }
        (None, Some(authority), None)
    } else if target == b"*" {
        // Asterisk form (RFC 9112 §3.2.4), for OPTIONS only.
        if method != Method::OPTIONS {
            return Err(ErrorKind::Target.into());
        }
        (None, host_authority, Some(PathAndQuery::ASTERISK))
    } else if target.first() == Some(&b'/') {
        let path = PathAndQuery::from_bytes(target).map_err(|_| ErrorKind::Target)?;
        (None, host_authority, Some(path))
    } else {
        // Absolute form (RFC 9112 §3.2.2): the target's authority wins
        // over `Host`, which still had to be valid.
        if target.contains(&b'#') {
            return Err(ErrorKind::Target.into());
        }
        let uri = Uri::from_bytes(target).map_err(|_| ErrorKind::Target)?;
        let (scheme, authority, path) = uri.into_parts();
        if scheme.is_none() || authority.is_none() {
            return Err(ErrorKind::Target.into());
        }
        (scheme, authority, Some(path))
    };

    Ok(RequestHead {
        method,
        scheme,
        authority,
        path,
        protocol: None,
        version,
        headers,
    })
}

fn response_head(lines: &Lines<'_>, limits: &Limits) -> Result<ResponseHead, Error> {
    let line = lines.start;
    let (version, rest) = match line.iter().position(|&b| b == b' ') {
        Some(sp) => (&line[..sp], &line[sp + 1..]),
        None => return Err(ErrorKind::StartLine.into()),
    };
    let version = parse_version(version)?;
    let (status, reason) = match rest.get(3) {
        None => (rest, &b""[..]),
        Some(b' ') => (&rest[..3], &rest[4..]),
        Some(_) => return Err(ErrorKind::Status.into()),
    };
    let status = StatusCode::from_bytes(status).map_err(|_| ErrorKind::Status)?;
    if !reason.iter().all(|&b| is_field_byte(b)) {
        return Err(ErrorKind::StartLine.into());
    }
    let headers = parse_folded_fields(lines.fields, limits)?;
    Ok(ResponseHead {
        status,
        version,
        headers,
    })
}

/// `HTTP/1.0`, or `HTTP/1.1` for `HTTP/1.1` and higher minor versions.
/// Another `HTTP/x.y` is a [`ErrorKind::Version`] error, anything else a
/// malformed start line.
fn parse_version(bytes: &[u8]) -> Result<Version, Error> {
    match bytes {
        b"HTTP/1.1" => Ok(Version::Http11),
        b"HTTP/1.0" => Ok(Version::Http10),
        // A higher minor version is processed as the highest one supported
        // (RFC 9110 §6.2).
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor] if minor.is_ascii_digit() => {
            Ok(Version::Http11)
        }
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            Err(ErrorKind::Version.into())
        }
        _ => Err(ErrorKind::StartLine.into()),
    }
}

/// Parses field lines, each ending with CRLF.
fn parse_fields(bytes: &[u8], limits: &Limits) -> Result<HeaderMap, Error> {
    let mut fields = HeaderMap::new();
    for line in field_lines(bytes) {
        if fields.len() == limits.max_fields {
            return Err(ErrorKind::TooManyFields.into());
        }
        let (name, value) = parse_field(line?)?;
        fields.append(name, value);
    }
    Ok(fields)
}

/// Parses the field lines of a response, where a user agent replaces
/// obsolete line folding with SP rather than refusing it (RFC 9112 §5.2).
fn parse_folded_fields(bytes: &[u8], limits: &Limits) -> Result<HeaderMap, Error> {
    if !bytes
        .windows(3)
        .any(|w| matches!(w, [b'\r', b'\n', b' ' | b'\t']))
    {
        return parse_fields(bytes, limits);
    }
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for line in field_lines(bytes) {
        let line = line?;
        match (line.first(), lines.last_mut()) {
            (Some(b' ' | b'\t'), Some(previous)) => {
                // Drop the whitespace around the fold, then join with SP.
                while let Some(b' ' | b'\t') = previous.last() {
                    previous.pop();
                }
                let rest = trim_ows(line);
                if !rest.is_empty() {
                    previous.push(b' ');
                    previous.extend_from_slice(rest);
                }
            }
            _ => {
                if lines.len() == limits.max_fields {
                    return Err(ErrorKind::TooManyFields.into());
                }
                lines.push(line.to_vec());
            }
        }
    }
    let mut fields = HeaderMap::new();
    for line in &lines {
        let (name, value) = parse_field(line)?;
        fields.append(name, value);
    }
    Ok(fields)
}

/// The field lines of `bytes`, each ending with CRLF, without it.
fn field_lines(mut bytes: &[u8]) -> impl Iterator<Item = Result<&[u8], Error>> {
    core::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let Some(end) = bytes.windows(2).position(|w| w == b"\r\n") else {
            bytes = &[];
            return Some(Err(ErrorKind::LineEnding.into()));
        };
        let line = &bytes[..end];
        bytes = &bytes[end + 2..];
        Some(Ok(line))
    })
}

fn parse_field(line: &[u8]) -> Result<(HeaderName, HeaderValue), Error> {
    // A line that starts with whitespace is obsolete line folding (RFC
    // 9112 §5.2), and whitespace before the colon is refused (§5.1); both
    // fail the token check of the name.
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(ErrorKind::Field)?;
    let name = HeaderName::from_bytes(&line[..colon]).map_err(|_| ErrorKind::Field)?;
    let value = trim_ows(&line[colon + 1..]);
    if !value.iter().all(|&b| is_field_byte(b)) {
        return Err(ErrorKind::Field.into());
    }
    let value = HeaderValue::from_bytes(value).map_err(|_| ErrorKind::Field)?;
    Ok((name, value))
}

/// `field-vchar`, SP and HTAB (RFC 9110 §5.5).
pub(crate) fn is_field_byte(b: u8) -> bool {
    matches!(b, b'\t' | b' '..=b'~' | 0x80..=0xff) && b != 0x7f
}

pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
#[path = "parse_tests.rs"]
mod tests;
