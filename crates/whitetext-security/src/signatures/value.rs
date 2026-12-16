//! Component values (RFC 9421 §2.1, §2.2, §2.4).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use whitetext_core::sf::{BareItem, Dictionary, Item, List};
use whitetext_core::{Authority, HeaderMap};

use super::Error;
use super::base::{Config, StructuredType};
use super::component::{ComponentId, Derived, Resolved};
use super::message::{Message, RequestContext};

/// Appends the value of the checked component `id` of `message` to `out`
/// (RFC 9421 §2.5 step 2.5).
pub(super) fn append(
    out: &mut String,
    message: &Message<'_>,
    id: &ComponentId,
    resolved: Resolved<'_>,
    config: &Config,
) -> Result<(), Error> {
    let cx = Cx { id };
    match resolved {
        Resolved::Field {
            name,
            sf,
            key,
            bs,
            tr,
            req,
        } => {
            let source = match (message, req) {
                (Message::Request(_), true) => {
                    return Err(cx.invalid("req in a request signature"));
                }
                (Message::Request(r), false) => Source {
                    headers: &r.head.headers,
                    trailers: r.trailers,
                },
                (Message::Response(r), false) => Source {
                    headers: &r.head.headers,
                    trailers: r.trailers,
                },
                (Message::Response(r), true) => {
                    let request = r
                        .request
                        .ok_or_else(|| cx.missing("no related request in the context"))?;
                    Source {
                        headers: &request.head.headers,
                        trailers: request.trailers,
                    }
                }
            };
            let section = if tr {
                source
                    .trailers
                    .ok_or_else(|| cx.missing("no trailers in the context"))?
            } else {
                source.headers
            };
            field(out, &cx, section, name, sf, key, bs, config)
        }
        Resolved::Derived {
            component,
            query_name,
            req,
        } => {
            if component == Derived::Status {
                return match message {
                    Message::Response(r) => {
                        let _ = write!(out, "{:03}", r.head.status.as_u16());
                        Ok(())
                    }
                    Message::Request(_) => Err(cx.invalid("@status in a request signature")),
                };
            }
            let request = match (message, req) {
                (Message::Request(_), true) => {
                    return Err(cx.invalid("req in a request signature"));
                }
                (Message::Request(r), false) => *r,
                (Message::Response(_), false) => {
                    return Err(cx.invalid("request component in a response without req"));
                }
                (Message::Response(r), true) => r
                    .request
                    .ok_or_else(|| cx.missing("no related request in the context"))?,
            };
            let start = out.len();
            derived(out, &cx, &request, component, query_name)?;
            let value = out.get(start..).unwrap_or_default();
            if !is_derived_value(value) {
                return Err(cx.value("not printable ASCII without surrounding spaces"));
            }
            Ok(())
        }
    }
}

/// The header and trailer sections a field comes from.
struct Source<'a> {
    headers: &'a HeaderMap,
    trailers: Option<&'a HeaderMap>,
}

/// The component being computed, for errors.
struct Cx<'a> {
    id: &'a ComponentId,
}

impl Cx<'_> {
    fn invalid(&self, reason: &'static str) -> Error {
        Error::InvalidComponent {
            component: self.id.describe(),
            reason,
        }
    }

    fn missing(&self, reason: &'static str) -> Error {
        Error::MissingComponent {
            component: self.id.describe(),
            reason,
        }
    }

    fn value(&self, reason: &'static str) -> Error {
        Error::InvalidValue {
            component: self.id.describe(),
            reason,
        }
    }
}

/// Whether a derived value has printable characters and spaces only, and
/// no leading or trailing whitespace (RFC 9421 §2.2).
fn is_derived_value(value: &str) -> bool {
    value.bytes().all(|b| matches!(b, 0x20..=0x7e))
        && !value.starts_with(' ')
        && !value.ends_with(' ')
}

/// A field line without leading and trailing whitespace (RFC 9421 §2.1
/// step 2). Field values cannot hold the CR and LF of obsolete line
/// folding (step 3), which `HeaderValue` refuses.
fn trim(line: &[u8]) -> &[u8] {
    let start = line
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(line.len());
    let end = line
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    line.get(start..end).unwrap_or_default()
}

/// Appends the value of a field component (RFC 9421 §2.1).
#[allow(clippy::too_many_arguments)]
fn field(
    out: &mut String,
    cx: &Cx<'_>,
    section: &HeaderMap,
    name: &str,
    sf: bool,
    key: Option<&str>,
    bs: bool,
    config: &Config,
) -> Result<(), Error> {
    let mut lines = section.get_all(name).map(|v| trim(v.as_bytes())).peekable();
    if lines.peek().is_none() {
        return Err(cx.missing("field absent"));
    }
    if bs {
        // §2.1.3: each line as a Byte Sequence, then a List.
        let list: List = lines
            .map(|line| BareItem::ByteSequence(line.to_vec()))
            .collect();
        out.push_str(&list.serialize()?);
        return Ok(());
    }
    let declared = config.structured_type(name);
    if let Some(member) = key {
        // §2.1.2: one member of the combined Dictionary.
        if declared.is_some_and(|t| t != StructuredType::Dictionary) {
            return Err(cx.value("key on a field that is not a Dictionary"));
        }
        let dict =
            Dictionary::parse_lines(lines).map_err(|_| cx.value("not a valid Dictionary"))?;
        let value = dict
            .get(member)
            .ok_or_else(|| cx.missing("Dictionary member absent"))?;
        out.push_str(&value.serialize()?);
        return Ok(());
    }
    if sf {
        // §2.1.1: the combined value, strictly re-serialized.
        let parsed = match declared {
            Some(StructuredType::Item) => Item::parse_lines(lines).map(|i| i.serialize()),
            Some(StructuredType::List) => List::parse_lines(lines).map(|l| l.serialize()),
            Some(StructuredType::Dictionary) => {
                Dictionary::parse_lines(lines).map(|d| d.serialize())
            }
            None => return Err(cx.value("sf on a field of unknown structured type")),
        };
        let serialized = parsed.map_err(|_| cx.value("not a valid structured field"))?;
        out.push_str(&serialized?);
        return Ok(());
    }
    for (i, line) in lines.enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        if !line.iter().all(|&b| matches!(b, 0x20..=0x7e | b'\t')) {
            return Err(cx.value("field value outside printable ASCII; use bs"));
        }
        // Printable ASCII and tabs are UTF-8.
        out.push_str(core::str::from_utf8(line).unwrap_or_default());
    }
    Ok(())
}

/// The authority of the request: the context's, the head's or the `Host`
/// field's (RFC 9421 §2.2.3).
fn authority<'a>(cx: &Cx<'_>, request: &RequestContext<'a>) -> Result<HostAuthority<'a>, Error> {
    if let Some(a) = request.authority.or(request.head.authority.as_ref()) {
        return Ok(HostAuthority::Borrowed(a));
    }
    let mut hosts = request.head.headers.get_all("host");
    let host = hosts
        .next()
        .ok_or_else(|| cx.missing("no authority nor Host field"))?;
    if hosts.next().is_some() {
        return Err(cx.value("several Host fields"));
    }
    Authority::from_bytes(trim(host.as_bytes()))
        .map(HostAuthority::Owned)
        .map_err(|_| cx.value("invalid Host field"))
}

/// An authority from the context or parsed from `Host`.
enum HostAuthority<'a> {
    Borrowed(&'a Authority),
    Owned(Authority),
}

impl HostAuthority<'_> {
    fn get(&self) -> &Authority {
        match self {
            Self::Borrowed(a) => a,
            Self::Owned(a) => a,
        }
    }
}

/// Appends the normalized authority: the host in lowercase, without the
/// scheme's default port (RFC 9110 §4.2.3).
fn normalized_authority(out: &mut String, request: &RequestContext<'_>, authority: &Authority) {
    for c in authority.host().chars() {
        out.push(c.to_ascii_lowercase());
    }
    let default = request.scheme().and_then(|s| s.default_port());
    if let Some(port) = authority.port()
        && Some(port) != default
    {
        let _ = write!(out, ":{port}");
    }
}

/// Appends the value of a derived component of a request (RFC 9421 §2.2).
fn derived(
    out: &mut String,
    cx: &Cx<'_>,
    request: &RequestContext<'_>,
    component: Derived,
    query_name: Option<&str>,
) -> Result<(), Error> {
    // The path and query; none for the authority form of `CONNECT` and the
    // asterisk form, whose target URI has an empty path and no query (RFC
    // 9112 §3.3).
    let path = request.head.path.as_ref().filter(|p| !p.is_asterisk());
    match component {
        Derived::Method => out.push_str(request.head.method.as_str()),
        Derived::Scheme => {
            let scheme = request
                .scheme()
                .ok_or_else(|| cx.missing("scheme unknown"))?;
            out.push_str(scheme.as_str());
        }
        Derived::Authority => {
            let authority = authority(cx, request)?;
            normalized_authority(out, request, authority.get());
        }
        Derived::TargetUri => {
            let scheme = request
                .scheme()
                .ok_or_else(|| cx.missing("scheme unknown"))?;
            let authority = authority(cx, request)?;
            out.push_str(scheme.as_str());
            out.push_str("://");
            normalized_authority(out, request, authority.get());
            if let Some(path) = path {
                out.push_str(path.as_str());
            }
        }
        Derived::RequestTarget => {
            if let Some(target) = request.request_target {
                out.push_str(target);
            } else {
                match &request.head.path {
                    Some(path) => out.push_str(path.as_str()),
                    None => out.push_str(authority(cx, request)?.get().as_str()),
                }
            }
        }
        Derived::Path => out.push_str(path.map_or("/", |p| p.path())),
        Derived::Query => {
            out.push('?');
            out.push_str(path.and_then(|p| p.query()).unwrap_or_default());
        }
        Derived::QueryParam => {
            let name = query_name.ok_or_else(|| cx.invalid("@query-param without a name"))?;
            let query = path.and_then(|p| p.query()).unwrap_or_default();
            let mut found = None;
            for (n, v) in form_urlencoded(query) {
                if encode(String::from_utf8_lossy(&n).as_bytes()) == name {
                    if found.is_some() {
                        return Err(cx.value("query parameter repeated"));
                    }
                    // The URL Standard decodes with replacement characters,
                    // which would make distinct values (`%FF`, `%FE`,
                    // `%EF%BF%BD`) one: such a parameter fails instead.
                    if core::str::from_utf8(&n).is_err() || core::str::from_utf8(&v).is_err() {
                        return Err(cx.value("query parameter not UTF-8"));
                    }
                    found = Some(v);
                }
            }
            let value = found.ok_or_else(|| cx.missing("query parameter absent"))?;
            out.push_str(&encode(&value));
        }
        Derived::Status => return Err(cx.invalid("@status in a request")),
    }
    Ok(())
}

/// The `application/x-www-form-urlencoded` parser of the URL Standard
/// (§5.1): `&`-separated name and value pairs, `+` as a space,
/// percent-decoded. The URL Standard then decodes them as UTF-8 with
/// replacement characters; the bytes are returned as they are instead.
fn form_urlencoded(query: &str) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + '_ {
    query.split('&').filter(|s| !s.is_empty()).map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(name), decode(value))
    })
}

fn decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let hex = |j: usize| bytes.get(j).and_then(|&c| char::from(c).to_digit(16));
        match b {
            b'+' => out.push(b' '),
            b'%' => match (hex(i + 1), hex(i + 2)) {
                (Some(h), Some(l)) => {
                    // Two hex digits make a byte.
                    out.push((h * 16 + l) as u8);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            _ => out.push(b),
        }
        i += 1;
    }
    out
}

/// The "percent-encode after encoding" of the URL Standard with UTF-8 and
/// the `application/x-www-form-urlencoded` percent-encode set, without
/// the space-as-plus option: every byte but ASCII letters, digits and
/// `*-._` becomes `%XX` (RFC 9421 §2.2.8). The bytes are UTF-8.
fn encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        }
    }
    out
}
