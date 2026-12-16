//! `ws_uri`: WebSocket URIs of `whitetext-ws` (RFC 6455 §3) and their
//! well-known URIs (RFC 8307, RFC 8615 §3).
//!
//! Input: a mode byte, then a URI (even mode) or a well-known name with
//! the secure flag in the mode's second bit (odd mode).
//!
//! A URI that parses has no `#`, a `ws` or `wss` scheme (in any case), an
//! authority with a host and no user information, the authority's port or
//! the scheme's default, and the resource name of §3: the path of the
//! equivalent `http` or `https` URI, `/` if empty, without a `?` before an
//! empty query. Written out it parses to the same URI, and its request
//! head carries the matching `http` or `https` scheme, authority and
//! resource name. A well-known name it reports is a name that
//! `WebSocketUri::well_known` accepts, never `.` or `..`, and no segment of
//! the path is a dot segment then. A name accepted as well-known builds a
//! URI that writes out and parses back with that name.

use whitetext_core::{Authority, Method, Scheme, Uri};
use whitetext_ws::uri::{WELL_KNOWN_PREFIX, WebSocketUri};

/// The `ws_uri` fuzz target.
pub fn ws_uri(data: &[u8]) {
    let Some((&mode, buf)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        uri(buf);
    } else {
        well_known(mode & 2 != 0, buf);
    }
}

fn uri(buf: &[u8]) {
    let Ok(uri) = WebSocketUri::parse(buf) else {
        return;
    };
    assert!(!buf.contains(&b'#'));
    let scheme_len = buf.iter().position(|&b| b == b':').unwrap();
    let scheme = &buf[..scheme_len];
    assert_eq!(uri.is_secure(), scheme.eq_ignore_ascii_case(b"wss"));
    assert!(uri.is_secure() || scheme.eq_ignore_ascii_case(b"ws"));
    let default = if uri.is_secure() { 443 } else { 80 };
    assert_eq!(uri.port(), uri.authority().port().unwrap_or(default));
    assert!(!uri.host().is_empty() && !uri.authority().as_str().contains('@'));
    // §3 on the equivalent URI of `whitetext-core`.
    let mut equivalent = if uri.is_secure() {
        b"https"
    } else {
        &b"http"[..]
    }
    .to_vec();
    equivalent.extend_from_slice(&buf[scheme_len..]);
    let core = Uri::from_bytes(&equivalent).expect("the equivalent URI parses");
    let mut expected = core.path_and_query().as_str().to_owned();
    if core.path_and_query().query() == Some("") {
        expected.pop();
    }
    assert_eq!(uri.resource_name().as_str(), expected);
    check(&uri);
    if let Some(name) = uri.well_known_name() {
        assert!(uri.resource_name().path().starts_with(WELL_KNOWN_PREFIX));
        let authority = uri.authority().clone();
        assert!(WebSocketUri::well_known(uri.is_secure(), authority, name).is_ok());
        assert!(
            uri.resource_name()
                .path()
                .split('/')
                .all(|segment| segment != "." && segment != "..")
        );
    }
}

fn well_known(secure: bool, buf: &[u8]) {
    let Ok(name) = core::str::from_utf8(buf) else {
        return;
    };
    let authority = Authority::from_bytes(b"example.com").unwrap();
    let Ok(uri) = WebSocketUri::well_known(secure, authority, name) else {
        return;
    };
    assert!(!name.is_empty() && !name.contains(['/', '?', '#']));
    assert!(name != "." && name != "..");
    assert_eq!(uri.is_secure(), secure);
    assert_eq!(uri.well_known_name(), Some(name));
    check(&uri);
}

/// Written out, `uri` parses back to itself, and its request head holds
/// its components.
fn check(uri: &WebSocketUri) {
    let text = uri.to_string();
    assert_eq!(WebSocketUri::parse(text.as_bytes()).as_ref(), Ok(uri));
    let head = uri.request_head();
    assert_eq!(head.method, Method::GET);
    let scheme = if uri.is_secure() {
        Scheme::HTTPS
    } else {
        Scheme::HTTP
    };
    assert_eq!(head.scheme, Some(scheme));
    assert_eq!(head.authority.as_ref(), Some(uri.authority()));
    assert_eq!(head.path.as_ref(), Some(uri.resource_name()));
}
