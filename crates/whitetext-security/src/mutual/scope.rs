//! The server a request goes to, the authentication scopes of RFC 8120 §5
//! and the validation value `vh` of §7.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{Error, Validation};

/// The server of a request: scheme, host and port (RFC 8120 §5, §7), and
/// the TLS channel binding data when the caller has it.
///
/// The scheme and host are kept in lowercase; an internationalized host
/// must already be in its A-label form, as it is sent in `Host`.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    scheme: String,
    host: String,
    port: u16,
    binding: Option<(Validation, Vec<u8>)>,
}

impl Target {
    /// The server at `scheme://host:port`. Fails with
    /// [`Error::Malformed`] unless `scheme` is a URI scheme and `host` a
    /// registered name of letters, digits, hyphens and dots, an IPv4
    /// address, or a bracketed IPv6 address.
    pub fn new(scheme: &str, host: &str, port: u16) -> Result<Self, Error> {
        let scheme = scheme.to_ascii_lowercase();
        let host = host.to_ascii_lowercase();
        if !is_scheme(&scheme) || !is_host(&host) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            scheme,
            host,
            port,
            binding: None,
        })
    }

    /// Adds the channel binding data of the connection for
    /// `tls-server-end-point` or `tls-unique` (RFC 5929 §4.1, §3.1),
    /// which only the TLS layer can give: this phase of whitetext has none,
    /// and nothing here checks the data.
    ///
    /// The data is taken when a [`Client`](super::Client) starts a key
    /// exchange or a [`Server`](super::Server) is built, and kept for the
    /// session. `tls-unique` differs per connection and RFC 8120 §7.2
    /// asks for it each time it is used, so with `tls-unique` a client
    /// session and a server must be used on one connection only; on
    /// another connection the verifiers do not match and the
    /// authentication fails.
    pub fn with_channel_binding(mut self, validation: Validation, data: Vec<u8>) -> Self {
        self.binding = Some((validation, data));
        self
    }

    /// The scheme, in lowercase.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The host, in lowercase.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The `auth-scope` of a challenge without one: the single-server
    /// scope of RFC 8120 §4.1 (§5 calls the single-host type the default
    /// instead; see the module documentation).
    pub fn default_scope(&self) -> String {
        self.single_server_scope()
    }

    /// The single-server scope of this server: `<scheme>://<host>`, with
    /// `:<port>` unless the port is the default one of HTTP or HTTPS
    /// (RFC 8120 §5).
    pub fn single_server_scope(&self) -> String {
        if default_port(&self.scheme) == Some(self.port) {
            format!("{}://{}", self.scheme, self.host)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }

    /// The path of an element of a `path` parameter (RFC 8120 §4.3) that
    /// names a URI of this server: an absolute path, or an absolute URI
    /// with this scheme, host and port (a default port omitted). `None`
    /// for other elements and for any with a query or fragment.
    pub(super) fn path_of<'a>(&self, element: &'a str) -> Option<&'a str> {
        if element.contains(['?', '#']) {
            return None;
        }
        if element.starts_with('/') {
            return Some(element);
        }
        let (scheme, rest) = element.split_once("://")?;
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        let (host, port) = split_port(authority).ok()?;
        let scheme = scheme.to_ascii_lowercase();
        let port = port.or_else(|| default_port(&scheme))?;
        (scheme == self.scheme && host.eq_ignore_ascii_case(&self.host) && port == self.port)
            .then_some(path)
    }

    /// The value `vh` of a validation method (RFC 8120 §7):
    /// `<scheme>://<host>:<port>` for `host`, the channel binding data for
    /// the TLS methods. Fails with [`Error::ValidationUnavailable`] for a
    /// TLS method without the data.
    pub(super) fn vh(&self, validation: Validation) -> Result<Vec<u8>, Error> {
        match validation {
            Validation::Host => {
                Ok(format!("{}://{}:{}", self.scheme, self.host, self.port).into_bytes())
            }
            method => match &self.binding {
                Some((bound, data)) if *bound == method => Ok(data.clone()),
                _ => Err(Error::ValidationUnavailable),
            },
        }
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("binding", &self.binding.as_ref().map(|(v, _)| v))
            .finish()
    }
}

/// An authentication scope (RFC 8120 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthScope<'a> {
    /// `<scheme>://<host>[:<port>]`: one origin; the port is omitted when
    /// it is the default one.
    SingleServer {
        /// The scheme.
        scheme: &'a str,
        /// The host.
        host: &'a str,
        /// The port, when not the scheme's default.
        port: Option<u16>,
    },
    /// `<host>`: every scheme and port of one host.
    SingleHost(&'a str),
    /// `*.<domain-postfix>`: the domain and every host under it.
    WildcardDomain(&'a str),
}

impl<'a> AuthScope<'a> {
    /// Reads an `auth-scope` value. Scheme, host and domain must be in
    /// lowercase, the port in its shortest form and absent when it is the
    /// default port of HTTP or HTTPS (§5); anything else fails with
    /// [`Error::Malformed`].
    pub fn parse(value: &'a str) -> Result<Self, Error> {
        if let Some((scheme, rest)) = value.split_once("://") {
            let (host, port) = split_port(rest)?;
            if !is_scheme(scheme)
                || scheme.bytes().any(|b| b.is_ascii_uppercase())
                || !is_lower_host(host)
                || port.is_some() && port == default_port(scheme)
            {
                return Err(Error::Malformed);
            }
            return Ok(Self::SingleServer { scheme, host, port });
        }
        if let Some(domain) = value.strip_prefix("*.") {
            if !is_lower_host(domain) {
                return Err(Error::Malformed);
            }
            return Ok(Self::WildcardDomain(domain));
        }
        if !is_lower_host(value) {
            return Err(Error::Malformed);
        }
        Ok(Self::SingleHost(value))
    }

    /// Whether the scope covers `target`.
    pub fn covers(&self, target: &Target) -> bool {
        match *self {
            Self::SingleServer { scheme, host, port } => {
                scheme == target.scheme
                    && host == target.host
                    && port.or_else(|| default_port(scheme)) == Some(target.port)
            }
            Self::SingleHost(host) => host == target.host,
            Self::WildcardDomain(domain) => {
                target.host == domain
                    || target
                        .host
                        .strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        }
    }
}

/// The default port of HTTP and HTTPS.
fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

/// Splits `host[:port]`, with the port in its shortest decimal form.
fn split_port(value: &str) -> Result<(&str, Option<u16>), Error> {
    // A bracketed IPv6 address holds colons of its own.
    let colon = match value.rfind(']') {
        Some(end) => value.get(end..).and_then(|s| s.find(':')).map(|i| i + end),
        None => value.find(':'),
    };
    let Some(colon) = colon else {
        return Ok((value, None));
    };
    let (host, port) = (&value[..colon], &value[colon + 1..]);
    let valid = !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && !(port.len() > 1 && port.starts_with('0'));
    if !valid {
        return Err(Error::Malformed);
    }
    let port = port.parse().map_err(|_| Error::Malformed)?;
    Ok((host, Some(port)))
}

/// `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` (RFC 3986).
fn is_scheme(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// A host in the LDH form (letters, digits, hyphens, dots), or a bracketed
/// IPv6 address.
fn is_host(s: &str) -> bool {
    if let Some(inner) = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
    }
    !s.is_empty()
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn is_lower_host(s: &str) -> bool {
    is_host(s) && !s.bytes().any(|b| b.is_ascii_uppercase())
}
