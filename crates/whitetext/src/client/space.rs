//! The protection space that the authenticators of the client scope their
//! credentials to (RFC 9110 §11.5).

use whitetext_core::{RequestHead, Scheme, Uri};

use crate::error::{Error, ErrorKind};

/// Where an authenticator's credentials may be sent: an origin (scheme,
/// host and port) and, optionally, one realm of it (RFC 9110 §11.5).
///
/// The client asks its authenticator about every `401` it receives, from
/// any server. The authenticators of this module answer only the
/// challenges of requests to this origin and, when a realm is set, only
/// the challenges of that realm (compared octet by octet, since realms
/// are case-sensitive). Without a realm, every realm of the origin gets
/// the credentials.
///
/// ```
/// use whitetext::client::ProtectionSpace;
///
/// let space = ProtectionSpace::new("http://127.0.0.1:8080")?.with_realm("api");
/// assert_eq!(space.realm(), Some(&b"api"[..]));
/// assert!(!space.is_secure());
/// // An origin has no path.
/// assert!(ProtectionSpace::new("http://127.0.0.1:8080/admin").is_err());
/// # Ok::<(), whitetext::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectionSpace {
    scheme: Scheme,
    /// In lowercase, with the brackets of an IP literal.
    host: String,
    port: u16,
    realm: Option<Vec<u8>>,
}

impl ProtectionSpace {
    /// The protection space of every realm of `origin`: an `http` or
    /// `https` URI with an authority and no path (or `/`), query or
    /// fragment, such as `https://api.example.com` or
    /// `http://127.0.0.1:8080`. An absent port is the scheme's default.
    ///
    /// Fails with [`ErrorKind::InvalidUri`] if `origin` is not such a URI,
    /// and with [`ErrorKind::UnsupportedScheme`] for another scheme.
    pub fn new(origin: &str) -> Result<Self, Error> {
        if origin.contains('#') {
            return Err(ErrorKind::InvalidUri.into());
        }
        let uri = Uri::from_bytes(origin.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let (Some(scheme), Some(authority)) = (uri.scheme(), uri.authority()) else {
            return Err(ErrorKind::InvalidUri.into());
        };
        if uri.path_and_query().as_str() != "/" {
            return Err(ErrorKind::InvalidUri.into());
        }
        let default_port = scheme.default_port().ok_or(ErrorKind::UnsupportedScheme)?;
        Ok(Self {
            scheme: scheme.clone(),
            host: authority.host().to_ascii_lowercase(),
            port: authority.port().unwrap_or(default_port),
            realm: None,
        })
    }

    /// The protection space limited to the realm `realm` of the origin.
    pub fn with_realm(mut self, realm: impl Into<Vec<u8>>) -> Self {
        self.realm = Some(realm.into());
        self
    }

    /// The realm, if the space is limited to one.
    pub fn realm(&self) -> Option<&[u8]> {
        self.realm.as_deref()
    }

    /// Whether the origin is `https`. Credentials for an `http` origin
    /// travel in clear text, so the authenticators send them only when
    /// they are told to.
    pub fn is_secure(&self) -> bool {
        self.scheme == Scheme::HTTPS
    }

    /// Whether `request` goes to this origin: the same scheme, host
    /// (without regard to case) and port, an absent port being the
    /// scheme's default.
    pub fn contains(&self, request: &RequestHead) -> bool {
        let (Some(scheme), Some(authority)) = (&request.scheme, &request.authority) else {
            return false;
        };
        *scheme == self.scheme
            && authority.host().eq_ignore_ascii_case(&self.host)
            && authority.port().or(scheme.default_port()) == Some(self.port)
    }

    /// Whether credentials for this space may answer a challenge of
    /// `realm` to `request`: the request goes to the origin, over `https`
    /// or with `allow_insecure_http`, and the realm is the space's, if it
    /// has one.
    pub(super) fn admits(
        &self,
        request: &RequestHead,
        realm: Option<&[u8]>,
        allow_insecure_http: bool,
    ) -> bool {
        (self.is_secure() || allow_insecure_http)
            && self.contains(request)
            && self.realm.as_deref().is_none_or(|r| realm == Some(r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use whitetext_core::Method;

    fn head(uri: &str) -> RequestHead {
        RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap())
    }

    #[test]
    fn origins() {
        let space = ProtectionSpace::new("HTTP://Example.COM").unwrap();
        assert!(space.contains(&head("http://example.com:80/x?y")));
        assert!(space.contains(&head("http://EXAMPLE.com/")));
        assert!(!space.contains(&head("http://example.com:8080/")));
        assert!(!space.contains(&head("https://example.com/")));
        assert!(!space.contains(&head("http://example.org/")));
        let mut no_authority = head("http://example.com/");
        no_authority.authority = None;
        assert!(!space.contains(&no_authority));
        let v6 = ProtectionSpace::new("http://[::1]:8080/").unwrap();
        assert!(v6.contains(&head("http://[::1]:8080/a")));

        for bad in ["/x", "http://h/x", "http://h/?q", "http://h#f", "h:1"] {
            assert!(ProtectionSpace::new(bad).is_err(), "{bad}");
        }
        let ws = ProtectionSpace::new("ws://h").unwrap_err();
        assert!(matches!(ws.kind(), ErrorKind::UnsupportedScheme));
    }

    #[test]
    fn realms_and_transport() {
        let request = head("http://h/");
        let any = ProtectionSpace::new("http://h").unwrap();
        assert!(any.admits(&request, Some(b"a"), true));
        assert!(any.admits(&request, None, true));
        assert!(!any.admits(&request, Some(b"a"), false));
        let one = any.with_realm("a");
        assert!(one.admits(&request, Some(b"a"), true));
        assert!(!one.admits(&request, Some(b"A"), true));
        assert!(!one.admits(&request, None, true));
        let secure = ProtectionSpace::new("https://h").unwrap();
        assert!(secure.is_secure());
        assert!(secure.admits(&head("https://h/"), None, false));
    }
}
