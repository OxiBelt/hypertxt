//! What a cookie jar needs to know about the request that receives or
//! sends cookies.

use crate::{Method, RequestHead, Scheme};

/// Who stores or reads the cookies (§5.7, §5.8): the HTTP exchange
/// itself, or an API of the user agent such as a script's
/// `document.cookie`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Api {
    /// The `Set-Cookie` and `Cookie` fields of an HTTP exchange.
    #[default]
    Http,
    /// A "non-HTTP" API: it cannot set or read `HttpOnly` cookies.
    NonHttp,
}

/// Whether a request is "same-site" or "cross-site" (§5.2).
///
/// A request with no client, such as one an HTTP library makes on its own
/// account, is same-site; browsers compute this from the request's
/// client and its "site for cookies".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Site {
    /// A same-site request, or one without a client.
    #[default]
    SameSite,
    /// A cross-site request.
    CrossSite,
}

/// The request a [`Jar`](super::Jar) stores cookies for or retrieves them
/// for: its target's host and path, whether the connection is "secure",
/// and the same-site status (§5.2, §5.7, §5.8).
///
/// [`new`](Self::new) describes a same-site HTTP request with a safe
/// method over a connection that is not secure, as a client without a
/// browsing context makes; the `with_*` methods change that.
///
/// ```
/// use whitetext_core::cookie::{Context, Site};
/// use whitetext_core::Method;
///
/// let context = Context::new("www.example.com", "/login")
///     .with_secure(true)
///     .with_site(Site::CrossSite)
///     .with_top_level_navigation(true)
///     .with_method(&Method::POST);
/// assert_eq!(context.host(), "www.example.com");
/// assert!(!context.is_safe_method());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context<'a> {
    host: &'a str,
    path: &'a str,
    secure: bool,
    api: Api,
    site: Site,
    top_level_navigation: bool,
    safe_method: bool,
}

impl<'a> Context<'a> {
    /// A request to `host` (as in the URI: a name, an IPv4 address, or an
    /// IPv6 address with or without brackets) for `path` (the URI's path,
    /// without the query; empty is `/`).
    pub fn new(host: &'a str, path: &'a str) -> Self {
        Self {
            host,
            path: if path.is_empty() { "/" } else { path },
            secure: false,
            api: Api::Http,
            site: Site::SameSite,
            top_level_navigation: false,
            safe_method: true,
        }
    }

    /// The context of `head`, an absolute request (with a scheme and an
    /// authority): `https` and `wss` targets are secure, others are not
    /// until [`with_secure`](Self::with_secure) says so. The method's
    /// safety comes from `head`. `None` if `head` has no authority.
    pub fn for_request(head: &'a RequestHead) -> Option<Self> {
        let authority = head.authority.as_ref()?;
        let path = head.path.as_ref().map_or("/", |p| p.path());
        let secure = head
            .scheme
            .as_ref()
            .is_some_and(|s| *s == Scheme::HTTPS || s.as_str().eq_ignore_ascii_case("wss"));
        Some(
            Self::new(authority.host(), path)
                .with_secure(secure)
                .with_method(&head.method),
        )
    }

    /// Whether the request's connection is "secure" (§5.7 step 13): the
    /// user agent decides, typically for `https` and trusted hosts such
    /// as the loopback ones.
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    /// Who stores or reads the cookies.
    pub fn with_api(mut self, api: Api) -> Self {
        self.api = api;
        self
    }

    /// The request's same-site status (§5.2).
    pub fn with_site(mut self, site: Site) -> Self {
        self.site = site;
        self
    }

    /// Whether the request navigates a top-level traversable (§5.7 step
    /// 18, §5.8.3): such a request can set cookies with any `SameSite`
    /// value, and a cross-site one with a safe method still gets `Lax`
    /// cookies.
    pub fn with_top_level_navigation(mut self, top_level: bool) -> Self {
        self.top_level_navigation = top_level;
        self
    }

    /// The request's method, for the "safe" check of `Lax` cookies.
    pub fn with_method(mut self, method: &Method) -> Self {
        self.safe_method = method.is_safe();
        self
    }

    /// The target's host, as given.
    pub fn host(&self) -> &'a str {
        self.host
    }

    /// The target's path.
    pub fn path(&self) -> &'a str {
        self.path
    }

    /// Whether the connection is secure.
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    /// Who stores or reads the cookies.
    pub fn api(&self) -> Api {
        self.api
    }

    /// The same-site status.
    pub fn site(&self) -> Site {
        self.site
    }

    /// Whether the request navigates a top-level traversable.
    pub fn is_top_level_navigation(&self) -> bool {
        self.top_level_navigation
    }

    /// Whether the request's method is safe.
    pub fn is_safe_method(&self) -> bool {
        self.safe_method
    }
}
