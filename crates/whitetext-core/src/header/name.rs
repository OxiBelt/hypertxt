//! Field names (RFC 9110 §5.1).

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::token::{is_tchar, is_token};

/// A field name (RFC 9110 §5.1): a token, compared case-insensitively.
///
/// A `HeaderName` is stored in lowercase, the form HTTP/2 and HTTP/3
/// require on the wire, so comparing two names compares their lowercase
/// forms.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeaderName(Cow<'static, str>);

macro_rules! header_names {
    ($($(#[$doc:meta])* $name:ident = $value:literal;)+) => {
        impl HeaderName {
            $(
                $(#[$doc])*
                pub const $name: Self = Self::from_static($value);
            )+
        }
    };
}

header_names! {
    /// `accept` (RFC 9110 §12.5.1).
    ACCEPT = "accept";
    /// `accept-charset` (RFC 9110 §12.5.2).
    ACCEPT_CHARSET = "accept-charset";
    /// `accept-encoding` (RFC 9110 §12.5.3).
    ACCEPT_ENCODING = "accept-encoding";
    /// `accept-language` (RFC 9110 §12.5.4).
    ACCEPT_LANGUAGE = "accept-language";
    /// `accept-ranges` (RFC 9110 §14.3).
    ACCEPT_RANGES = "accept-ranges";
    /// `age` (RFC 9111 §5.1).
    AGE = "age";
    /// `allow` (RFC 9110 §10.2.1).
    ALLOW = "allow";
    /// `authentication-info` (RFC 9110 §11.6.3).
    AUTHENTICATION_INFO = "authentication-info";
    /// `authorization` (RFC 9110 §11.6.2).
    AUTHORIZATION = "authorization";
    /// `cache-control` (RFC 9111 §5.2).
    CACHE_CONTROL = "cache-control";
    /// `connection` (RFC 9110 §7.6.1).
    CONNECTION = "connection";
    /// `content-encoding` (RFC 9110 §8.4).
    CONTENT_ENCODING = "content-encoding";
    /// `content-language` (RFC 9110 §8.5).
    CONTENT_LANGUAGE = "content-language";
    /// `content-length` (RFC 9110 §8.6).
    CONTENT_LENGTH = "content-length";
    /// `content-location` (RFC 9110 §8.7).
    CONTENT_LOCATION = "content-location";
    /// `content-range` (RFC 9110 §14.4).
    CONTENT_RANGE = "content-range";
    /// `content-type` (RFC 9110 §8.3).
    CONTENT_TYPE = "content-type";
    /// `cookie` (RFC 6265 §5.4; draft-ietf-httpbis-rfc6265bis §4.2).
    COOKIE = "cookie";
    /// `date` (RFC 9110 §6.6.1).
    DATE = "date";
    /// `etag` (RFC 9110 §8.8.3).
    ETAG = "etag";
    /// `expect` (RFC 9110 §10.1.1).
    EXPECT = "expect";
    /// `expires` (RFC 9111 §5.3).
    EXPIRES = "expires";
    /// `from` (RFC 9110 §10.1.2).
    FROM = "from";
    /// `host` (RFC 9110 §7.2).
    HOST = "host";
    /// `if-match` (RFC 9110 §13.1.1).
    IF_MATCH = "if-match";
    /// `if-modified-since` (RFC 9110 §13.1.3).
    IF_MODIFIED_SINCE = "if-modified-since";
    /// `if-none-match` (RFC 9110 §13.1.2).
    IF_NONE_MATCH = "if-none-match";
    /// `if-range` (RFC 9110 §13.1.5).
    IF_RANGE = "if-range";
    /// `if-unmodified-since` (RFC 9110 §13.1.4).
    IF_UNMODIFIED_SINCE = "if-unmodified-since";
    /// `keep-alive` (RFC 2068 §19.7.1.1, obsolete but still sent).
    KEEP_ALIVE = "keep-alive";
    /// `last-modified` (RFC 9110 §8.8.2).
    LAST_MODIFIED = "last-modified";
    /// `location` (RFC 9110 §10.2.2).
    LOCATION = "location";
    /// `max-forwards` (RFC 9110 §7.6.2).
    MAX_FORWARDS = "max-forwards";
    /// `pragma` (RFC 9111 §5.4, deprecated).
    PRAGMA = "pragma";
    /// `proxy-authenticate` (RFC 9110 §11.7.1).
    PROXY_AUTHENTICATE = "proxy-authenticate";
    /// `proxy-authentication-info` (RFC 9110 §11.7.3).
    PROXY_AUTHENTICATION_INFO = "proxy-authentication-info";
    /// `proxy-authorization` (RFC 9110 §11.7.2).
    PROXY_AUTHORIZATION = "proxy-authorization";
    /// `proxy-connection` (non-standard, a connection-specific field).
    PROXY_CONNECTION = "proxy-connection";
    /// `range` (RFC 9110 §14.2).
    RANGE = "range";
    /// `referer` (RFC 9110 §10.1.3).
    REFERER = "referer";
    /// `retry-after` (RFC 9110 §10.2.3).
    RETRY_AFTER = "retry-after";
    /// `server` (RFC 9110 §10.2.4).
    SERVER = "server";
    /// `set-cookie` (RFC 6265 §4.1; draft-ietf-httpbis-rfc6265bis §4.1).
    SET_COOKIE = "set-cookie";
    /// `te` (RFC 9110 §10.1.4).
    TE = "te";
    /// `trailer` (RFC 9110 §6.6.2).
    TRAILER = "trailer";
    /// `transfer-encoding` (RFC 9112 §6.1).
    TRANSFER_ENCODING = "transfer-encoding";
    /// `upgrade` (RFC 9110 §7.8).
    UPGRADE = "upgrade";
    /// `user-agent` (RFC 9110 §10.1.5).
    USER_AGENT = "user-agent";
    /// `vary` (RFC 9110 §12.5.5).
    VARY = "vary";
    /// `via` (RFC 9110 §7.6.3).
    VIA = "via";
    /// `www-authenticate` (RFC 9110 §11.6.1).
    WWW_AUTHENTICATE = "www-authenticate";
}

// Fields of the header-field modules (structured fields, links, content
// disposition, origins and related RFCs), kept apart from the RFC 9110
// list.
header_names! {
    /// `accept-ch` (RFC 8942 §3.1).
    ACCEPT_CH = "accept-ch";
    /// `content-disposition` (RFC 6266 §4).
    CONTENT_DISPOSITION = "content-disposition";
    /// `deprecation` (RFC 9745 §2).
    DEPRECATION = "deprecation";
    /// `link` (RFC 8288 §3).
    LINK = "link";
    /// `link-template` (RFC 9652 §2).
    LINK_TEMPLATE = "link-template";
    /// `sunset` (RFC 8594 §3).
    SUNSET = "sunset";
    /// `origin` (RFC 6454 §7).
    ORIGIN = "origin";
}

// HTTP extensions: RFC 9218 and RFC 7838.
header_names! {
    /// `priority` (RFC 9218 §5).
    PRIORITY = "priority";
    /// `alt-svc` (RFC 7838 §3).
    ALT_SVC = "alt-svc";
    /// `alt-used` (RFC 7838 §5).
    ALT_USED = "alt-used";
}

// Fields of the extensions to HTTP methods, status codes and negotiation:
// PATCH (RFC 5789), Early-Data (RFC 8470), WebDAV (RFC 4918), delta
// encoding (RFC 3229) and transparent content negotiation (RFC 2295).
header_names! {
    /// `accept-patch` (RFC 5789 §3.1).
    ACCEPT_PATCH = "accept-patch";
    /// `early-data` (RFC 8470 §5.1).
    EARLY_DATA = "early-data";
    /// `dav` (RFC 4918 §10.1).
    DAV = "dav";
    /// `depth` (RFC 4918 §10.2).
    DEPTH = "depth";
    /// `destination` (RFC 4918 §10.3).
    DESTINATION = "destination";
    /// `if`, the WebDAV state and entity-tag conditions (RFC 4918 §10.4).
    IF = "if";
    /// `lock-token` (RFC 4918 §10.5).
    LOCK_TOKEN = "lock-token";
    /// `overwrite` (RFC 4918 §10.6).
    OVERWRITE = "overwrite";
    /// `timeout`, the WebDAV lock timeout (RFC 4918 §10.7).
    TIMEOUT = "timeout";
    /// `delta-base` (RFC 3229 §10.5.1).
    DELTA_BASE = "delta-base";
    /// `im` (RFC 3229 §10.5.2).
    IM = "im";
    /// `a-im` (RFC 3229 §10.5.3).
    A_IM = "a-im";
    /// `accept-features` (RFC 2295 §8.2).
    ACCEPT_FEATURES = "accept-features";
    /// `alternates` (RFC 2295 §8.3).
    ALTERNATES = "alternates";
    /// `negotiate` (RFC 2295 §8.4).
    NEGOTIATE = "negotiate";
    /// `tcn` (RFC 2295 §8.5).
    TCN = "tcn";
    /// `variant-vary` (RFC 2295 §8.6).
    VARIANT_VARY = "variant-vary";
}

// RFC 10008 and RFC 10036.
header_names! {
    /// `accept-query` (RFC 10008 §3).
    ACCEPT_QUERY = "accept-query";
    /// `incremental` (RFC 10036 §3).
    INCREMENTAL = "incremental";
    /// `proxy-status` (RFC 9209 §2), which RFC 10036 §4 uses to refuse
    /// incremental forwarding.
    PROXY_STATUS = "proxy-status";
}

// HTTP caching extensions and Memento: RFC 9211, RFC 9213, RFC 9875 and
// RFC 7089.
header_names! {
    /// `cache-status` (RFC 9211 §2).
    CACHE_STATUS = "cache-status";
    /// `cdn-cache-control` (RFC 9213 §3), a targeted cache control field.
    CDN_CACHE_CONTROL = "cdn-cache-control";
    /// `cache-groups` (RFC 9875 §2).
    CACHE_GROUPS = "cache-groups";
    /// `cache-group-invalidation` (RFC 9875 §3).
    CACHE_GROUP_INVALIDATION = "cache-group-invalidation";
    /// `accept-datetime` (RFC 7089 §2.1.1).
    ACCEPT_DATETIME = "accept-datetime";
    /// `memento-datetime` (RFC 7089 §2.1.1).
    MEMENTO_DATETIME = "memento-datetime";
}

// Scheduling extensions to CalDAV (RFC 6638).
header_names! {
    /// `schedule-reply` (RFC 6638 §8.1).
    SCHEDULE_REPLY = "schedule-reply";
    /// `schedule-tag` (RFC 6638 §8.2).
    SCHEDULE_TAG = "schedule-tag";
    /// `if-schedule-tag-match` (RFC 6638 §8.3).
    IF_SCHEDULE_TAG_MATCH = "if-schedule-tag-match";
}

// Proxies and tunnels: RFC 7239, RFC 8586 and RFC 9297.
header_names! {
    /// `forwarded` (RFC 7239 §4).
    FORWARDED = "forwarded";
    /// `cdn-loop` (RFC 8586 §2).
    CDN_LOOP = "cdn-loop";
    /// `capsule-protocol` (RFC 9297 §3.4).
    CAPSULE_PROTOCOL = "capsule-protocol";
}

// WebDAV extensions: versioning (RFC 3253), ordered collections (RFC
// 3648), redirect references (RFC 4437), SEARCH (RFC 5323), and the
// `Prefer` field (RFC 7240) that RFC 8144 applies to WebDAV, and `Slug`
// (RFC 5023) for `POST` to collections (RFC 5995).
header_names! {
    /// `label` (RFC 3253 §8.3).
    LABEL = "label";
    /// `ordering-type` (RFC 3648 §5.1).
    ORDERING_TYPE = "ordering-type";
    /// `position` (RFC 3648 §6.1).
    POSITION = "position";
    /// `redirect-ref` (RFC 4437 §12.1).
    REDIRECT_REF = "redirect-ref";
    /// `apply-to-redirect-ref` (RFC 4437 §12.2).
    APPLY_TO_REDIRECT_REF = "apply-to-redirect-ref";
    /// `dasl` (RFC 5323 §3.2).
    DASL = "dasl";
    /// `prefer` (RFC 7240 §2).
    PREFER = "prefer";
    /// `preference-applied` (RFC 7240 §3).
    PREFERENCE_APPLIED = "preference-applied";
    /// `slug`, a client's suggestion for the name of a new resource (RFC
    /// 5023 §9.7), which RFC 5995 §3.3 uses for `POST` to collections.
    SLUG = "slug";
}

// Resumable uploads (draft-ietf-httpbis-resumable-upload-16).
header_names! {
    /// `upload-offset` (draft-ietf-httpbis-resumable-upload-16 §4.1.1).
    UPLOAD_OFFSET = "upload-offset";
    /// `upload-complete` (draft-ietf-httpbis-resumable-upload-16 §4.2.1).
    UPLOAD_COMPLETE = "upload-complete";
    /// `upload-length` (draft-ietf-httpbis-resumable-upload-16 §4.3.1).
    UPLOAD_LENGTH = "upload-length";
    /// `upload-limit` (draft-ietf-httpbis-resumable-upload-16 §5.1).
    UPLOAD_LIMIT = "upload-limit";
    /// `upload-draft-interop-version`
    /// (draft-ietf-httpbis-resumable-upload-16 Appendix B), until the
    /// draft is published.
    UPLOAD_DRAFT_INTEROP_VERSION = "upload-draft-interop-version";
}

// No-Vary-Search (draft-ietf-httpbis-no-vary-search-11).
header_names! {
    /// `no-vary-search` (draft-ietf-httpbis-no-vary-search-11 §3).
    NO_VARY_SEARCH = "no-vary-search";
}

// The 419 status code of draft-ietf-httpbis-pre-denied-01 and the
// request field it answers, which WHATWG Fetch defines.
header_names! {
    /// `sec-purpose` (WHATWG Fetch, "`Sec-Purpose` header"): the purpose of
    /// a request, such as `prefetch`.
    SEC_PURPOSE = "sec-purpose";
}

impl HeaderName {
    /// A name from a static string, for constants.
    ///
    /// # Panics
    ///
    /// Panics, at compile time in a constant, if `name` is not a lowercase
    /// token.
    pub const fn from_static(name: &'static str) -> Self {
        let bytes = name.as_bytes();
        let mut i = 0;
        #[allow(clippy::manual_assert, clippy::panic)]
        if bytes.is_empty() {
            panic!("empty header name");
        }
        while i < bytes.len() {
            let b = bytes[i];
            #[allow(clippy::manual_assert, clippy::panic)]
            if !is_tchar(b) || b.is_ascii_uppercase() {
                panic!("header name is not a lowercase token");
            }
            i += 1;
        }
        Self(Cow::Borrowed(name))
    }

    /// Parses a name, folding uppercase letters to lowercase, as an
    /// HTTP/1.1 parser does.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidHeaderName> {
        if !is_token(bytes) {
            return Err(InvalidHeaderName);
        }
        if let Some(name) = Self::lookup(bytes) {
            return Ok(name);
        }
        let lower: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
        Ok(Self::from_token_bytes(lower))
    }

    /// Parses a name that must already be lowercase, as an HTTP/2 or HTTP/3
    /// parser does: uppercase letters are an error instead of being folded
    /// (RFC 9113 §8.2.1).
    pub fn from_lowercase(bytes: &[u8]) -> Result<Self, InvalidHeaderName> {
        if !is_token(bytes) || bytes.iter().any(u8::is_ascii_uppercase) {
            return Err(InvalidHeaderName);
        }
        if let Some(name) = Self::lookup(bytes) {
            return Ok(name);
        }
        Ok(Self::from_token_bytes(bytes.to_vec()))
    }

    /// The name, in lowercase.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns a constant without allocating when `bytes` is a common
    /// lowercase name.
    fn lookup(bytes: &[u8]) -> Option<Self> {
        const COMMON: &[HeaderName] = &[
            HeaderName::HOST,
            HeaderName::CONTENT_LENGTH,
            HeaderName::CONTENT_TYPE,
            HeaderName::TRANSFER_ENCODING,
            HeaderName::CONNECTION,
            HeaderName::USER_AGENT,
            HeaderName::ACCEPT,
            HeaderName::DATE,
            HeaderName::SERVER,
        ];
        COMMON
            .iter()
            .find(|name| name.0.as_bytes().eq_ignore_ascii_case(bytes))
            .cloned()
    }

    /// `bytes` is a lowercase token.
    fn from_token_bytes(bytes: Vec<u8>) -> Self {
        // A token is ASCII; the fallback is unreachable.
        let name = alloc::string::String::from_utf8(bytes).unwrap_or_default();
        Self(Cow::Owned(name))
    }
}

impl FromStr for HeaderName {
    type Err = InvalidHeaderName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(s.as_bytes())
    }
}

impl TryFrom<&str> for HeaderName {
    type Error = InvalidHeaderName;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::from_bytes(s.as_bytes())
    }
}

impl AsRef<str> for HeaderName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for HeaderName {
    /// Compares case-insensitively.
    fn eq(&self, other: &str) -> bool {
        self.0.eq_ignore_ascii_case(other)
    }
}

impl PartialEq<&str> for HeaderName {
    /// Compares case-insensitively.
    fn eq(&self, other: &&str) -> bool {
        self.0.eq_ignore_ascii_case(other)
    }
}

impl From<HeaderName> for Box<str> {
    fn from(name: HeaderName) -> Self {
        name.0.into()
    }
}

impl fmt::Debug for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The bytes are not a valid field name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHeaderName;

impl fmt::Display for InvalidHeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP field name")
    }
}

impl core::error::Error for InvalidHeaderName {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_case() {
        let name = HeaderName::from_bytes(b"X-Custom-Header").unwrap();
        assert_eq!(name.as_str(), "x-custom-header");
        assert_eq!(name, "X-CUSTOM-header");
        assert_eq!(
            HeaderName::from_bytes(b"Content-Length").unwrap(),
            HeaderName::CONTENT_LENGTH
        );
    }

    #[test]
    fn lowercase_only() {
        assert_eq!(
            HeaderName::from_lowercase(b"content-length"),
            Ok(HeaderName::CONTENT_LENGTH)
        );
        assert_eq!(
            HeaderName::from_lowercase(b"x-a"),
            Ok(HeaderName::from_static("x-a"))
        );
        assert_eq!(
            HeaderName::from_lowercase(b"Content-Length"),
            Err(InvalidHeaderName)
        );
    }

    #[test]
    fn rejects_non_tokens() {
        for bad in [&b""[..], b"a b", b"a:", b":path", b"a\r", b"\xff"] {
            assert_eq!(HeaderName::from_bytes(bad), Err(InvalidHeaderName));
            assert_eq!(HeaderName::from_lowercase(bad), Err(InvalidHeaderName));
        }
    }
}
