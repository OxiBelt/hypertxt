//! Request methods (RFC 9110 §9).

use alloc::boxed::Box;
use core::fmt;
use core::str::FromStr;

use crate::token::is_token;

/// A request method (RFC 9110 §9).
///
/// The methods of RFC 9110, `PATCH` (RFC 5789), the WebDAV methods
/// (RFC 4918) and those of its extensions (versioning, RFC 3253; access
/// control, RFC 3744; ordered collections, RFC 3648; redirect
/// references, RFC 4437; `SEARCH`, RFC 5323; bindings, RFC 5842),
/// `MKCALENDAR` (RFC 4791) and `QUERY` (RFC 10008) have constants; any
/// other method is an extension method, a case-sensitive token.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Method(Repr);

#[derive(Clone, PartialEq, Eq, Hash)]
enum Repr {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    Propfind,
    Proppatch,
    Mkcol,
    Copy,
    Move,
    Lock,
    Unlock,
    Bind,
    Unbind,
    Rebind,
    Mkcalendar,
    Query,
    VersionControl,
    Report,
    Checkout,
    Checkin,
    Uncheckout,
    Mkworkspace,
    Update,
    Label,
    Merge,
    Mkactivity,
    BaselineControl,
    Acl,
    Orderpatch,
    Search,
    Mkredirectref,
    Updateredirectref,
    Extension(Box<str>),
}

impl Method {
    /// `GET` (RFC 9110 §9.3.1).
    pub const GET: Self = Self(Repr::Get);
    /// `HEAD` (RFC 9110 §9.3.2).
    pub const HEAD: Self = Self(Repr::Head);
    /// `POST` (RFC 9110 §9.3.3).
    pub const POST: Self = Self(Repr::Post);
    /// `PUT` (RFC 9110 §9.3.4).
    pub const PUT: Self = Self(Repr::Put);
    /// `DELETE` (RFC 9110 §9.3.5).
    pub const DELETE: Self = Self(Repr::Delete);
    /// `CONNECT` (RFC 9110 §9.3.6).
    pub const CONNECT: Self = Self(Repr::Connect);
    /// `OPTIONS` (RFC 9110 §9.3.7).
    pub const OPTIONS: Self = Self(Repr::Options);
    /// `TRACE` (RFC 9110 §9.3.8).
    pub const TRACE: Self = Self(Repr::Trace);
    /// `PATCH` (RFC 5789).
    pub const PATCH: Self = Self(Repr::Patch);
    /// `PROPFIND` (RFC 4918 §9.1).
    pub const PROPFIND: Self = Self(Repr::Propfind);
    /// `PROPPATCH` (RFC 4918 §9.2).
    pub const PROPPATCH: Self = Self(Repr::Proppatch);
    /// `MKCOL` (RFC 4918 §9.3).
    pub const MKCOL: Self = Self(Repr::Mkcol);
    /// `COPY` (RFC 4918 §9.8).
    pub const COPY: Self = Self(Repr::Copy);
    /// `MOVE` (RFC 4918 §9.9).
    pub const MOVE: Self = Self(Repr::Move);
    /// `LOCK` (RFC 4918 §9.10).
    pub const LOCK: Self = Self(Repr::Lock);
    /// `UNLOCK` (RFC 4918 §9.11).
    pub const UNLOCK: Self = Self(Repr::Unlock);
    /// `BIND` (RFC 5842 §4).
    pub const BIND: Self = Self(Repr::Bind);
    /// `UNBIND` (RFC 5842 §5).
    pub const UNBIND: Self = Self(Repr::Unbind);
    /// `REBIND` (RFC 5842 §6).
    pub const REBIND: Self = Self(Repr::Rebind);
    /// `MKCALENDAR` (RFC 4791 §5.3.1): creates a calendar collection.
    pub const MKCALENDAR: Self = Self(Repr::Mkcalendar);
    /// `QUERY` (RFC 10008): safe and idempotent, with content that
    /// describes the query.
    pub const QUERY: Self = Self(Repr::Query);
    /// `VERSION-CONTROL` (RFC 3253 §3.5).
    pub const VERSION_CONTROL: Self = Self(Repr::VersionControl);
    /// `REPORT` (RFC 3253 §3.6).
    pub const REPORT: Self = Self(Repr::Report);
    /// `CHECKOUT` (RFC 3253 §4.3).
    pub const CHECKOUT: Self = Self(Repr::Checkout);
    /// `CHECKIN` (RFC 3253 §4.4).
    pub const CHECKIN: Self = Self(Repr::Checkin);
    /// `UNCHECKOUT` (RFC 3253 §4.5).
    pub const UNCHECKOUT: Self = Self(Repr::Uncheckout);
    /// `MKWORKSPACE` (RFC 3253 §6.3).
    pub const MKWORKSPACE: Self = Self(Repr::Mkworkspace);
    /// `UPDATE` (RFC 3253 §7.1).
    pub const UPDATE: Self = Self(Repr::Update);
    /// `LABEL` (RFC 3253 §8.2).
    pub const LABEL: Self = Self(Repr::Label);
    /// `MERGE` (RFC 3253 §11.2).
    pub const MERGE: Self = Self(Repr::Merge);
    /// `MKACTIVITY` (RFC 3253 §13.5).
    pub const MKACTIVITY: Self = Self(Repr::Mkactivity);
    /// `BASELINE-CONTROL` (RFC 3253 §12.6).
    pub const BASELINE_CONTROL: Self = Self(Repr::BaselineControl);
    /// `ACL` (RFC 3744 §8.1).
    pub const ACL: Self = Self(Repr::Acl);
    /// `ORDERPATCH` (RFC 3648 §7).
    pub const ORDERPATCH: Self = Self(Repr::Orderpatch);
    /// `SEARCH` (RFC 5323 §2).
    pub const SEARCH: Self = Self(Repr::Search);
    /// `MKREDIRECTREF` (RFC 4437 §6).
    pub const MKREDIRECTREF: Self = Self(Repr::Mkredirectref);
    /// `UPDATEREDIRECTREF` (RFC 4437 §7).
    pub const UPDATEREDIRECTREF: Self = Self(Repr::Updateredirectref);

    /// Parses a method from its bytes, which must be a token (RFC 9110
    /// §5.6.2). Method names are case-sensitive: `get` is an extension
    /// method, not `GET`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidMethod> {
        let repr = match bytes {
            b"GET" => Repr::Get,
            b"HEAD" => Repr::Head,
            b"POST" => Repr::Post,
            b"PUT" => Repr::Put,
            b"DELETE" => Repr::Delete,
            b"CONNECT" => Repr::Connect,
            b"OPTIONS" => Repr::Options,
            b"TRACE" => Repr::Trace,
            b"PATCH" => Repr::Patch,
            b"PROPFIND" => Repr::Propfind,
            b"PROPPATCH" => Repr::Proppatch,
            b"MKCOL" => Repr::Mkcol,
            b"COPY" => Repr::Copy,
            b"MOVE" => Repr::Move,
            b"LOCK" => Repr::Lock,
            b"UNLOCK" => Repr::Unlock,
            b"BIND" => Repr::Bind,
            b"UNBIND" => Repr::Unbind,
            b"REBIND" => Repr::Rebind,
            b"MKCALENDAR" => Repr::Mkcalendar,
            b"QUERY" => Repr::Query,
            b"VERSION-CONTROL" => Repr::VersionControl,
            b"REPORT" => Repr::Report,
            b"CHECKOUT" => Repr::Checkout,
            b"CHECKIN" => Repr::Checkin,
            b"UNCHECKOUT" => Repr::Uncheckout,
            b"MKWORKSPACE" => Repr::Mkworkspace,
            b"UPDATE" => Repr::Update,
            b"LABEL" => Repr::Label,
            b"MERGE" => Repr::Merge,
            b"MKACTIVITY" => Repr::Mkactivity,
            b"BASELINE-CONTROL" => Repr::BaselineControl,
            b"ACL" => Repr::Acl,
            b"ORDERPATCH" => Repr::Orderpatch,
            b"SEARCH" => Repr::Search,
            b"MKREDIRECTREF" => Repr::Mkredirectref,
            b"UPDATEREDIRECTREF" => Repr::Updateredirectref,
            _ if is_token(bytes) => {
                // A token is ASCII, so it is valid UTF-8.
                let name = core::str::from_utf8(bytes).map_err(|_| InvalidMethod)?;
                Repr::Extension(name.into())
            }
            _ => return Err(InvalidMethod),
        };
        Ok(Self(repr))
    }

    /// The method name.
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Repr::Get => "GET",
            Repr::Head => "HEAD",
            Repr::Post => "POST",
            Repr::Put => "PUT",
            Repr::Delete => "DELETE",
            Repr::Connect => "CONNECT",
            Repr::Options => "OPTIONS",
            Repr::Trace => "TRACE",
            Repr::Patch => "PATCH",
            Repr::Propfind => "PROPFIND",
            Repr::Proppatch => "PROPPATCH",
            Repr::Mkcol => "MKCOL",
            Repr::Copy => "COPY",
            Repr::Move => "MOVE",
            Repr::Lock => "LOCK",
            Repr::Unlock => "UNLOCK",
            Repr::Bind => "BIND",
            Repr::Unbind => "UNBIND",
            Repr::Rebind => "REBIND",
            Repr::Mkcalendar => "MKCALENDAR",
            Repr::Query => "QUERY",
            Repr::VersionControl => "VERSION-CONTROL",
            Repr::Report => "REPORT",
            Repr::Checkout => "CHECKOUT",
            Repr::Checkin => "CHECKIN",
            Repr::Uncheckout => "UNCHECKOUT",
            Repr::Mkworkspace => "MKWORKSPACE",
            Repr::Update => "UPDATE",
            Repr::Label => "LABEL",
            Repr::Merge => "MERGE",
            Repr::Mkactivity => "MKACTIVITY",
            Repr::BaselineControl => "BASELINE-CONTROL",
            Repr::Acl => "ACL",
            Repr::Orderpatch => "ORDERPATCH",
            Repr::Search => "SEARCH",
            Repr::Mkredirectref => "MKREDIRECTREF",
            Repr::Updateredirectref => "UPDATEREDIRECTREF",
            Repr::Extension(name) => name,
        }
    }

    /// Whether the method is safe (RFC 9110 §9.2.1), as the IANA HTTP
    /// Method Registry records it: of the WebDAV methods only `PROPFIND`,
    /// `REPORT` and `SEARCH` are. Extension methods are not known to be
    /// safe.
    pub fn is_safe(&self) -> bool {
        matches!(
            self.0,
            Repr::Get
                | Repr::Head
                | Repr::Options
                | Repr::Trace
                | Repr::Propfind
                | Repr::Query
                | Repr::Report
                | Repr::Search
        )
    }

    /// Whether the method is idempotent (RFC 9110 §9.2.2), as the IANA
    /// HTTP Method Registry records it: every WebDAV method but `LOCK` is,
    /// and so is `MKCALENDAR`.
    /// Extension methods are not known to be idempotent.
    pub fn is_idempotent(&self) -> bool {
        self.is_safe()
            || matches!(
                self.0,
                Repr::Put
                    | Repr::Delete
                    | Repr::Proppatch
                    | Repr::Mkcol
                    | Repr::Copy
                    | Repr::Move
                    | Repr::Unlock
                    | Repr::Bind
                    | Repr::Unbind
                    | Repr::Rebind
                    | Repr::VersionControl
                    | Repr::Checkout
                    | Repr::Checkin
                    | Repr::Uncheckout
                    | Repr::Mkworkspace
                    | Repr::Update
                    | Repr::Label
                    | Repr::Merge
                    | Repr::Mkactivity
                    | Repr::BaselineControl
                    | Repr::Acl
                    | Repr::Orderpatch
                    | Repr::Mkredirectref
                    | Repr::Updateredirectref
                    | Repr::Mkcalendar
            )
    }
}

impl Default for Method {
    fn default() -> Self {
        Self::GET
    }
}

impl FromStr for Method {
    type Err = InvalidMethod;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(s.as_bytes())
    }
}

impl AsRef<str> for Method {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for Method {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Method {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl fmt::Debug for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The bytes are not a valid method token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMethod;

impl fmt::Display for InvalidMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP method")
    }
}

impl core::error::Error for InvalidMethod {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_methods_round_trip() {
        for method in [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::CONNECT,
            Method::OPTIONS,
            Method::TRACE,
            Method::PATCH,
            Method::PROPFIND,
            Method::PROPPATCH,
            Method::MKCOL,
            Method::COPY,
            Method::MOVE,
            Method::LOCK,
            Method::UNLOCK,
            Method::BIND,
            Method::UNBIND,
            Method::REBIND,
            Method::MKCALENDAR,
            Method::QUERY,
            Method::VERSION_CONTROL,
            Method::REPORT,
            Method::CHECKOUT,
            Method::CHECKIN,
            Method::UNCHECKOUT,
            Method::MKWORKSPACE,
            Method::UPDATE,
            Method::LABEL,
            Method::MERGE,
            Method::MKACTIVITY,
            Method::BASELINE_CONTROL,
            Method::ACL,
            Method::ORDERPATCH,
            Method::SEARCH,
            Method::MKREDIRECTREF,
            Method::UPDATEREDIRECTREF,
        ] {
            assert_eq!(Method::from_bytes(method.as_str().as_bytes()), Ok(method));
        }
    }

    #[test]
    fn extension_methods_are_case_sensitive_tokens() {
        let get = Method::from_bytes(b"get").unwrap();
        assert_ne!(get, Method::GET);
        assert_eq!(get, "get");
        assert!(!get.is_safe());
        assert_eq!(Method::from_bytes(b"PROPFIND"), Ok(Method::PROPFIND));
        assert_ne!(Method::from_bytes(b"propfind"), Ok(Method::PROPFIND));
    }

    #[test]
    fn rejects_non_tokens() {
        for bad in [&b""[..], b"GE T", b"GET\r", b"G(T", b"\xc3\xa9"] {
            assert_eq!(Method::from_bytes(bad), Err(InvalidMethod));
        }
    }

    #[test]
    fn safety_and_idempotence() {
        assert!(Method::GET.is_safe() && Method::GET.is_idempotent());
        assert!(!Method::PUT.is_safe() && Method::PUT.is_idempotent());
        assert!(!Method::POST.is_safe() && !Method::POST.is_idempotent());
        assert!(!Method::PATCH.is_safe() && !Method::PATCH.is_idempotent());
        assert!(Method::PROPFIND.is_safe() && Method::PROPFIND.is_idempotent());
        assert!(!Method::LOCK.is_safe() && !Method::LOCK.is_idempotent());
        for method in [
            Method::PROPPATCH,
            Method::MKCOL,
            Method::COPY,
            Method::MOVE,
            Method::UNLOCK,
            Method::BIND,
            Method::UNBIND,
            Method::REBIND,
            Method::VERSION_CONTROL,
            Method::CHECKOUT,
            Method::CHECKIN,
            Method::UNCHECKOUT,
            Method::MKWORKSPACE,
            Method::UPDATE,
            Method::LABEL,
            Method::MERGE,
            Method::MKACTIVITY,
            Method::BASELINE_CONTROL,
            Method::ACL,
            Method::ORDERPATCH,
            Method::MKREDIRECTREF,
            Method::UPDATEREDIRECTREF,
        ] {
            assert!(!method.is_safe() && method.is_idempotent(), "{method}");
        }
        for method in [Method::REPORT, Method::SEARCH] {
            assert!(method.is_safe() && method.is_idempotent(), "{method}");
        }
        // The IANA HTTP Method Registry: MKCALENDAR, safe no, idempotent
        // yes (RFC 4791 §5.3.1, registered by RFC 7237 §3).
        assert!(!Method::MKCALENDAR.is_safe() && Method::MKCALENDAR.is_idempotent());
        assert_ne!(Method::from_bytes(b"mkcalendar"), Ok(Method::MKCALENDAR));
        // RFC 10008 §5.1.
        assert!(Method::QUERY.is_safe() && Method::QUERY.is_idempotent());
        assert!(!Method::from_bytes(b"query").unwrap().is_safe());
    }
}
