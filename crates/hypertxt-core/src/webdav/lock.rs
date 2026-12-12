//! Lock request and response bodies (RFC 4918 §6, §9.10, §14.1, §14.10,
//! §14.11, §15.8, §15.10).

use alloc::string::String;
use alloc::vec::Vec;

use super::body::{
    BodyError, expect, href, parse_root, required, single, text_element, value_text, wrapping,
};
use super::value::{Depth, Timeout};
use super::xml::{Element, Limits, Name, Node};

/// Whether a lock excludes others (RFC 4918 §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockScope {
    /// `DAV:exclusive`: no other lock on the resource.
    Exclusive,
    /// `DAV:shared`: other shared locks may coexist.
    Shared,
}

impl LockScope {
    fn from_element(element: &Element) -> Result<Self, BodyError> {
        let scope = required(element, "lockscope")?;
        // Exactly one of the two; other elements are extensions.
        match (scope.dav_child("exclusive"), scope.dav_child("shared")) {
            (Some(_), None) => Ok(Self::Exclusive),
            (None, Some(_)) => Ok(Self::Shared),
            _ => Err(BodyError::Invalid("lockscope")),
        }
    }

    fn to_element(self) -> Element {
        match self {
            Self::Exclusive => wrapping("lockscope", "exclusive"),
            Self::Shared => wrapping("lockscope", "shared"),
        }
    }
}

/// Checks `DAV:locktype`: RFC 4918 defines only `DAV:write`.
fn check_write_type(element: &Element) -> Result<(), BodyError> {
    match required(element, "locktype")?.dav_child("write") {
        Some(_) => Ok(()),
        None => Err(BodyError::Invalid("locktype")),
    }
}

/// A `LOCK` request body asking for a new lock (RFC 4918 §9.10, §14.11).
/// A `LOCK` request without a body refreshes a lock instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockInfo {
    /// The scope of the lock; its type is always write.
    pub scope: LockScope,
    /// `DAV:owner`, which the server keeps and reports as it is.
    pub owner: Option<Element>,
}

impl LockInfo {
    /// Parses a `DAV:lockinfo` request body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "lockinfo")?)
    }

    /// Reads a `DAV:lockinfo` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "lockinfo")?;
        check_write_type(element)?;
        Ok(Self {
            scope: LockScope::from_element(element)?,
            owner: single(element, "owner")?.cloned(),
        })
    }

    /// The `DAV:lockinfo` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("lockinfo"))
            .with_child(self.scope.to_element())
            .with_child(wrapping("locktype", "write"));
        if let Some(owner) = &self.owner {
            element = element.with_child(owner.clone());
        }
        element
    }
}

/// A lock as `DAV:lockdiscovery` reports it (RFC 4918 §14.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveLock {
    /// The scope; the type is always write.
    pub scope: LockScope,
    /// `0` or `infinity` (RFC 4918 §6.1 has no depth 1 lock).
    pub depth: Depth,
    /// The `DAV:owner` the client gave.
    pub owner: Option<Element>,
    /// The time left, if the server reports it.
    pub timeout: Option<Timeout>,
    /// The lock token, a URI; servers may leave it out for clients other
    /// than the lock creator.
    pub token: Option<String>,
    /// The root URL of the lock (`DAV:lockroot`), which servers that
    /// follow RFC 2518 do not report.
    pub root: Option<String>,
}

impl ActiveLock {
    /// Reads a `DAV:activelock` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "activelock")?;
        check_write_type(element)?;
        let depth = match Depth::parse(value_text(required(element, "depth")?).as_bytes()) {
            Ok(Depth::One) | Err(_) => return Err(BodyError::Invalid("depth")),
            Ok(depth) => depth,
        };
        let timeout = match element.dav_child("timeout") {
            Some(t) => Some(
                Timeout::parse(value_text(t).as_bytes())
                    .map_err(|_| BodyError::Invalid("timeout"))?,
            ),
            None => None,
        };
        let href_of = |local| -> Result<Option<String>, BodyError> {
            match single(element, local)? {
                Some(e) => Ok(Some(value_text(required(e, "href")?))),
                None => Ok(None),
            }
        };
        Ok(Self {
            scope: LockScope::from_element(element)?,
            depth,
            owner: element.dav_child("owner").cloned(),
            timeout,
            token: href_of("locktoken")?,
            root: href_of("lockroot")?,
        })
    }

    /// The `DAV:activelock` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("activelock"))
            .with_child(self.scope.to_element())
            .with_child(wrapping("locktype", "write"))
            .with_child(text_element("depth", self.depth.as_str()));
        if let Some(owner) = &self.owner {
            element = element.with_child(owner.clone());
        }
        if let Some(timeout) = self.timeout {
            element = element.with_child(text_element("timeout", alloc::format!("{timeout}")));
        }
        if let Some(token) = &self.token {
            element = element
                .with_child(Element::new(Name::dav("locktoken")).with_child(href(token.as_str())));
        }
        if let Some(root) = &self.root {
            element = element
                .with_child(Element::new(Name::dav("lockroot")).with_child(href(root.as_str())));
        }
        element
    }
}

/// The `DAV:lockdiscovery` property (RFC 4918 §15.8): the locks on a
/// resource. A successful `LOCK` response body is a `DAV:prop` holding it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockDiscovery(pub Vec<ActiveLock>);

impl LockDiscovery {
    /// Reads a `DAV:lockdiscovery` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "lockdiscovery")?;
        element
            .elements()
            .filter(|e| e.name.is_dav("activelock"))
            .map(ActiveLock::from_element)
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// The `DAV:lockdiscovery` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("lockdiscovery"));
        for lock in &self.0 {
            element.children.push(Node::Element(lock.to_element()));
        }
        element
    }

    /// Parses the body of a successful `LOCK` response: a `DAV:prop`
    /// holding `DAV:lockdiscovery` (RFC 4918 §9.10.1).
    pub fn parse_lock_response(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let prop = parse_root(body, limits, "prop")?;
        Self::from_element(required(&prop, "lockdiscovery")?)
    }

    /// The body of a successful `LOCK` response.
    pub fn to_lock_response(&self) -> Element {
        Element::new(Name::dav("prop")).with_child(self.to_element())
    }
}

/// The `DAV:supportedlock` property (RFC 4918 §15.10): the lock scopes a
/// resource supports, each with the write type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedLock(pub Vec<LockScope>);

impl SupportedLock {
    /// Exclusive and shared write locks.
    pub fn all() -> Self {
        Self(alloc::vec![LockScope::Exclusive, LockScope::Shared])
    }

    /// Reads a `DAV:supportedlock` element; entries with lock types other
    /// than write, or scopes other than exclusive and shared, are skipped.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "supportedlock")?;
        let mut scopes = Vec::new();
        for entry in element.elements().filter(|e| e.name.is_dav("lockentry")) {
            if check_write_type(entry).is_ok()
                && let Ok(scope) = LockScope::from_element(entry)
            {
                scopes.push(scope);
            }
        }
        Ok(Self(scopes))
    }

    /// The `DAV:supportedlock` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("supportedlock"));
        for scope in &self.0 {
            let entry = Element::new(Name::dav("lockentry"))
                .with_child(scope.to_element())
                .with_child(wrapping("locktype", "write"));
            element.children.push(Node::Element(entry));
        }
        element
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockinfo() {
        // RFC 4918 §9.10.7.
        let body = "<?xml version='1.0' encoding='utf-8' ?>\
            <D:lockinfo xmlns:D='DAV:'>\
            <D:lockscope><D:exclusive/></D:lockscope>\
            <D:locktype><D:write/></D:locktype>\
            <D:owner><D:href>http://example.org/~ejw/contact.html</D:href></D:owner>\
            </D:lockinfo>";
        let info = LockInfo::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(info.scope, LockScope::Exclusive);
        assert!(info.owner.as_ref().unwrap().dav_child("href").is_some());
        let xml = info.to_element().to_document().unwrap();
        assert_eq!(LockInfo::parse(xml.as_bytes(), &Limits::DEFAULT), Ok(info));
        let other_type = "<lockinfo xmlns='DAV:'><lockscope><shared/></lockscope>\
            <locktype><read/></locktype></lockinfo>";
        assert_eq!(
            LockInfo::parse(other_type.as_bytes(), &Limits::DEFAULT),
            Err(BodyError::Invalid("locktype"))
        );
        let no_scope =
            "<lockinfo xmlns='DAV:'><lockscope/><locktype><write/></locktype></lockinfo>";
        assert!(LockInfo::parse(no_scope.as_bytes(), &Limits::DEFAULT).is_err());
    }

    #[test]
    fn lock_response() {
        // RFC 4918 §9.10.7.
        let body = "<?xml version='1.0' encoding='utf-8' ?>\
            <D:prop xmlns:D='DAV:'><D:lockdiscovery><D:activelock>\
            <D:locktype><D:write/></D:locktype>\
            <D:lockscope><D:exclusive/></D:lockscope>\
            <D:depth>infinity</D:depth>\
            <D:owner><D:href>http://example.org/~ejw/contact.html</D:href></D:owner>\
            <D:timeout>Second-604800</D:timeout>\
            <D:locktoken><D:href>urn:uuid:e71d4fae-5dec-22d6-fea5-00a0c91e6be4</D:href></D:locktoken>\
            <D:lockroot><D:href>http://example.com/workspace/webdav/proposal.doc</D:href></D:lockroot>\
            </D:activelock></D:lockdiscovery></D:prop>";
        let discovery =
            LockDiscovery::parse_lock_response(body.as_bytes(), &Limits::DEFAULT).unwrap();
        let lock = &discovery.0[0];
        assert_eq!(lock.depth, Depth::Infinity);
        assert_eq!(lock.timeout, Some(Timeout::Seconds(604_800)));
        assert_eq!(
            lock.token.as_deref(),
            Some("urn:uuid:e71d4fae-5dec-22d6-fea5-00a0c91e6be4")
        );
        assert_eq!(
            lock.root.as_deref(),
            Some("http://example.com/workspace/webdav/proposal.doc")
        );
        let xml = discovery.to_lock_response().to_document().unwrap();
        assert_eq!(
            LockDiscovery::parse_lock_response(xml.as_bytes(), &Limits::DEFAULT),
            Ok(discovery)
        );
    }

    #[test]
    fn supportedlock() {
        let all = SupportedLock::all();
        let element = all.to_element();
        assert_eq!(SupportedLock::from_element(&element), Ok(all));
        let mixed = crate::webdav::xml::parse(
            b"<supportedlock xmlns='DAV:'><lockentry><lockscope><shared/></lockscope>\
              <locktype><x:other xmlns:x='urn:x'/></locktype></lockentry></supportedlock>",
            &Limits::DEFAULT,
        )
        .unwrap();
        assert_eq!(
            SupportedLock::from_element(&mixed),
            Ok(SupportedLock(Vec::new()))
        );
    }
}
