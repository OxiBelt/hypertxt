//! Expanded names and namespace names.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::sync::Arc;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::Deref;

use super::DAV_NAMESPACE;

/// A namespace name (a URI reference). Cloning it is cheap: the names of
/// a parsed document share one string per namespace name, so a long
/// namespace name costs its length once, however many names use it, and
/// comparing two names that share it does not read it.
#[derive(Clone)]
pub struct Namespace(Repr);

#[derive(Clone)]
enum Repr {
    Static(&'static str),
    Shared(Arc<str>),
}

impl Namespace {
    /// The `DAV:` namespace.
    pub const DAV: Self = Self::from_static(DAV_NAMESPACE);

    /// A namespace name from a static string, for constants.
    pub const fn from_static(name: &'static str) -> Self {
        Self(Repr::Static(name))
    }

    /// The namespace name.
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Repr::Static(name) => name,
            Repr::Shared(name) => name,
        }
    }
}

impl Deref for Namespace {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for Namespace {
    fn from(name: &str) -> Self {
        Self(Repr::Shared(Arc::from(name)))
    }
}

impl From<String> for Namespace {
    fn from(name: String) -> Self {
        Self(Repr::Shared(Arc::from(name)))
    }
}

impl Namespace {
    /// Whether both are the same string, which makes comparing them cheap
    /// however long they are.
    fn same(&self, other: &Self) -> bool {
        let (a, b) = (self.as_str(), other.as_str());
        a.as_ptr() == b.as_ptr() && a.len() == b.len()
    }
}

impl PartialEq for Namespace {
    fn eq(&self, other: &Self) -> bool {
        self.same(other) || self.as_str() == other.as_str()
    }
}

impl Eq for Namespace {}

impl PartialEq<str> for Namespace {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialOrd for Namespace {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Namespace {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.same(other) {
            return Ordering::Equal;
        }
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for Namespace {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Debug for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An expanded name: a namespace name, if any, and a local name.
///
/// The fields are public so that names can be matched and built freely;
/// writing checks them ([`InvalidName`](super::InvalidName)): the local
/// name must be an XML `NCName`, and the namespace name must not be empty
/// or the one of namespace declarations.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    /// The namespace name; `None` for no namespace.
    pub namespace: Option<Namespace>,
    /// The local name.
    pub local: Cow<'static, str>,
}

impl Name {
    /// A name in `namespace`.
    pub fn new(namespace: impl Into<Namespace>, local: impl Into<Cow<'static, str>>) -> Self {
        Self {
            namespace: Some(namespace.into()),
            local: local.into(),
        }
    }

    /// A name in no namespace.
    pub fn local(local: impl Into<Cow<'static, str>>) -> Self {
        Self {
            namespace: None,
            local: local.into(),
        }
    }

    /// A name in the `DAV:` namespace, for constants.
    pub const fn dav(local: &'static str) -> Self {
        Self {
            namespace: Some(Namespace::DAV),
            local: Cow::Borrowed(local),
        }
    }

    /// Whether the name is `local` in the `DAV:` namespace.
    pub fn is_dav(&self, local: &str) -> bool {
        self.namespace.as_deref() == Some(DAV_NAMESPACE) && self.local == local
    }
}

impl fmt::Display for Name {
    /// Writes the name in Clark notation, `{namespace}local`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.namespace {
            Some(namespace) => write!(f, "{{{namespace}}}{}", self.local),
            None => f.write_str(&self.local),
        }
    }
}
