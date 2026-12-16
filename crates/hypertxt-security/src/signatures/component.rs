//! Component identifiers (RFC 9421 §2): a field name or a derived
//! component name, with parameters.

use alloc::string::String;
use core::fmt;

use whitetext_core::header::HeaderName;
use whitetext_core::sf::{BareItem, Item, Key, Parameters};

use super::Error;

/// A derived component (RFC 9421 §2.2), from the "HTTP Signature Derived
/// Component Names" registry. `@signature-params` is not one: it is never
/// covered, and always ends the signature base.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Derived {
    /// `@method`: the request method (§2.2.1).
    Method,
    /// `@target-uri`: the target URI (§2.2.2).
    TargetUri,
    /// `@authority`: the normalized authority (§2.2.3).
    Authority,
    /// `@scheme`: the scheme, in lowercase (§2.2.4).
    Scheme,
    /// `@request-target`: the request target (§2.2.5).
    RequestTarget,
    /// `@path`: the absolute path (§2.2.6).
    Path,
    /// `@query`: the query with its `?` (§2.2.7).
    Query,
    /// `@query-param`: one named query parameter (§2.2.8), with the
    /// `name` parameter.
    QueryParam,
    /// `@status`: the status code of a response (§2.2.9).
    Status,
}

impl Derived {
    /// Every derived component, in registry order.
    pub const ALL: [Self; 9] = [
        Self::Method,
        Self::Authority,
        Self::Scheme,
        Self::TargetUri,
        Self::RequestTarget,
        Self::Path,
        Self::Query,
        Self::QueryParam,
        Self::Status,
    ];

    /// The component name, with its `@`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Method => "@method",
            Self::TargetUri => "@target-uri",
            Self::Authority => "@authority",
            Self::Scheme => "@scheme",
            Self::RequestTarget => "@request-target",
            Self::Path => "@path",
            Self::Query => "@query",
            Self::QueryParam => "@query-param",
            Self::Status => "@status",
        }
    }

    /// The derived component of a name, case-sensitively.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.name() == name)
    }

    /// Whether the component is derived from a request; `@status` is
    /// derived from a response.
    pub const fn targets_request(self) -> bool {
        !matches!(self, Self::Status)
    }
}

/// The name of the signature parameters component, which ends every
/// signature base and is never covered (RFC 9421 §2.3).
pub(super) const SIGNATURE_PARAMS: &str = "@signature-params";

/// A component identifier (RFC 9421 §2): a component name and its
/// parameters, in order.
///
/// Two identifiers are equal when their names are equal and their
/// parameters are the same set, in any order (RFC 9421 §2); the order is
/// kept for serialization. The builders do not check the identifier:
/// [`signature_base`](super::signature_base) does, for the signer and the
/// verifier alike, and so does parsing.
#[derive(Clone, Debug, Eq)]
pub struct ComponentId {
    name: String,
    params: Parameters,
}

/// A checked identifier, as the base creation uses it.
#[derive(Clone, Copy, Debug)]
pub(super) enum Resolved<'a> {
    /// An HTTP field.
    Field {
        /// The lowercase field name.
        name: &'a str,
        /// `sf`.
        sf: bool,
        /// `key`.
        key: Option<&'a str>,
        /// `bs`.
        bs: bool,
        /// `tr`.
        tr: bool,
        /// `req`.
        req: bool,
    },
    /// A derived component.
    Derived {
        /// The component.
        component: Derived,
        /// The `name` of `@query-param`.
        query_name: Option<&'a str>,
        /// `req`.
        req: bool,
    },
}

impl ComponentId {
    /// The identifier of the field `name`, which is lowercased (RFC 9421
    /// §2.1). The name is checked when the identifier is used.
    pub fn field(name: &str) -> Self {
        Self {
            name: name.to_ascii_lowercase(),
            params: Parameters::new(),
        }
    }

    /// The identifier of the field `name`.
    pub fn header(name: &HeaderName) -> Self {
        Self {
            name: name.as_str().into(),
            params: Parameters::new(),
        }
    }

    /// The identifier of a derived component. `@query-param` needs a
    /// name: see [`ComponentId::query_param`].
    pub fn derived(component: Derived) -> Self {
        Self {
            name: component.name().into(),
            params: Parameters::new(),
        }
    }

    /// The identifier of the query parameter `name` (RFC 9421 §2.2.8),
    /// given in its encoded form: percent-encoded as the component value
    /// is.
    pub fn query_param(name: &str) -> Self {
        Self::derived(Derived::QueryParam).with_string("name", name)
    }

    /// Adds a parameter; `name` is one of the registered names, which are
    /// valid Keys (a test checks every one).
    fn with_param(mut self, name: &'static str, value: BareItem) -> Self {
        if let Ok(key) = Key::new(name) {
            self.params.insert(key, value);
        }
        self
    }

    fn with_flag(self, name: &'static str) -> Self {
        self.with_param(name, BareItem::Boolean(true))
    }

    fn with_string(self, name: &'static str, value: &str) -> Self {
        self.with_param(name, BareItem::String(value.into()))
    }

    /// Adds `sf`: the Structured Field, strictly re-serialized (§2.1.1).
    pub fn with_sf(self) -> Self {
        self.with_flag("sf")
    }

    /// Adds `key`: one member of a Dictionary field (§2.1.2).
    pub fn with_key(self, member: &str) -> Self {
        self.with_string("key", member)
    }

    /// Adds `bs`: each field line wrapped as a Byte Sequence (§2.1.3).
    pub fn with_bs(self) -> Self {
        self.with_flag("bs")
    }

    /// Adds `tr`: the field from the trailers (§2.1.4).
    pub fn with_tr(self) -> Self {
        self.with_flag("tr")
    }

    /// Adds `req`: the component of the request a response answers
    /// (§2.4).
    pub fn with_req(self) -> Self {
        self.with_flag("req")
    }

    /// The component name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The parameters, in order.
    pub fn params(&self) -> &Parameters {
        &self.params
    }

    /// The derived component, if the name is one.
    pub fn derived_component(&self) -> Option<Derived> {
        Derived::from_name(&self.name)
    }

    /// The identifier of an Item of a covered components list: a String
    /// with parameters. The identifier is checked as
    /// [`signature_base`](super::signature_base) checks it.
    pub fn from_item(item: &Item) -> Result<Self, Error> {
        let BareItem::String(name) = &item.bare_item else {
            return Err(Error::InvalidParams("covered component is not a String"));
        };
        let id = Self {
            name: name.clone(),
            params: item.params.clone(),
        };
        id.resolve()?;
        Ok(id)
    }

    /// The identifier as an Item: the name as a String, with the
    /// parameters.
    pub fn to_item(&self) -> Item {
        Item {
            bare_item: BareItem::String(self.name.clone()),
            params: self.params.clone(),
        }
    }

    /// The identifier serialized (`"name";param`), as it starts its line
    /// of the signature base.
    pub fn serialize(&self) -> Result<String, Error> {
        Ok(self.to_item().serialize()?)
    }

    /// The identifier as error messages show it.
    pub(super) fn describe(&self) -> String {
        self.serialize().unwrap_or_else(|_| self.name.clone())
    }

    fn invalid(&self, reason: &'static str) -> Error {
        Error::InvalidComponent {
            component: self.describe(),
            reason,
        }
    }

    /// Checks the name and parameters (RFC 9421 §2.1, §2.2, §2.5 step
    /// 2.5): a known derived component or a lowercase field name, known
    /// parameters of the right type that apply to it, and no incompatible
    /// ones.
    pub(super) fn resolve(&self) -> Result<Resolved<'_>, Error> {
        let mut sf = false;
        let mut bs = false;
        let mut tr = false;
        let mut req = false;
        let mut key = None;
        let mut name = None;
        for (k, v) in self.params.iter() {
            let flag = |set: &mut bool| match v {
                BareItem::Boolean(true) => {
                    *set = true;
                    Ok(())
                }
                _ => Err(self.invalid("flag parameter with a value")),
            };
            match k.as_str() {
                "sf" => flag(&mut sf)?,
                "bs" => flag(&mut bs)?,
                "tr" => flag(&mut tr)?,
                "req" => flag(&mut req)?,
                "key" => {
                    key = Some(
                        v.as_string()
                            .ok_or_else(|| self.invalid("key is not a String"))?,
                    );
                }
                "name" => {
                    name = Some(
                        v.as_string()
                            .ok_or_else(|| self.invalid("name is not a String"))?,
                    );
                }
                _ => return Err(self.invalid("unknown parameter")),
            }
        }
        if self.name.starts_with('@') {
            if self.name == SIGNATURE_PARAMS {
                return Err(self.invalid("@signature-params cannot be covered"));
            }
            let component = self
                .derived_component()
                .ok_or_else(|| self.invalid("unknown derived component"))?;
            if sf || bs || tr || key.is_some() {
                return Err(self.invalid("field parameter on a derived component"));
            }
            match (component, name) {
                (Derived::QueryParam, None) => {
                    return Err(self.invalid("@query-param without a name"));
                }
                (Derived::QueryParam, Some(_)) => {}
                (_, Some(_)) => return Err(self.invalid("name on another derived component")),
                (_, None) => {}
            }
            if req && !component.targets_request() {
                return Err(self.invalid("req on a response component"));
            }
            return Ok(Resolved::Derived {
                component,
                query_name: name,
                req,
            });
        }
        if HeaderName::from_lowercase(self.name.as_bytes()).is_err() {
            return Err(self.invalid("not a lowercase field name"));
        }
        if name.is_some() {
            return Err(self.invalid("name on a field"));
        }
        if bs && (sf || key.is_some()) {
            return Err(self.invalid("bs with sf or key"));
        }
        Ok(Resolved::Field {
            name: &self.name,
            sf,
            key,
            bs,
            tr,
            req,
        })
    }
}

impl PartialEq for ComponentId {
    /// Equal names and the same parameters in any order (RFC 9421 §2).
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.params.len() == other.params.len()
            && self
                .params
                .iter()
                .all(|(k, v)| other.params.get(k.as_str()) == Some(v))
    }
}

impl From<Derived> for ComponentId {
    fn from(component: Derived) -> Self {
        Self::derived(component)
    }
}

impl fmt::Display for ComponentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}
