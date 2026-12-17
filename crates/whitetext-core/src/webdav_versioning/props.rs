//! Property values of the basic versioning packages (RFC 3253 §3–§9).

use alloc::string::String;
use alloc::vec::Vec;

use crate::method::Method;
use crate::webdav::body::{BodyError, expect, hrefs, single};
use crate::webdav::xml::{Element, Name, Node};

/// `DAV:auto-version` (RFC 3253 §3.2.2): how a modification of a
/// checked-in version-controlled resource checks it out and in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AutoVersion {
    /// `DAV:checkout-checkin`: check out before, check in after.
    CheckoutCheckin,
    /// `DAV:checkout-unlocked-checkin`: check out before, and check in
    /// after unless the resource is write-locked.
    CheckoutUnlockedCheckin,
    /// `DAV:checkout`: check out before.
    Checkout,
    /// `DAV:locked-checkout`: check out before when the resource is
    /// write-locked.
    LockedCheckout,
}

/// What a modification of a checked-in version-controlled resource does
/// around the request ([`AutoVersion::plan`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AutoPlan {
    /// Check the resource out first; without it the modification fails
    /// with `DAV:cannot-modify-version-controlled-content`.
    pub checkout: bool,
    /// Check it in afterwards. When it is checked out but not in while
    /// write-locked, the checkout belongs to the lock: removing the lock
    /// checks it in (§3.2.2, §3.16).
    pub checkin: bool,
}

const AUTO_VERSIONS: [(AutoVersion, &str); 4] = [
    (AutoVersion::CheckoutCheckin, "checkout-checkin"),
    (
        AutoVersion::CheckoutUnlockedCheckin,
        "checkout-unlocked-checkin",
    ),
    (AutoVersion::Checkout, "checkout"),
    (AutoVersion::LockedCheckout, "locked-checkout"),
];

impl AutoVersion {
    /// What a modification does, for a resource that is `locked` with a
    /// write lock or not. `auto` is the property value: `None` (empty or
    /// absent) means no automatic versioning.
    pub fn plan(auto: Option<Self>, locked: bool) -> AutoPlan {
        let (checkout, checkin) = match auto {
            None => (false, false),
            Some(Self::CheckoutCheckin) => (true, true),
            Some(Self::CheckoutUnlockedCheckin) => (true, !locked),
            Some(Self::Checkout) => (true, false),
            Some(Self::LockedCheckout) => (locked, false),
        };
        AutoPlan { checkout, checkin }
    }

    /// Reads a `DAV:auto-version` element: `None` when it is empty.
    /// Elements of other namespaces are ignored.
    pub fn from_element(element: &Element) -> Result<Option<Self>, BodyError> {
        expect(element, "auto-version")?;
        let mut found = None;
        for child in element.elements() {
            let Some(&(value, _)) = AUTO_VERSIONS
                .iter()
                .find(|(_, local)| child.name.is_dav(local))
            else {
                if child.name.namespace.as_deref() == Some(crate::webdav::xml::DAV_NAMESPACE) {
                    return Err(BodyError::Invalid("auto-version"));
                }
                continue;
            };
            if found.replace(value).is_some() {
                return Err(BodyError::Invalid("auto-version"));
            }
        }
        Ok(found)
    }

    /// The `DAV:auto-version` element for `auto`.
    pub fn to_element(auto: Option<Self>) -> Element {
        let element = Element::new(super::AUTO_VERSION);
        match auto {
            Some(value) => {
                let local = AUTO_VERSIONS
                    .iter()
                    .find(|(v, _)| *v == value)
                    .map_or("checkout", |(_, local)| local);
                element.with_child(Element::new(Name::dav(local)))
            }
            None => element,
        }
    }
}

/// `DAV:checkout-fork` and `DAV:checkin-fork` (RFC 3253 §4.1): whether a
/// version may get more than one successor or checkout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Fork {
    /// Neither element: forks are allowed.
    #[default]
    Ok,
    /// `DAV:discouraged`: only with `DAV:fork-ok`.
    Discouraged,
    /// `DAV:forbidden`.
    Forbidden,
}

impl Fork {
    /// Reads a `DAV:checkout-fork` or `DAV:checkin-fork` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        if element.name != super::CHECKOUT_FORK && element.name != super::CHECKIN_FORK {
            return Err(BodyError::Invalid("checkout-fork"));
        }
        // At most one of each, and not both (§4.1.1).
        let discouraged = single(element, "discouraged")?.is_some();
        let forbidden = single(element, "forbidden")?.is_some();
        match (discouraged, forbidden) {
            (false, false) => Ok(Self::Ok),
            (true, false) => Ok(Self::Discouraged),
            (false, true) => Ok(Self::Forbidden),
            (true, true) => Err(BodyError::Invalid("checkout-fork")),
        }
    }

    /// The property element `name` (`DAV:checkout-fork` or
    /// `DAV:checkin-fork`) for this value.
    pub fn to_element(self, name: Name) -> Element {
        let element = Element::new(name);
        match self {
            Self::Ok => element,
            Self::Discouraged => element.with_child(Element::new(Name::dav("discouraged"))),
            Self::Forbidden => element.with_child(Element::new(Name::dav("forbidden"))),
        }
    }

    /// The precondition a fork violates, if any: `forbidden` always,
    /// `discouraged` without `fork_ok`.
    pub(super) fn refuses(self, fork_ok: bool) -> Option<bool> {
        match self {
            Self::Ok => None,
            Self::Discouraged if fork_ok => None,
            Self::Discouraged => Some(false),
            Self::Forbidden => Some(true),
        }
    }
}

/// `DAV:supported-method-set` (RFC 3253 §3.1.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedMethodSet(pub Vec<Method>);

impl SupportedMethodSet {
    /// Reads a `DAV:supported-method-set` element; entries whose `name`
    /// is not a method are skipped.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "supported-method-set")?;
        Ok(Self(
            element
                .elements()
                .filter(|e| e.name.is_dav("supported-method"))
                .filter_map(|e| e.attribute(&Name::local("name")))
                .filter_map(|name| Method::from_bytes(name.as_bytes()).ok())
                .collect(),
        ))
    }

    /// The `DAV:supported-method-set` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(super::SUPPORTED_METHOD_SET);
        for method in &self.0 {
            element.children.push(Node::Element(
                Element::new(Name::dav("supported-method"))
                    .with_attribute(Name::local("name"), method.as_str()),
            ));
        }
        element
    }
}

/// `DAV:supported-live-property-set` (RFC 3253 §3.1.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedLivePropertySet(pub Vec<Name>);

impl SupportedLivePropertySet {
    /// Reads a `DAV:supported-live-property-set` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "supported-live-property-set")?;
        Ok(Self(
            element
                .elements()
                .filter(|e| e.name.is_dav("supported-live-property"))
                .filter_map(|e| e.dav_child("prop"))
                .filter_map(|prop| prop.elements().next())
                .map(|property| property.name.clone())
                .collect(),
        ))
    }

    /// The `DAV:supported-live-property-set` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(super::SUPPORTED_LIVE_PROPERTY_SET);
        for name in &self.0 {
            element.children.push(Node::Element(
                Element::new(Name::dav("supported-live-property")).with_child(
                    Element::new(Name::dav("prop")).with_child(Element::new(name.clone())),
                ),
            ));
        }
        element
    }
}

/// A property holding one `DAV:href`, such as `DAV:checked-in`,
/// `DAV:checked-out`, `DAV:version-history`, `DAV:root-version` or
/// `DAV:auto-update`.
pub fn href_property(name: Name, uri: &str) -> Element {
    Element::new(name).with_child(crate::webdav::body::href(uri))
}

/// A property holding `DAV:href`s, such as `DAV:predecessor-set`,
/// `DAV:successor-set`, `DAV:checkout-set` or `DAV:version-set`.
pub fn href_set_property(name: Name, uris: &[&str]) -> Element {
    let mut element = Element::new(name);
    for uri in uris {
        element
            .children
            .push(Node::Element(crate::webdav::body::href(*uri)));
    }
    element
}

/// The `DAV:href`s of a property such as `DAV:checked-in` or
/// `DAV:predecessor-set`.
pub fn parse_href_property(element: &Element) -> Vec<String> {
    hrefs(element)
}
