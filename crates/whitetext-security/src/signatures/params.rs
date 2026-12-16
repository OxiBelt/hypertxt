//! Signature parameters (RFC 9421 §2.3) and signature requests (§5.1).

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::sf::{BareItem, InnerList, Key, Parameters};

use super::component::ComponentId;
use super::{Algorithm, Error};

/// The parameters of a signature: the covered components, in order, and
/// the metadata parameters, in order (RFC 9421 §2.3).
///
/// The builders append `created`, `expires`, `nonce`, `alg`, `keyid` and
/// `tag` in the order they are called; setting one again replaces its
/// value in place. Parsed parameters keep their order, and parameters of
/// other registrations are kept as they are, since the signature base
/// covers them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureParams {
    components: Vec<ComponentId>,
    params: Parameters,
}

/// Adds the parameter `name`, one of the registered names, which are valid
/// Keys (a test checks every one).
fn insert(params: &mut Parameters, name: &'static str, value: BareItem) {
    if let Ok(key) = Key::new(name) {
        params.insert(key, value);
    }
}

/// The covered components of an Inner List of Strings (RFC 9421 §2.3),
/// at most `max` of them.
fn components(list: &InnerList, max: usize) -> Result<Vec<ComponentId>, Error> {
    if list.items.len() > max {
        return Err(Error::TooManyComponents);
    }
    list.items.iter().map(ComponentId::from_item).collect()
}

fn string<'a>(params: &'a Parameters, name: &str) -> Option<&'a str> {
    params.get(name).and_then(BareItem::as_string)
}

impl SignatureParams {
    /// Parameters covering `components`, in order, without metadata.
    pub fn new(components: impl IntoIterator<Item = ComponentId>) -> Self {
        Self {
            components: components.into_iter().collect(),
            params: Parameters::new(),
        }
    }

    /// Sets `created`, the creation time in seconds since the Unix epoch.
    pub fn with_created(mut self, time: i64) -> Self {
        insert(&mut self.params, "created", BareItem::Integer(time));
        self
    }

    /// Sets `expires`, the expiration time in seconds since the Unix
    /// epoch.
    pub fn with_expires(mut self, time: i64) -> Self {
        insert(&mut self.params, "expires", BareItem::Integer(time));
        self
    }

    /// Sets `nonce`, a value unique to the signature.
    pub fn with_nonce(mut self, nonce: &str) -> Self {
        insert(&mut self.params, "nonce", BareItem::String(nonce.into()));
        self
    }

    /// Sets `alg`, the algorithm.
    pub fn with_alg(mut self, alg: Algorithm) -> Self {
        insert(&mut self.params, "alg", BareItem::String(alg.name().into()));
        self
    }

    /// Sets `keyid`, the key's identifier.
    pub fn with_keyid(mut self, keyid: &str) -> Self {
        insert(&mut self.params, "keyid", BareItem::String(keyid.into()));
        self
    }

    /// Sets `tag`, the application's tag.
    pub fn with_tag(mut self, tag: &str) -> Self {
        insert(&mut self.params, "tag", BareItem::String(tag.into()));
        self
    }

    /// The covered components, in order.
    pub fn components(&self) -> &[ComponentId] {
        &self.components
    }

    /// Every metadata parameter, in order.
    pub fn params(&self) -> &Parameters {
        &self.params
    }

    /// `created`.
    pub fn created(&self) -> Option<i64> {
        self.params.get("created").and_then(BareItem::as_integer)
    }

    /// `expires`.
    pub fn expires(&self) -> Option<i64> {
        self.params.get("expires").and_then(BareItem::as_integer)
    }

    /// `nonce`.
    pub fn nonce(&self) -> Option<&str> {
        string(&self.params, "nonce")
    }

    /// `alg`, as given: it may name an unregistered algorithm.
    pub fn alg(&self) -> Option<&str> {
        string(&self.params, "alg")
    }

    /// The algorithm `alg` names; fails with [`Error::UnknownAlgorithm`]
    /// for an unregistered one.
    pub fn algorithm(&self) -> Result<Option<Algorithm>, Error> {
        self.alg()
            .map(|name| {
                Algorithm::from_name(name).ok_or_else(|| Error::UnknownAlgorithm(name.into()))
            })
            .transpose()
    }

    /// `keyid`.
    pub fn keyid(&self) -> Option<&str> {
        string(&self.params, "keyid")
    }

    /// `tag`.
    pub fn tag(&self) -> Option<&str> {
        string(&self.params, "tag")
    }

    /// The parameters of a `Signature-Input` member: an Inner List of
    /// component identifiers, each checked, with at most `max_components`
    /// of them. `created` and `expires` must be Integers, `nonce`, `alg`,
    /// `keyid` and `tag` Strings (RFC 9421 §2.3).
    pub fn from_inner_list(list: &InnerList, max_components: usize) -> Result<Self, Error> {
        let components = components(list, max_components)?;
        for (key, value) in list.params.iter() {
            let ok = match key.as_str() {
                "created" | "expires" => value.as_integer().is_some(),
                "nonce" | "alg" | "keyid" | "tag" => value.as_string().is_some(),
                _ => true,
            };
            if !ok {
                return Err(Error::InvalidParams("parameter of the wrong type"));
            }
        }
        Ok(Self {
            components,
            params: list.params.clone(),
        })
    }

    /// The parameters as an Inner List.
    pub fn to_inner_list(&self) -> InnerList {
        InnerList {
            items: self.components.iter().map(ComponentId::to_item).collect(),
            params: self.params.clone(),
        }
    }

    /// The value of `@signature-params` and of the `Signature-Input`
    /// member (RFC 9421 §2.3).
    pub fn serialize(&self) -> Result<String, Error> {
        Ok(self.to_inner_list().serialize()?)
    }
}

/// A signature that an `Accept-Signature` member asks for (RFC 9421
/// §5.1): the components to cover and the parameters to fulfil.
///
/// `created` and `expires` are flags here: the signer chooses their
/// values. [`SignatureRequest::fulfill`] makes the
/// [`SignatureParams`] of the requested signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureRequest {
    components: Vec<ComponentId>,
    params: Parameters,
}

impl SignatureRequest {
    /// A request for a signature covering `components`, in order.
    pub fn new(components: impl IntoIterator<Item = ComponentId>) -> Self {
        Self {
            components: components.into_iter().collect(),
            params: Parameters::new(),
        }
    }

    /// Asks for a `created` time.
    pub fn with_created(mut self) -> Self {
        insert(&mut self.params, "created", BareItem::Boolean(true));
        self
    }

    /// Asks for an `expires` time.
    pub fn with_expires(mut self) -> Self {
        insert(&mut self.params, "expires", BareItem::Boolean(true));
        self
    }

    /// Asks for `nonce`.
    pub fn with_nonce(mut self, nonce: &str) -> Self {
        insert(&mut self.params, "nonce", BareItem::String(nonce.into()));
        self
    }

    /// Asks for the algorithm `alg`.
    pub fn with_alg(mut self, alg: Algorithm) -> Self {
        insert(&mut self.params, "alg", BareItem::String(alg.name().into()));
        self
    }

    /// Asks for the key `keyid`.
    pub fn with_keyid(mut self, keyid: &str) -> Self {
        insert(&mut self.params, "keyid", BareItem::String(keyid.into()));
        self
    }

    /// Asks for `tag`.
    pub fn with_tag(mut self, tag: &str) -> Self {
        insert(&mut self.params, "tag", BareItem::String(tag.into()));
        self
    }

    /// The components to cover, in order.
    pub fn components(&self) -> &[ComponentId] {
        &self.components
    }

    /// Every requested parameter, in order.
    pub fn params(&self) -> &Parameters {
        &self.params
    }

    /// Whether a `created` time is requested.
    pub fn wants_created(&self) -> bool {
        self.params.contains_key("created")
    }

    /// Whether an `expires` time is requested.
    pub fn wants_expires(&self) -> bool {
        self.params.contains_key("expires")
    }

    /// The requested `nonce`.
    pub fn nonce(&self) -> Option<&str> {
        string(&self.params, "nonce")
    }

    /// The requested `alg`, as given.
    pub fn alg(&self) -> Option<&str> {
        string(&self.params, "alg")
    }

    /// The requested `keyid`.
    pub fn keyid(&self) -> Option<&str> {
        string(&self.params, "keyid")
    }

    /// The requested `tag`.
    pub fn tag(&self) -> Option<&str> {
        string(&self.params, "tag")
    }

    /// The request of an `Accept-Signature` member. `created` and
    /// `expires` must be flags without a value, `nonce`, `alg`, `keyid`
    /// and `tag` Strings.
    pub fn from_inner_list(list: &InnerList, max_components: usize) -> Result<Self, Error> {
        let components = components(list, max_components)?;
        for (key, value) in list.params.iter() {
            let ok = match key.as_str() {
                "created" | "expires" => *value == BareItem::Boolean(true),
                "nonce" | "alg" | "keyid" | "tag" => value.as_string().is_some(),
                _ => true,
            };
            if !ok {
                return Err(Error::InvalidParams("parameter of the wrong type"));
            }
        }
        Ok(Self {
            components,
            params: list.params.clone(),
        })
    }

    /// The request as an Inner List.
    pub fn to_inner_list(&self) -> InnerList {
        InnerList {
            items: self.components.iter().map(ComponentId::to_item).collect(),
            params: self.params.clone(),
        }
    }

    /// The parameters of the requested signature (RFC 9421 §5.2): the
    /// same components and parameters in the same order, with `created`
    /// and `expires` set to the given times. A requested time that is not
    /// given fails with [`Error::InvalidParams`]; a time given but not
    /// requested is appended. Other parameters are copied: the signer
    /// checks that it can fulfil `alg` and `keyid`.
    pub fn fulfill(
        &self,
        created: Option<i64>,
        expires: Option<i64>,
    ) -> Result<SignatureParams, Error> {
        let mut params = Parameters::new();
        for (key, value) in self.params.iter() {
            let value = match key.as_str() {
                "created" => BareItem::Integer(
                    created.ok_or(Error::InvalidParams("created requested but not given"))?,
                ),
                "expires" => BareItem::Integer(
                    expires.ok_or(Error::InvalidParams("expires requested but not given"))?,
                ),
                _ => value.clone(),
            };
            params.insert(key.clone(), value);
        }
        let mut out = SignatureParams {
            components: self.components.clone(),
            params,
        };
        if let Some(time) = created.filter(|_| !self.wants_created()) {
            out = out.with_created(time);
        }
        if let Some(time) = expires.filter(|_| !self.wants_expires()) {
            out = out.with_expires(time);
        }
        Ok(out)
    }
}
