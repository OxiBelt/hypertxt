//! The checks of an address object resource that a server stores (RFC
//! 6352 §5.1, §6.3.2.1).

use alloc::string::String;

use super::condition::{MAX_RESOURCE_SIZE, SUPPORTED_ADDRESS_DATA, VALID_ADDRESS_DATA};
use super::property::{AddressDataType, SupportedAddressData};
use crate::vcard::{self, VCard};
use crate::webdav::xml::Name;

/// What [`validate_object`] found out about an address object resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    /// The vCard.
    pub vcard: VCard,
    /// Its `UID`, as written, which a server keeps unique in the
    /// collection (the [`NO_UID_CONFLICT`] precondition).
    ///
    /// [`NO_UID_CONFLICT`]: super::condition::NO_UID_CONFLICT
    pub uid: String,
    /// Its media type: the essence of the `Content-Type` and the
    /// `VERSION` of the vCard.
    pub data_type: AddressDataType,
}

/// Checks the body of a `PUT` (or the resource of a `COPY` or `MOVE`)
/// against the rules of RFC 6352 §5.1 and the preconditions of §6.3.2.1
/// before a server stores it in an address book collection.
/// `content_type` is the value of the `Content-Type` field, of which the
/// media type before any parameter counts; `supported` is the
/// collection's `CARDDAV:supported-address-data`, or its default, vCard
/// 3.0, without it; `max_size` is its `CARDDAV:max-resource-size`. The
/// error is the precondition to report with 403 (Forbidden), the first of
/// these that fails:
///
/// 1. [`MAX_RESOURCE_SIZE`]: `body` is larger than `max_size` octets.
/// 2. [`SUPPORTED_ADDRESS_DATA`]: no type of `supported` has the media
///    type.
/// 3. [`VALID_ADDRESS_DATA`]: `body` is not exactly one vCard that
///    [`VCard::parse`] reads within `limits` (with one `VERSION`).
/// 4. [`SUPPORTED_ADDRESS_DATA`]: the `VERSION` of the vCard is not 3.0
///    or 4.0, the versions this module interprets ([`vcard::Version`]),
///    or `supported` does not list the media type with it.
/// 5. [`VALID_ADDRESS_DATA`]: the vCard does not have exactly one `UID`,
///    with a value (§5.1), or has no `FN`, which vCard 3.0 and 4.0 both
///    require.
///
/// Values are not checked, nor the other properties that a version
/// requires (vCard 3.0 also asks for `N`, which the examples of RFC 2426
/// lack), nor that `VERSION` comes first in vCard 4.0. Neither are `UID`
/// conflicts with other resources, which a server reports with
/// [`no_uid_conflict`](super::condition::no_uid_conflict).
pub fn validate_object(
    body: &[u8],
    content_type: &str,
    supported: &SupportedAddressData,
    max_size: Option<u64>,
    limits: &vcard::Limits,
) -> Result<ObjectInfo, Name> {
    let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
    if max_size.is_some_and(|max| size > max) {
        return Err(MAX_RESOURCE_SIZE);
    }
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches([' ', '\t']);
    if !supported
        .types
        .iter()
        .any(|t| t.content_type.eq_ignore_ascii_case(essence))
    {
        return Err(SUPPORTED_ADDRESS_DATA);
    }
    let card = VCard::parse(body, limits).map_err(|_| VALID_ADDRESS_DATA)?;
    let version = card.version().ok_or(SUPPORTED_ADDRESS_DATA)?;
    let data_type = AddressDataType::new(essence, version.as_str());
    if !supported.supports(&data_type) {
        return Err(SUPPORTED_ADDRESS_DATA);
    }
    let uid = {
        let mut uids = card.properties_named("UID");
        match (uids.next(), uids.next()) {
            (Some(uid), None) if !uid.value.is_empty() => String::from(uid.value.as_str()),
            _ => return Err(VALID_ADDRESS_DATA),
        }
    };
    if card.property("FN").is_none() {
        return Err(VALID_ADDRESS_DATA);
    }
    Ok(ObjectInfo {
        vcard: card,
        uid,
        data_type,
    })
}
