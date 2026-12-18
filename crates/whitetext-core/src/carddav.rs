//! vCard extensions to WebDAV, CardDAV (RFC 6352), without I/O.
//!
//! This module (feature `carddav`, which enables `webdav` and `vcard`)
//! holds the protocol elements that a CardDAV client and server share:
//!
//! - the names of the `CARDDAV:` namespace ([`CARDDAV_NAMESPACE`],
//!   [`name`]): the [`ADDRESSBOOK`] resource type and the reports
//!   ([`ADDRESSBOOK_QUERY`], [`ADDRESSBOOK_MULTIGET`]);
//! - the properties of address book collections and principals
//!   ([`property`]), with typed values where they are structured
//!   ([`SupportedAddressData`], [`SupportedCollationSet`], the home set,
//!   the principal address, the size limit);
//! - the preconditions and postconditions ([`condition`]), with
//!   [`SupportedFilter`] for the filters a server does not support;
//! - the request bodies [`AddressbookQuery`] and [`AddressbookMultiget`],
//!   and the address data that a request asks for in
//!   `CARDDAV:address-data` ([`AddressDataRequest`]), which also shapes a
//!   vCard into the answer;
//! - the query [`Filter`]s with their [`TextMatch`]es and [`Collation`]s,
//!   and their evaluation against a vCard ([`Filter::matches`], or
//!   [`PreparedFilter`] for many vCards);
//! - the address data of a response ([`AddressData`]);
//! - the checks of an address object resource that a server stores
//!   ([`validate_object`], RFC 6352 §5.1 and §6.3.2.1).
//!
//! Body parsers ignore the elements that CardDAV and WebDAV do not define
//! (RFC 6352 §2, RFC 4918 §17) and refuse malformed bodies with
//! [`BodyError`](crate::webdav::BodyError), which a server answers with 400
//! (Bad Request). A filter that is well-formed XML but not a valid filter
//! is a separate error, [`InvalidFilter`]; RFC 6352 has no counterpart of
//! the `valid-filter` precondition of CalDAV, so [`QueryError::status`]
//! gives 400 for it too, except for a filter over this module's size
//! bound, which is the [`SUPPORTED_FILTER`](condition::SUPPORTED_FILTER)
//! precondition with 403 (Forbidden).
//!
//! Address book collections are created with the extended `MKCOL` of RFC
//! 5689 (RFC 6352 §6.3.1), whose body is not here: it sets
//! `DAV:resourcetype` to `DAV:collection` and [`ADDRESSBOOK`]. Converting
//! address data between vCard versions is not here either: a server that
//! cannot convert reports the
//! [`SUPPORTED_ADDRESS_DATA_CONVERSION`](condition::SUPPORTED_ADDRESS_DATA_CONVERSION)
//! condition. The reports are sent with the `REPORT` method (RFC 3253
//! §3.6).

pub mod condition;
mod data;
mod evaluate;
mod filter;
mod matching;
mod object;
pub mod property;
mod request;
mod xml;

use alloc::borrow::Cow;

use crate::webdav::xml::{Name, Namespace};

pub use condition::SupportedFilter;
pub use data::{AddressDataRequest, PropRequest};
pub use evaluate::PreparedFilter;
pub use filter::{
    Filter, InvalidFilter, ParamCondition, ParamFilter, PropCondition, PropFilter, Test,
};
pub use matching::{Collation, MatchType, TextMatch};
pub use object::{ObjectInfo, validate_object};
pub use property::{AddressData, AddressDataType, SupportedAddressData, SupportedCollationSet};
pub use request::{AddressbookMultiget, AddressbookQuery, QueryError};

/// The namespace of the CardDAV elements (RFC 6352 §2, §14.1).
pub const CARDDAV_NAMESPACE: &str = "urn:ietf:params:xml:ns:carddav";

/// The name `local` in the [`CARDDAV_NAMESPACE`], for constants.
pub const fn name(local: &'static str) -> Name {
    Name {
        namespace: Some(Namespace::from_static(CARDDAV_NAMESPACE)),
        local: Cow::Borrowed(local),
    }
}

/// Whether `name` is `local` in the [`CARDDAV_NAMESPACE`].
pub fn is_carddav(name: &Name, local: &str) -> bool {
    name.namespace.as_deref() == Some(CARDDAV_NAMESPACE) && name.local == local
}

/// `CARDDAV:addressbook`, the element that the `DAV:resourcetype` of an
/// address book collection holds besides `DAV:collection` (RFC 6352
/// §5.2, §10.1).
pub const ADDRESSBOOK: Name = name("addressbook");

/// The `CARDDAV:addressbook-query` report, the root element of its
/// request body (RFC 6352 §8.6, §10.3), as listed in
/// `DAV:supported-report-set`.
pub const ADDRESSBOOK_QUERY: Name = name("addressbook-query");

/// The `CARDDAV:addressbook-multiget` report, the root element of its
/// request body (RFC 6352 §8.7, §10.7).
pub const ADDRESSBOOK_MULTIGET: Name = name("addressbook-multiget");

/// The `DAV` response header value of a CardDAV server (RFC 6352 §6.1):
/// a server lists it in the `DAV` field of `OPTIONS` responses on the
/// resources that support CardDAV.
pub const DAV_COMPLIANCE_CLASS: &str = "addressbook";

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;
