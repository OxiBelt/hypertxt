//! `carddav`: the vCard data format (RFC 6350, RFC 2426) and the
//! request bodies and filters of CardDAV (RFC 6352).
//!
//! Two XML limits bytes and a vCard limits byte come first, then an XML
//! document (with a 16-bit length) and a vCard stream. vCards that parse
//! are written as text that parses to the same vCards; the first is
//! checked as a server stores it. The document is read as an
//! `addressbook-query` and an `addressbook-multiget`: what reads writes
//! back, as an element and as a document, to an equal value. A query's
//! filter matches each vCard as its prepared form does, as its property
//! filters combined by its test do, and whatever the order of the
//! vCard's properties. Its address data request shapes each vCard into
//! one that keeps its `VERSION`, holds only properties of the vCard in
//! their order, and shapes to itself; the address data written for it
//! reads back as the shaped vCard.

use whitetext_core::carddav::{
    AddressDataRequest, AddressbookMultiget, AddressbookQuery, Filter, SupportedAddressData, Test,
    validate_object,
};
use whitetext_core::vcard::{Limits, VCard};
use whitetext_core::webdav::xml::{self, Element, Limits as XmlLimits};

use crate::input::Input;

/// The most vCards of a stream looked at.
const MAX_CARDS: usize = 4;

/// The `carddav` fuzz target.
pub fn carddav(data: &[u8]) {
    let mut input = Input::new(data);
    let xml_limits = crate::webdav_xml::limits(input.byte(), input.byte());
    let limits = limits(input.byte());
    let document = input.field();
    let stream = input.rest();
    let query = xml::parse(document, &xml_limits)
        .ok()
        .and_then(|tree| bodies(&tree));
    let Ok(cards) = VCard::parse_all(stream, &limits) else {
        return;
    };
    let mut text = String::new();
    for card in &cards {
        card.write(&mut text).expect("a parsed vCard is written");
    }
    let again = VCard::parse_all(text.as_bytes(), &limits).expect("written vCards parse");
    assert_eq!(again, cards, "{text}");
    if cards.len() == 1 {
        let _ = validate_object(
            stream,
            "text/vcard; charset=utf-8",
            &SupportedAddressData::default(),
            None,
            &limits,
        );
    }
    let Some(query) = query else { return };
    for card in cards.iter().take(MAX_CARDS) {
        filter(&query.filter, card);
        if let Some(request) = &query.address_data {
            shape(request, card, &limits);
        }
    }
}

/// Small limits when the top bit of `selector` is set.
fn limits(selector: u8) -> Limits {
    let mut limits = Limits::DEFAULT;
    if selector & 0x80 != 0 {
        limits.max_lines = usize::from(selector & 0x1f) * 2 + 1;
        limits.max_parameters = usize::from(selector & 0x07);
        limits.max_parameter_values = usize::from(selector >> 3 & 0x03) + 1;
    }
    limits
}

/// Reads `tree` as the request bodies and checks the round trips.
fn bodies(tree: &Element) -> Option<AddressbookQuery> {
    if let Ok(multiget) = AddressbookMultiget::from_element(tree) {
        let element = multiget.to_element();
        assert_eq!(
            AddressbookMultiget::from_element(&element).as_ref(),
            Ok(&multiget)
        );
        let document = element.to_document().expect("a body is written");
        let again = AddressbookMultiget::parse(document.as_bytes(), &XmlLimits::DEFAULT);
        assert_eq!(again.as_ref(), Ok(&multiget), "{document}");
    }
    let query = AddressbookQuery::from_element(tree).ok()?;
    let element = query.to_element();
    assert_eq!(
        AddressbookQuery::from_element(&element).as_ref(),
        Ok(&query)
    );
    let document = element.to_document().expect("a body is written");
    let again = AddressbookQuery::parse(document.as_bytes(), &XmlLimits::DEFAULT);
    assert_eq!(again.as_ref(), Ok(&query), "{document}");
    Some(query)
}

/// Evaluates `filter` against `card` in several ways.
fn filter(filter: &Filter, card: &VCard) {
    let matched = filter.matches(card);
    assert_eq!(filter.prepare().matches(card), matched);
    if !filter.prop_filters.is_empty() {
        let mut each = filter.prop_filters.iter().map(|p| p.matches(card));
        let combined = match filter.test {
            Test::AnyOf => each.any(|m| m),
            Test::AllOf => each.all(|m| m),
        };
        assert_eq!(combined, matched);
    } else {
        assert!(matched);
    }
    let mut reversed = card.clone();
    reversed.properties.reverse();
    assert_eq!(filter.matches(&reversed), matched);
}

/// Shapes `card` as `request` asks.
fn shape(request: &AddressDataRequest, card: &VCard, limits: &Limits) {
    let shaped = request.shape(card);
    let mut rest = card.properties.iter();
    for property in &shaped.properties {
        let found = rest.any(|p| {
            p.group == property.group
                && p.name == property.name
                && p.parameters == property.parameters
                && (p.value == property.value || property.value.is_empty())
        });
        assert!(found, "{property:?} is not in order in {card:?}");
    }
    assert_eq!(shaped.version_value(), card.version_value());
    assert_eq!(request.shape(&shaped), shaped);
    if let Ok(data) = request.to_address_data(card) {
        let again = VCard::parse(data.text.as_bytes(), limits).ok();
        // The shaped vCard may have fewer lines than the limits allow,
        // never more.
        assert_eq!(again.as_ref(), Some(&shaped), "{}", data.text);
    }
}
