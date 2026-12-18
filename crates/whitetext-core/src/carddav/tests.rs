use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::condition::{
    self, NO_UID_CONFLICT, SUPPORTED_ADDRESS_DATA_CONVERSION, SUPPORTED_FILTER,
};
use super::fixtures::*;
use super::property::{self, ADDRESS_DATA};
use super::*;
use crate::StatusCode;
use crate::vcard::{self, Parameter, Property, VCard};
use crate::webdav::xml::{Element, Limits, Name, XML_NAMESPACE};
use crate::webdav::{BodyError, Condition, MultiStatus, PropFind, PropStat, Response};

fn query(body: &str) -> Result<AddressbookQuery, QueryError> {
    AddressbookQuery::parse(body.as_bytes(), &Limits::DEFAULT)
}

fn card(text: &str) -> VCard {
    VCard::parse(text.as_bytes(), &vcard::Limits::DEFAULT).unwrap()
}

/// Writes `query` and reads it back.
fn round_trip(query: &AddressbookQuery) {
    let xml = query.to_element().to_document().unwrap();
    assert_eq!(
        AddressbookQuery::parse(xml.as_bytes(), &Limits::DEFAULT).as_ref(),
        Ok(query)
    );
}

fn requested(names: &[&str]) -> Option<Vec<PropRequest>> {
    Some(names.iter().map(|n| PropRequest::new(n)).collect())
}

#[test]
fn names() {
    assert_eq!(
        alloc::format!("{ADDRESSBOOK}"),
        "{urn:ietf:params:xml:ns:carddav}addressbook"
    );
    assert!(is_carddav(&ADDRESSBOOK_QUERY, "addressbook-query"));
    assert!(is_carddav(&ADDRESSBOOK_MULTIGET, "addressbook-multiget"));
    assert!(!is_carddav(&Name::dav("addressbook"), "addressbook"));
    assert_eq!(condition::MAX_RESOURCE_SIZE, property::MAX_RESOURCE_SIZE);
    assert_eq!(
        condition::SUPPORTED_ADDRESS_DATA,
        property::SUPPORTED_ADDRESS_DATA
    );
    assert_eq!(
        condition::no_uid_conflict("/ab/a.vcf"),
        Condition::with_hrefs(NO_UID_CONFLICT, vec![String::from("/ab/a.vcf")])
    );
    assert!(condition::NUMBER_OF_MATCHES_WITHIN_LIMITS.is_dav("number-of-matches-within-limits"));
}

#[test]
fn query_matching_nickname() {
    // RFC 6352 §8.6.3.
    let request = query(QUERY_8_6_3).unwrap();
    assert_eq!(
        request.properties,
        Some(PropFind::Prop(vec![Name::dav("getetag"), ADDRESS_DATA]))
    );
    let data = request.address_data.as_ref().unwrap();
    assert_eq!(data.data_type, AddressDataType::default());
    assert_eq!(
        data.props,
        requested(&["VERSION", "UID", "NICKNAME", "EMAIL", "FN"])
    );
    assert_eq!(request.filter.test, Test::AnyOf);
    let [prop] = request.filter.prop_filters.as_slice() else {
        panic!("{request:?}");
    };
    assert_eq!(prop.name, "NICKNAME");
    let PropCondition::Defined {
        text_matches,
        param_filters,
    } = &prop.condition
    else {
        panic!("{prop:?}");
    };
    assert!(param_filters.is_empty());
    assert_eq!(
        text_matches,
        &[TextMatch::new("me").with_match_type(MatchType::Equals)]
    );
    assert_eq!(request.limit, None);
    round_trip(&request);

    // The vCard of the response is found and shaped as printed.
    let found = card(V102);
    assert!(request.filter.matches(&found));
    assert!(!request.filter.matches(&card(V104)));
    let answer = data.to_address_data(&found).unwrap();
    assert_eq!(answer.data_type, AddressDataType::default());
    assert_eq!(
        answer.text,
        "BEGIN:VCARD\r\nVERSION:3.0\r\nNICKNAME:me\r\nUID:34222-232@example.com\r\n\
         FN:Cyrus Daboo\r\nEMAIL:daboo@example.com\r\nEND:VCARD\r\n"
    );
    assert_eq!(answer.to_element().attributes.len(), 0);
}

#[test]
fn query_matching_name_or_email() {
    // RFC 6352 §8.6.4.
    let request = query(QUERY_8_6_4).unwrap();
    assert_eq!(request.filter.prop_filters.len(), 2);
    assert!(request.filter.matches(&card(V102)));
    assert!(request.filter.matches(&card(V104)));
    assert!(!request.filter.matches(&card(OTHER)));
    let all = Filter {
        test: Test::AllOf,
        ..request.filter.clone()
    };
    assert!(all.matches(&card(V102)) && !all.matches(&card(V104)));
    round_trip(&request);
    round_trip(&AddressbookQuery {
        filter: all,
        ..request
    });
}

#[test]
fn query_with_limit() {
    // RFC 6352 §8.6.5.
    let request = query(QUERY_8_6_5).unwrap();
    assert_eq!(request.limit, Some(2));
    assert_eq!(request.address_data, None);
    assert_eq!(
        request.properties,
        Some(PropFind::Prop(vec![Name::dav("getetag")]))
    );
    round_trip(&request);
    let huge = QUERY_8_6_5.replace(">2<", "> 99999999999999999999999 <");
    assert_eq!(query(&huge).unwrap().limit, Some(u64::MAX));
    let zero = QUERY_8_6_5.replace(">2<", ">0<");
    assert_eq!(query(&zero).unwrap().limit, Some(0));
    // The response of the example: 507 for the request URI.
    let mut truncated = Response::status(
        vec![String::from("/home/bernard/addressbook/")],
        StatusCode::INSUFFICIENT_STORAGE,
    );
    truncated.error = vec![Condition::new(condition::NUMBER_OF_MATCHES_WITHIN_LIMITS)];
    let xml = MultiStatus {
        responses: vec![truncated],
        description: None,
    }
    .to_element()
    .unwrap()
    .to_document()
    .unwrap();
    assert!(xml.contains("number-of-matches-within-limits"), "{xml}");
}

#[test]
fn multiget_examples() {
    // RFC 6352 §8.7.1.
    let request = AddressbookMultiget::parse(MULTIGET_8_7_1.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(
        request.hrefs,
        [
            "/home/bernard/addressbook/vcf102.vcf",
            "/home/bernard/addressbook/vcf1.vcf"
        ]
    );
    let data = request.address_data.as_ref().unwrap();
    assert_eq!(data.props.as_ref().map(Vec::len), Some(5));
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(
        AddressbookMultiget::parse(xml.as_bytes(), &Limits::DEFAULT),
        Ok(request)
    );

    // RFC 6352 §8.7.2: vCard 4.0 asked for, of a vCard 3.0.
    let request = AddressbookMultiget::parse(MULTIGET_8_7_2.as_bytes(), &Limits::DEFAULT).unwrap();
    let data = request.address_data.as_ref().unwrap();
    assert_eq!(data.data_type, AddressDataType::vcard(vcard::Version::V4));
    assert_eq!(data.props, None);
    assert!(!SupportedAddressData::default().supports(&data.data_type));
    assert_eq!(
        data.to_address_data(&card(V102)),
        Err(SUPPORTED_ADDRESS_DATA_CONVERSION)
    );
    let v4 = card(&V102.replace("VERSION:3.0", "VERSION:4.0"));
    let answer = data.to_address_data(&v4).unwrap();
    assert_eq!(answer.vcard(&vcard::Limits::DEFAULT), Ok(v4));
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(
        AddressbookMultiget::parse(xml.as_bytes(), &Limits::DEFAULT),
        Ok(request)
    );

    let carddav = "xmlns:C='urn:ietf:params:xml:ns:carddav' xmlns:D='DAV:'";
    for bad in [
        alloc::format!("<C:addressbook-multiget {carddav}/>"),
        alloc::format!(
            "<C:addressbook-multiget {carddav}><D:href> </D:href></C:addressbook-multiget>"
        ),
        alloc::format!(
            "<D:addressbook-multiget {carddav}><D:href>/a</D:href></D:addressbook-multiget>"
        ),
    ] {
        assert!(
            AddressbookMultiget::parse(bad.as_bytes(), &Limits::DEFAULT).is_err(),
            "{bad}"
        );
    }
}

fn with_filter(filter: &str) -> String {
    alloc::format!(
        "<C:addressbook-query xmlns:C='urn:ietf:params:xml:ns:carddav'>\
         <C:filter>{filter}</C:filter></C:addressbook-query>"
    )
}

fn filter(inside: &str) -> Filter {
    query(&with_filter(inside)).unwrap().filter
}

#[test]
fn filter_evaluation() {
    let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Straße Ärger\r\nN:Doe;John;;;\r\n\
        item1.EMAIL;TYPE=work:john@Example.com\r\nitem1.X-ABLabel:Office\r\n\
        EMAIL;TYPE=home,pref:jd@home.example\r\nTEL;TYPE=\"cell,voice\":+1 555\r\n\
        CATEGORIES:Friends\\, close,Work\r\nUID:x\r\nEND:VCARD\r\n";
    let found = card(text);
    for (inside, expected) in [
        // Empty filters match everything.
        ("", true),
        // Existence, absence, groups.
        ("<C:prop-filter name='EMAIL'/>", true),
        ("<C:prop-filter name='ADR'/>", false),
        (
            "<C:prop-filter name='ADR'><C:is-not-defined/></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='EMAIL'><C:is-not-defined/></C:prop-filter>",
            false,
        ),
        ("<C:prop-filter name='item1.email'/>", true),
        ("<C:prop-filter name='item2.EMAIL'/>", false),
        ("<C:prop-filter name='ITEM1.X-ABLABEL'/>", true),
        // Match types and collations.
        (
            "<C:prop-filter name='FN'><C:text-match>STRASSE</C:text-match></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match>ärger</C:text-match></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match collation='i;ascii-casemap'\
             >ärger</C:text-match></C:prop-filter>",
            false,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match collation='i;ascii-casemap'\
             >STRAßE</C:text-match></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match collation='i;octet'\
             >straße</C:text-match></C:prop-filter>",
            false,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match match-type='starts-with'\
             >straße </C:text-match></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match match-type='ends-with'\
             >straße</C:text-match></C:prop-filter>",
            false,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match match-type='equals'\
             >straße ärger</C:text-match></C:prop-filter>",
            true,
        ),
        // Text is unescaped; compound values keep their separators.
        (
            "<C:prop-filter name='CATEGORIES'><C:text-match match-type='starts-with'\
             >friends, close,</C:text-match></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='N'><C:text-match match-type='equals'\
             >doe;john;;;</C:text-match></C:prop-filter>",
            true,
        ),
        // Negation.
        (
            "<C:prop-filter name='FN'><C:text-match negate-condition='yes'\
             >xyz</C:text-match></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='FN'><C:text-match negate-condition='yes'\
             >straße</C:text-match></C:prop-filter>",
            false,
        ),
        // Parameters, with list values.
        (
            "<C:prop-filter name='TEL'><C:param-filter name='type'>\
             <C:text-match match-type='equals'>VOICE</C:text-match>\
             </C:param-filter></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='TEL'><C:param-filter name='TYPE'>\
             <C:text-match match-type='equals' negate-condition='yes'>cell</C:text-match>\
             </C:param-filter></C:prop-filter>",
            false,
        ),
        (
            "<C:prop-filter name='TEL'><C:param-filter name='TYPE'>\
             <C:text-match match-type='equals'>cell,voice</C:text-match>\
             </C:param-filter></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='EMAIL'><C:param-filter name='TYPE'>\
             <C:text-match match-type='equals'>pref</C:text-match>\
             </C:param-filter></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='EMAIL'><C:param-filter name='PREF'/></C:prop-filter>",
            false,
        ),
        (
            "<C:prop-filter name='EMAIL'><C:param-filter name='PREF'>\
             <C:is-not-defined/></C:param-filter></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='EMAIL'><C:param-filter name='TYPE'>\
             <C:text-match negate-condition='yes'>work</C:text-match>\
             </C:param-filter></C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='EMAIL'><C:param-filter name='X-NONE'>\
             <C:text-match negate-condition='yes'>work</C:text-match>\
             </C:param-filter></C:prop-filter>",
            false,
        ),
        // anyof and allof inside a property filter, per occurrence.
        (
            "<C:prop-filter name='EMAIL' test='allof'>\
             <C:text-match>home</C:text-match>\
             <C:param-filter name='TYPE'><C:text-match>work</C:text-match></C:param-filter>\
             </C:prop-filter>",
            false,
        ),
        (
            "<C:prop-filter name='EMAIL' test='allof'>\
             <C:text-match>home</C:text-match>\
             <C:param-filter name='TYPE'><C:text-match>pref</C:text-match></C:param-filter>\
             </C:prop-filter>",
            true,
        ),
        (
            "<C:prop-filter name='EMAIL'>\
             <C:text-match>nowhere</C:text-match>\
             <C:param-filter name='TYPE'><C:text-match>work</C:text-match></C:param-filter>\
             </C:prop-filter>",
            true,
        ),
    ] {
        assert_eq!(filter(inside).matches(&found), expected, "{inside}");
    }
    // The filter level: anyof by default, or allof.
    let both = "<C:prop-filter name='EMAIL'/><C:prop-filter name='ADR'/>";
    assert!(filter(both).matches(&found));
    let all = query(&with_filter(both).replace("<C:filter>", "<C:filter test='allof'>"))
        .unwrap()
        .filter;
    assert!(!all.matches(&found));
    round_trip(&AddressbookQuery {
        properties: None,
        address_data: None,
        filter: all,
        limit: None,
    });
}

#[test]
fn collations() {
    assert_eq!(Collation::default(), Collation::UnicodeCasemap);
    assert_eq!(Collation::from_id("default"), Collation::UnicodeCasemap);
    assert_eq!(Collation::from_id("i;octet"), Collation::Octet);
    let other = Collation::from_id("i;basic");
    assert_eq!(alloc::format!("{other}"), "i;basic");
    // The Kelvin sign and the long s fold as their letters do.
    assert!(TextMatch::new("k").matches("\u{212a}elvin"));
    assert!(TextMatch::new("SS").matches("\u{17f}\u{17f}"));
    // RFC 5051 also decomposes; this module does not.
    assert!(!TextMatch::new("e\u{301}").matches("caf\u{e9}"));
    let mut unknown = TextMatch::new("a");
    unknown.collation = other.clone();
    assert!(!unknown.matches("a"));
    unknown.negate = true;
    assert!(!unknown.matches("b"));
    let with_other = filter(
        "<C:prop-filter name='FN'><C:text-match collation='i;basic'>a</C:text-match>\
         </C:prop-filter>",
    );
    let set = SupportedCollationSet::default();
    assert_eq!(with_other.unsupported_collation(&set), Some(&other));
    assert_eq!(filter("").unsupported_collation(&set), None);
    assert_eq!(with_other.text_matches().len(), 1);
}

#[test]
fn invalid_filters() {
    let limit = "<C:prop-filter name='FN'/>".repeat(Filter::MAX_TESTS + 1);
    for (inside, what) in [
        ("<C:prop-filter/>", "name"),
        ("<C:prop-filter name='a b'/>", "name"),
        ("<C:prop-filter name='.FN'/>", "name"),
        ("<C:prop-filter name='a.b.c'/>", "name"),
        ("<C:prop-filter name='FN' test='or'/>", "test"),
        (
            "<C:prop-filter name='FN'><C:text-match match-type='like'>a</C:text-match>\
             </C:prop-filter>",
            "match-type",
        ),
        (
            "<C:prop-filter name='FN'><C:text-match negate-condition='true'>a\
             </C:text-match></C:prop-filter>",
            "negate-condition",
        ),
        (
            "<C:prop-filter name='FN'><C:is-not-defined/><C:text-match>a</C:text-match>\
             </C:prop-filter>",
            "is-not-defined",
        ),
        (
            "<C:prop-filter name='FN'><C:is-not-defined/><C:is-not-defined/>\
             </C:prop-filter>",
            "is-not-defined",
        ),
        (
            "<C:prop-filter name='FN'><C:param-filter name='TYPE'><C:is-not-defined/>\
             <C:text-match>a</C:text-match></C:param-filter></C:prop-filter>",
            "is-not-defined",
        ),
        (
            "<C:prop-filter name='FN'><C:param-filter name='TYPE'>\
             <C:text-match>a</C:text-match><C:text-match>b</C:text-match>\
             </C:param-filter></C:prop-filter>",
            "text-match",
        ),
        (
            "<C:prop-filter name='FN'><C:param-filter name='X.TYPE'/></C:prop-filter>",
            "name",
        ),
        (&limit, "limit"),
    ] {
        let error = query(&with_filter(inside)).unwrap_err();
        assert_eq!(error, QueryError::Filter(what.into()), "{inside}");
        let limited = what == "limit";
        assert_eq!(error.condition(), limited.then_some(SUPPORTED_FILTER));
        let status = if limited {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(error.status(), status);
    }
    let bad_test = with_filter("").replace("<C:filter>", "<C:filter test='any'>");
    assert_eq!(query(&bad_test), Err(QueryError::Filter("test".into())));
    assert!(Filter::from_element(&Element::new(Name::dav("filter"))).is_err());
    let at_limit = "<C:prop-filter name='FN'/>".repeat(Filter::MAX_TESTS);
    assert!(query(&with_filter(&at_limit)).is_ok());
}

#[test]
fn malformed_queries() {
    let carddav = "xmlns:C='urn:ietf:params:xml:ns:carddav' xmlns:D='DAV:'";
    for bad in [
        alloc::format!("<C:addressbook-query {carddav}/>"),
        alloc::format!(
            "<C:addressbook-query {carddav}><C:filter/><C:filter/></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><D:prop/><D:allprop/><C:filter/></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><C:filter/><C:limit/></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><C:filter/><C:limit><C:nresults>-1</C:nresults>\
             </C:limit></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><C:filter/><C:limit><C:nresults>1</C:nresults>\
             </C:limit><C:limit><C:nresults>1</C:nresults></C:limit></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><D:prop><C:address-data><C:allprop/>\
             <C:prop name='FN'/></C:address-data></D:prop><C:filter/></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><D:prop><C:address-data><C:prop/>\
             </C:address-data></D:prop><C:filter/></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><D:prop><C:address-data><C:prop name='FN' \
             novalue='1'/></C:address-data></D:prop><C:filter/></C:addressbook-query>"
        ),
        alloc::format!(
            "<C:addressbook-query {carddav}><D:prop><C:address-data/><C:address-data/>\
             </D:prop><C:filter/></C:addressbook-query>"
        ),
        alloc::format!("<C:calendar-query {carddav}><C:filter/></C:calendar-query>"),
        String::from("<C:addressbook-query"),
    ] {
        let error = query(&bad).unwrap_err();
        assert!(matches!(error, QueryError::Body(_)), "{bad}: {error:?}");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error.condition(), None);
    }
    // Other elements and attributes are ignored, as RFC 6352 §2 says.
    let extended = alloc::format!(
        "<C:addressbook-query {carddav} xmlns:X='urn:x'><X:other/><C:filter X:a='1'>\
         <X:prop-filter name='FN'/><C:prop-filter name='FN'><X:y/></C:prop-filter>\
         </C:filter></C:addressbook-query>"
    );
    assert_eq!(query(&extended).unwrap().filter.prop_filters.len(), 1);
}

#[test]
fn address_data_requests() {
    let carddav = "xmlns:C='urn:ietf:params:xml:ns:carddav'";
    let read = |xml: &str| {
        let element = crate::webdav::xml::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
        AddressDataRequest::from_element(&element)
    };
    let all = read(&alloc::format!(
        "<C:address-data {carddav}><C:allprop/></C:address-data>"
    ));
    assert_eq!(all, Ok(AddressDataRequest::default()));
    let request = read(&alloc::format!(
        "<C:address-data {carddav} version='4.0'><C:prop name='fn'/>\
         <C:prop name='X-ABC.TEL' novalue='yes'/><C:prop name='PHOTO' novalue='yes'/>\
         <C:prop name='photo'/></C:address-data>"
    ))
    .unwrap();
    assert_eq!(request.data_type.version, "4.0");
    let props = request.props.as_ref().unwrap();
    assert_eq!(props[1].name, "X-ABC.TEL");
    assert!(props[1].novalue);
    let element = request.to_element();
    assert_eq!(
        AddressDataRequest::from_element(&element),
        Ok(request.clone())
    );

    let full = card(
        "BEGIN:VCARD\r\nFN:A\r\nVERSION:4.0\r\nX-ABC.TEL;TYPE=work:1\r\nTEL:2\r\n\
         x-abc-1.TEL:3\r\nPHOTO;MEDIATYPE=image/png:data:x\r\nNOTE:n\r\nX.VERSION:9\r\n\
         END:VCARD\r\n",
    );
    // Only the VERSION without a group is always kept.
    let shaped = request.shape(&full);
    let lines: Vec<String> = shaped
        .properties
        .iter()
        .map(|p| alloc::format!("{:?} {} {}", p.group, p.name, p.value))
        .collect();
    assert_eq!(
        lines,
        [
            "None FN A",
            "None VERSION 4.0",
            "Some(\"X-ABC\") TEL ",
            "None PHOTO data:x",
        ]
    );
    // The parameters stay without the value (RFC 6352 §10.4.2).
    assert_eq!(shaped.properties[2].parameter_value("TYPE"), Some("work"));
    let text = request.to_address_data(&full).unwrap().text;
    assert!(text.contains("\r\nX-ABC.TEL;TYPE=work:\r\n"), "{text}");
    assert_eq!(AddressDataRequest::default().shape(&full), full);
    // A grouped request and an ungrouped one for the same property.
    let mixed = AddressDataRequest {
        data_type: AddressDataType::vcard(vcard::Version::V4),
        props: Some(vec![
            PropRequest {
                name: String::from("TEL"),
                novalue: true,
            },
            PropRequest::new("x-abc-1.tel"),
        ]),
    };
    let shaped = mixed.shape(&full);
    let values: Vec<&str> = shaped.properties.iter().map(|p| p.value.as_str()).collect();
    assert_eq!(values, ["4.0", "", "", "3"]);
}

#[test]
fn collection_properties() {
    // RFC 6352 §6.2.1 to §6.2.3, §7.1.1, §7.1.2 and §8.3.1 examples.
    let parse = |xml: &str| crate::webdav::xml::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
    let data = parse(
        "<C:supported-address-data xmlns:C='urn:ietf:params:xml:ns:carddav'>\
         <C:address-data-type content-type='text/vcard' version='3.0'/>\
         </C:supported-address-data>",
    );
    let data = SupportedAddressData::from_element(&data).unwrap();
    assert_eq!(data, SupportedAddressData::default());
    assert!(data.supports(&AddressDataType::new("TEXT/vCard", "3.0")));
    assert!(!data.supports(&AddressDataType::new("text/vcard", "4.0")));
    assert_eq!(
        SupportedAddressData::from_element(&data.to_element()),
        Ok(data)
    );
    let empty = Element::new(property::SUPPORTED_ADDRESS_DATA);
    assert!(SupportedAddressData::from_element(&empty).is_err());

    let collations = parse(
        "<C:supported-collation-set xmlns:C='urn:ietf:params:xml:ns:carddav'>\
         <C:supported-collation>i;ascii-casemap</C:supported-collation>\
         <C:supported-collation>i;octet</C:supported-collation>\
         <C:supported-collation> i;unicode-casemap </C:supported-collation>\
         </C:supported-collation-set>",
    );
    let collations = SupportedCollationSet::from_element(&collations).unwrap();
    assert_eq!(collations, SupportedCollationSet::default());
    assert!(!collations.supports(&Collation::from_id("i;basic")));
    assert_eq!(
        SupportedCollationSet::from_element(&collations.to_element()),
        Ok(collations)
    );

    let home = parse(
        "<C:addressbook-home-set xmlns:D='DAV:' xmlns:C='urn:ietf:params:xml:ns:carddav'>\
         <D:href>/bernard/addresses/</D:href></C:addressbook-home-set>",
    );
    let hrefs = property::addressbook_home_set(&home).unwrap();
    assert_eq!(hrefs, ["/bernard/addresses/"]);
    assert_eq!(property::addressbook_home_set_element(&hrefs), home);
    assert!(property::addressbook_home_set(&empty).is_err());

    let principal = parse(
        "<C:principal-address xmlns:D='DAV:' xmlns:C='urn:ietf:params:xml:ns:carddav'>\
         <D:href>/system/cyrus.vcf</D:href></C:principal-address>",
    );
    assert_eq!(
        property::principal_address(&principal),
        Ok(String::from("/system/cyrus.vcf"))
    );
    assert_eq!(
        property::principal_address_element("/system/cyrus.vcf"),
        principal
    );
    let none = Element::new(property::PRINCIPAL_ADDRESS);
    assert!(property::principal_address(&none).is_err());

    let size = parse(
        "<C:max-resource-size xmlns:C='urn:ietf:params:xml:ns:carddav'\
         >102400</C:max-resource-size>",
    );
    assert_eq!(property::positive_integer(&size), Ok(102_400));
    assert_eq!(
        property::positive_integer_element(property::MAX_RESOURCE_SIZE, 102_400),
        size
    );
    for (text, value) in [
        ("0", None),
        ("-1", None),
        ("", None),
        ("1e3", None),
        ("99999999999999999999999", Some(u64::MAX)),
    ] {
        let element = Element::new(property::MAX_RESOURCE_SIZE).with_text(text);
        assert_eq!(property::positive_integer(&element).ok(), value, "{text}");
    }

    let description =
        property::addressbook_description_element("Adresses de Oliver Daboo", Some("fr-CA"));
    assert_eq!(
        description.attribute(&Name::new(XML_NAMESPACE, "lang")),
        Some("fr-CA")
    );
    assert_eq!(description.text(), "Adresses de Oliver Daboo");
}

#[test]
fn address_data_in_a_response() {
    // The response of RFC 6352 §8.7.1, built and read back.
    let text = "BEGIN:VCARD\nVERSION:3.0\nNICKNAME:me\nUID:34222-232@example.com\n\
        FN:Cyrus Daboo\nEMAIL:daboo@example.com\nEND:VCARD\n";
    let found = AddressData::new(text);
    let body = MultiStatus {
        responses: vec![
            Response::propstat(
                String::from("/home/bernard/addressbook/vcf102.vcf"),
                vec![PropStat::new(
                    vec![
                        Element::new(Name::dav("getetag")).with_text("\"23ba4d-ff11fb\""),
                        found.to_element(),
                    ],
                    StatusCode::OK,
                )],
            ),
            Response::status(
                vec![String::from("/home/bernard/addressbook/vcf1.vcf")],
                StatusCode::NOT_FOUND,
            ),
        ],
        description: None,
    };
    let xml = body.to_element().unwrap().to_document().unwrap();
    let read = MultiStatus::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
    let crate::webdav::Outcome::PropStat(propstats) = &read.responses[0].outcome else {
        panic!("{read:?}");
    };
    let data = AddressData::from_propstat(&propstats[0]).unwrap();
    assert_eq!(data, found);
    let card = data.vcard(&vcard::Limits::DEFAULT).unwrap();
    assert_eq!(card.property("NICKNAME").unwrap().value, "me");
    let v4 = AddressData {
        data_type: AddressDataType::vcard(vcard::Version::V4),
        text: String::from("x"),
    };
    assert_eq!(AddressData::from_element(&v4.to_element()), Ok(v4));
    assert!(AddressData::from_element(&Element::new(Name::dav("prop"))).is_err());
}

#[test]
fn supported_filter_condition() {
    let condition = SupportedFilter {
        prop_filters: vec![String::from("X-ABC-GROUP")],
        param_filters: vec![String::from("X-PRIVATE")],
    };
    let error = condition.to_error(&[Condition::new(condition::SUPPORTED_COLLATION)]);
    let xml = error.to_document().unwrap();
    let read = Condition::parse_error(xml.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(read.len(), 2);
    assert_eq!(read[1].name, SUPPORTED_FILTER);
    let element = crate::webdav::xml::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(SupportedFilter::from_error(&element), Some(condition));
    assert_eq!(SupportedFilter::from_element(&element), None);
}

#[test]
fn stored_objects() {
    let put = vcard::fixtures::RFC_6352_PUT.as_bytes();
    let supported = SupportedAddressData::default();
    let check = |body: &[u8], content_type: &str, max: Option<u64>| {
        validate_object(body, content_type, &supported, max, &vcard::Limits::DEFAULT)
    };
    let info = check(put, "text/vcard; charset=utf-8", Some(102_400)).unwrap();
    assert_eq!(info.uid, "1234-5678-9000-1");
    assert_eq!(info.data_type, AddressDataType::default());
    assert_eq!(info.vcard.property("FN").unwrap().value, "Cyrus Daboo");
    let len = u64::try_from(put.len()).unwrap();
    assert!(check(put, "TEXT/VCARD", Some(len)).is_ok());

    let v4 = vcard::fixtures::RFC_6350_AUTHOR.replace(
        "FN:Simon Perreault\r\n",
        "FN:Simon Perreault\r\nUID:urn:uuid:4fbe8971-0bc3-424c-9c26-36c3e1eff6b1\r\n",
    );
    let both = SupportedAddressData {
        types: vec![
            AddressDataType::default(),
            AddressDataType::vcard(vcard::Version::V4),
        ],
    };
    let info = validate_object(
        v4.as_bytes(),
        "text/vcard",
        &both,
        None,
        &vcard::Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(info.uid, "urn:uuid:4fbe8971-0bc3-424c-9c26-36c3e1eff6b1");
    assert_eq!(info.data_type.version, "4.0");

    let without = |name: &str| {
        String::from_utf8(put.to_vec())
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with(name))
            .map(|l| alloc::format!("{l}\n"))
            .collect::<String>()
    };
    let two = alloc::format!("{0}{0}", vcard::fixtures::RFC_6352_PUT);
    let two_uids = without("END:").replace("UID:1", "UID:1\nUID:2") + "END:VCARD\n";
    for (body, content_type, max, condition) in [
        (
            put.to_vec(),
            "text/vcard",
            Some(len - 1),
            condition::MAX_RESOURCE_SIZE,
        ),
        (
            put.to_vec(),
            "text/x-vcard",
            None,
            condition::SUPPORTED_ADDRESS_DATA,
        ),
        (put.to_vec(), "", None, condition::SUPPORTED_ADDRESS_DATA),
        (
            v4.into_bytes(),
            "text/vcard",
            None,
            condition::SUPPORTED_ADDRESS_DATA,
        ),
        (
            two.into_bytes(),
            "text/vcard",
            None,
            condition::VALID_ADDRESS_DATA,
        ),
        (
            b"BEGIN:VCARD\n".to_vec(),
            "text/vcard",
            None,
            condition::VALID_ADDRESS_DATA,
        ),
        (
            without("UID").into_bytes(),
            "text/vcard",
            None,
            condition::VALID_ADDRESS_DATA,
        ),
        (
            without("FN").into_bytes(),
            "text/vcard",
            None,
            condition::VALID_ADDRESS_DATA,
        ),
        (
            two_uids.into_bytes(),
            "text/vcard",
            None,
            condition::VALID_ADDRESS_DATA,
        ),
        (
            without("UID").replace("END:", "UID:\nEND:").into_bytes(),
            "text/vcard",
            None,
            condition::VALID_ADDRESS_DATA,
        ),
    ] {
        assert_eq!(
            check(&body, content_type, max).map(|i| i.uid),
            Err(condition),
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    // Versions other than 3.0 and 4.0 parse, but are never stored.
    let old = SupportedAddressData {
        types: vec![AddressDataType::new("text/vcard", "2.1")],
    };
    let v21 = "BEGIN:VCARD\nVERSION:2.1\nFN:A\nUID:1\nEND:VCARD\n";
    let stored = validate_object(
        v21.as_bytes(),
        "text/vcard",
        &old,
        None,
        &Default::default(),
    );
    assert_eq!(stored, Err(condition::SUPPORTED_ADDRESS_DATA));
}

#[test]
fn hostile_queries_finish() {
    // The most tests, each against many properties of one name.
    let mut built = VCard::new(vcard::Version::V4);
    for i in 0..1000 {
        built.properties.push(
            Property::new("EMAIL", alloc::format!("user{i}@example.com"))
                .with_group(alloc::format!("item{i}"))
                .with_parameter(Parameter::new("TYPE", "work")),
        );
    }
    let filter = Filter {
        test: Test::AllOf,
        prop_filters: (0..Filter::MAX_TESTS / 2)
            .map(|_| PropFilter {
                name: String::from("EMAIL"),
                test: Test::AllOf,
                condition: PropCondition::Defined {
                    text_matches: vec![TextMatch::new("nobody")],
                    param_filters: Vec::new(),
                },
            })
            .collect(),
    };
    assert!(!filter.matches(&built));
    // Deep XML inside a filter stops at the XML limits.
    let deep = "<C:prop-filter name='FN'>".repeat(100);
    assert!(matches!(
        query(&with_filter(&deep)),
        Err(QueryError::Body(BodyError::Xml(_)))
    ));
    // A long text match against a long value, both non-ASCII.
    let long = "ä".repeat(100_000);
    assert!(TextMatch::new(long.as_str()).matches(&alloc::format!("x{long}")));
    assert!(!TextMatch::new(alloc::format!("{long}ö")).matches(&long));
}

#[test]
fn media_type_in_another_case_reads_back() {
    // Found by the `carddav` fuzz target: the default media type in
    // another case was left out when written, and read back in lower case.
    let request = query(
        "<C:addressbook-query xmlns:D='DAV:' xmlns:C='urn:ietf:params:xml:ns:carddav'>\
         <D:prop><C:address-data content-type='Text/vcard' version='4.0'/></D:prop>\
         <C:filter/></C:addressbook-query>",
    )
    .unwrap();
    let data = request.address_data.as_ref().unwrap();
    assert_eq!(data.data_type, AddressDataType::new("Text/vcard", "4.0"));
    round_trip(&request);
    let element = AddressData::new("x").to_element();
    assert_eq!(element.attribute(&Name::local("content-type")), None);
}
