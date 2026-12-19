//! The CardDAV reports of the WebDAV client (RFC 6352) against a scripted
//! server, with the examples of RFC 6352 §8.6 and §8.7.

#![cfg(all(feature = "h1", feature = "carddav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::{XML, start};
use whitetext::ErrorKind;
use whitetext::carddav::condition::SUPPORTED_FILTER;
use whitetext::carddav::{AddressData, AddressbookMultiget, AddressbookQuery};
use whitetext::vcard;
use whitetext::webdav::xml::Limits;
use whitetext::webdav::{DavError, Depth, Outcome};

/// The request body of RFC 6352 §8.6.3.
const QUERY: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
    <C:address-data>
      <C:prop name="VERSION"/>
      <C:prop name="UID"/>
      <C:prop name="NICKNAME"/>
      <C:prop name="EMAIL"/>
      <C:prop name="FN"/>
    </C:address-data>
  </D:prop>
  <C:filter>
    <C:prop-filter name="NICKNAME">
      <C:text-match collation="i;unicode-casemap" match-type="equals"
      >me</C:text-match>
    </C:prop-filter>
  </C:filter>
</C:addressbook-query>"#;

/// The answer of RFC 6352 §8.6.3.
const QUERY_ANSWER: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:response>
    <D:href>/home/bernard/addressbook/v102.vcf</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"23ba4d-ff11fb"</D:getetag>
        <C:address-data>BEGIN:VCARD
VERSION:3.0
NICKNAME:me
UID:34222-232@example.com
FN:Cyrus Daboo
EMAIL:daboo@example.com
END:VCARD
</C:address-data>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

/// The request body of RFC 6352 §8.7.1.
const MULTIGET: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
    <C:address-data>
      <C:prop name="VERSION"/>
      <C:prop name="UID"/>
      <C:prop name="FN"/>
    </C:address-data>
  </D:prop>
  <D:href>/home/bernard/addressbook/vcf102.vcf</D:href>
  <D:href>/home/bernard/addressbook/vcf1.vcf</D:href>
</C:addressbook-multiget>"#;

/// The answer of RFC 6352 §8.7.1.
const MULTIGET_ANSWER: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:response>
    <D:href>/home/bernard/addressbook/vcf102.vcf</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"23ba4d-ff11fb"</D:getetag>
        <C:address-data>BEGIN:VCARD
VERSION:3.0
NICKNAME:me
UID:34222-232@example.com
FN:Cyrus Daboo
EMAIL:daboo@example.com
END:VCARD
</C:address-data>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/home/bernard/addressbook/vcf1.vcf</D:href>
    <D:status>HTTP/1.1 404 Resource not found</D:status>
  </D:response>
</D:multistatus>"#;

#[tokio::test]
async fn addressbook_query_reads_address_data() {
    let (dav, script, base) = start().await;
    let request = AddressbookQuery::parse(QUERY.as_bytes(), &Limits::DEFAULT).unwrap();
    script.answer(207, XML, QUERY_ANSWER);
    let answer = dav
        .addressbook_query(
            &format!("{base}/home/bernard/addressbook/"),
            Depth::One,
            &request,
        )
        .await
        .unwrap();
    let Outcome::PropStat(propstats) = &answer.responses[0].outcome else {
        panic!("{answer:?}");
    };
    let data = AddressData::from_propstat(&propstats[0]).unwrap();
    let card = data.vcard(&vcard::Limits::DEFAULT).unwrap();
    assert!(
        card.properties
            .iter()
            .any(|p| p.name == "FN" && p.value == "Cyrus Daboo")
    );

    let seen = script.last();
    assert_eq!(seen.method.as_str(), "REPORT");
    assert_eq!(seen.path, "/home/bernard/addressbook/");
    assert_eq!(seen.field("depth"), Some("1"));
    let sent = AddressbookQuery::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, request);
}

#[tokio::test]
async fn addressbook_query_errors() {
    let (dav, script, base) = start().await;
    let request = AddressbookQuery::parse(QUERY.as_bytes(), &Limits::DEFAULT).unwrap();
    let uri = format!("{base}/home/bernard/addressbook/");
    script.answer(
        403,
        XML,
        r#"<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <C:supported-filter><C:prop-filter name="X-ABC-GUID"/></C:supported-filter>
</D:error>"#,
    );
    let error = dav
        .addressbook_query(&uri, Depth::One, &request)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DavError::Status { status, conditions }
            if status.as_u16() == 403 && conditions[0].name == SUPPORTED_FILTER
    ));

    script.answer(207, XML, "<html>not XML</html>");
    let error = dav.addressbook_query(&uri, Depth::One, &request).await;
    assert!(matches!(error, Err(DavError::Body(_))));

    let dav = dav.with_max_body(100);
    script.answer(207, XML, QUERY_ANSWER);
    let error = dav.addressbook_query(&uri, Depth::One, &request).await;
    assert!(matches!(error, Err(DavError::Http(e)) if matches!(e.kind(), ErrorKind::BodyTooLarge)));
}

#[tokio::test]
async fn addressbook_multiget_sends_depth_zero() {
    let (dav, script, base) = start().await;
    let request = AddressbookMultiget::parse(MULTIGET.as_bytes(), &Limits::DEFAULT).unwrap();
    script.answer(207, XML, MULTIGET_ANSWER);
    let answer = dav
        .addressbook_multiget(&format!("{base}/home/bernard/addressbook/"), &request)
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 2);
    assert!(matches!(
        answer.responses[1].outcome,
        Outcome::Status(status) if status.as_u16() == 404
    ));
    let seen = script.last();
    assert_eq!(seen.method.as_str(), "REPORT");
    assert_eq!(seen.field("depth"), Some("0"));
    let sent = AddressbookMultiget::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, request);

    let empty = AddressbookMultiget {
        hrefs: Vec::new(),
        ..request
    };
    let error = dav
        .addressbook_multiget(&format!("{base}/a/"), &empty)
        .await;
    assert!(matches!(error, Err(DavError::Invalid("href"))));
    assert_eq!(script.count(), 0);
}

#[tokio::test]
async fn discovery_of_the_addressbook_home() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        XML,
        r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:response><D:href>/principals/bernard/</D:href>
  <D:propstat><D:prop><C:addressbook-home-set>
    <D:href>/bernard/addresses/</D:href>
  </C:addressbook-home-set></D:prop>
  <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
    );
    let homes = dav
        .addressbook_home_set(&format!("{base}/principals/bernard/"))
        .await
        .unwrap();
    assert_eq!(homes, ["/bernard/addresses/"]);
    let seen = script.last();
    assert_eq!(seen.method.as_str(), "PROPFIND");
    assert_eq!(seen.field("depth"), Some("0"));
    assert!(seen.text().contains("addressbook-home-set"));

    script.answer(404, &[], "");
    let error = dav.addressbook_home_set(&format!("{base}/nobody/")).await;
    assert!(matches!(error, Err(DavError::Status { status, .. }) if status.as_u16() == 404));
}
