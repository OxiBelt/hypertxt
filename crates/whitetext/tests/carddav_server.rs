//! The CardDAV side of the WebDAV file system server (RFC 6352), driven
//! by the CardDAV methods of the WebDAV client, with the examples of RFC
//! 6352.

#![cfg(all(feature = "h1", feature = "carddav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_server;
#[allow(dead_code)]
#[path = "dav_server/rfc6352.rs"]
mod rfc6352;

use dav_server::{Fixture, failure, names, property, start, with_status};
use rfc6352::*;
use whitetext::carddav::condition::{
    ADDRESSBOOK_COLLECTION_LOCATION_OK, NO_UID_CONFLICT, SUPPORTED_ADDRESS_DATA,
    SUPPORTED_ADDRESS_DATA_CONVERSION, SUPPORTED_FILTER, VALID_ADDRESS_DATA,
};
use whitetext::carddav::property::{ADDRESSBOOK_DESCRIPTION, SUPPORTED_ADDRESS_DATA as SUPPORTED};
use whitetext::carddav::{ADDRESSBOOK, AddressData, AddressbookMultiget, AddressbookQuery};
use whitetext::webdav::xml::{Limits, Name};
use whitetext::webdav::{ComplianceClass, Depth, MultiStatus, Outcome, PropFind, property};

const VCF: &str = "text/vcard; charset=utf-8";

/// The extended `MKCOL` of RFC 6352 §6.3.1.1.
const MKCOL: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:set>
    <D:prop>
      <D:resourcetype>
        <D:collection/>
        <C:addressbook/>
      </D:resourcetype>
      <D:displayname>Lisa's Contacts</D:displayname>
      <C:addressbook-description xml:lang="en"
>My primary address book.</C:addressbook-description>
    </D:prop>
  </D:set>
</D:mkcol>"#;

/// Another vCard that the examples of §8.6.4 and §8.6.5 find.
const V105: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:105@example.com\r\n\
    FN:Ann Daboo\r\nEND:VCARD\r\n";

/// A vCard 4.0.
const V4: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:4\r\nFN:Four\r\nEND:VCARD\r\n";

/// A server with `/home/bernard/addressbook/` an address book holding
/// the vCards of the examples.
async fn address_book() -> Fixture {
    let fx = start(|fs| fs.with_carddav()).await;
    fx.mkcol("/home/").await;
    fx.mkcol("/home/bernard/").await;
    let answer = fx
        .send(
            "MKCOL",
            "/home/bernard/addressbook/",
            &[("content-type", "application/xml")],
            MKCOL.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    for (name, card) in [
        ("vcf102.vcf", V102),
        ("vcf104.vcf", V104),
        ("other.vcf", OTHER),
        ("vcf3.vcf", V105),
        ("four.vcf", V4),
    ] {
        let answer = fx
            .put(&format!("/home/bernard/addressbook/{name}"), VCF, card)
            .await;
        assert_eq!(answer.status.as_u16(), 201, "{name}: {}", answer.text());
    }
    fx
}

async fn query(fx: &Fixture, body: &str) -> MultiStatus {
    let request = AddressbookQuery::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
    fx.dav
        .addressbook_query(&fx.url("/home/bernard/addressbook/"), Depth::One, &request)
        .await
        .unwrap()
}

fn address_data(answer: &MultiStatus, href_end: &str) -> Option<String> {
    let response = answer
        .responses
        .iter()
        .find(|r| r.hrefs[0].ends_with(href_end))?;
    let Outcome::PropStat(stats) = &response.outcome else {
        return None;
    };
    stats
        .iter()
        .find_map(AddressData::from_propstat)
        .map(|d| d.text)
}

#[tokio::test]
async fn extended_mkcol_and_restart() {
    let fx = address_book().await;
    let classes = fx.dav.options(&fx.url("/")).await.unwrap();
    assert!(classes.contains(&ComplianceClass::Token("addressbook".into())));
    assert!(classes.contains(&ComplianceClass::Token("extended-mkcol".into())));
    // Not again, nor inside an address book, nor of an unknown type.
    let send =
        |path: &'static str, body: &'static str| fx.send("MKCOL", path, &[], body.as_bytes());
    assert_eq!(
        send("/home/bernard/addressbook/", MKCOL)
            .await
            .status
            .as_u16(),
        405
    );
    let answer = send("/home/bernard/addressbook/inner/", MKCOL).await;
    assert_eq!(
        (answer.status.as_u16(), answer.conditions()),
        (403, vec![ADDRESSBOOK_COLLECTION_LOCATION_OK])
    );
    let answer = send(
        "/home/x/",
        r#"<D:mkcol xmlns:D="DAV:"><D:set><D:prop><D:resourcetype><D:collection/>
        <D:other xmlns:D="urn:x"/></D:resourcetype></D:prop></D:set></D:mkcol>"#,
    )
    .await;
    assert_eq!(answer.status.as_u16(), 403);
    assert!(answer.text().contains("valid-resourcetype"));
    assert_eq!(send("/home/y/", "not xml").await.status.as_u16(), 415);
    // An extended MKCOL of a plain collection keeps its properties.
    let answer = send(
        "/home/plain/",
        r#"<D:mkcol xmlns:D="DAV:"><D:set><D:prop><D:resourcetype><D:collection/>
        </D:resourcetype><D:displayname>Plain</D:displayname></D:prop></D:set></D:mkcol>"#,
    )
    .await;
    assert_eq!(answer.status.as_u16(), 201);

    // The type and properties outlive the server.
    let again = fx.restart(|fs| fs.with_carddav()).await;
    let names = vec![
        property::RESOURCETYPE,
        property::DISPLAYNAME,
        ADDRESSBOOK_DESCRIPTION,
        SUPPORTED,
    ];
    let answer = again
        .dav
        .propfind(
            &again.url("/home/bernard/addressbook/"),
            Depth::Zero,
            &PropFind::Prop(names),
        )
        .await
        .unwrap();
    assert!(
        property(&answer, &property::RESOURCETYPE)
            .unwrap()
            .child(&ADDRESSBOOK)
            .is_some()
    );
    assert_eq!(
        property(&answer, &property::DISPLAYNAME).unwrap().text(),
        "Lisa's Contacts"
    );
    let description = property(&answer, &ADDRESSBOOK_DESCRIPTION).unwrap();
    assert_eq!(description.text(), "My primary address book.");
    assert_eq!(property(&answer, &SUPPORTED).unwrap().elements().count(), 2);
    let answer = again
        .put("/home/bernard/addressbook/dup.vcf", VCF, V102)
        .await;
    assert_eq!(answer.conditions(), [NO_UID_CONFLICT]);
}

#[tokio::test]
async fn queries_of_rfc_6352() {
    let fx = address_book().await;
    // RFC 6352 §8.6.3.
    let answer = query(&fx, QUERY_8_6_3).await;
    assert_eq!(names(&answer), ["vcf102.vcf"]);
    let data = address_data(&answer, "vcf102.vcf").unwrap();
    assert!(data.contains("NICKNAME:me") && !data.contains("TEL"));
    // §8.6.4.
    let answer = query(&fx, QUERY_8_6_4).await;
    assert_eq!(names(&answer), ["vcf102.vcf", "vcf104.vcf", "vcf3.vcf"]);
    // §8.6.5: three match, two are returned.
    let answer = query(&fx, QUERY_8_6_5).await;
    assert_eq!(names(&answer).len(), 2);
    assert_eq!(with_status(&answer, 507), ["addressbook"]);
    let truncated = answer
        .responses
        .iter()
        .find(|r| !r.error.is_empty())
        .unwrap();
    assert_eq!(
        truncated.error[0].name,
        Name::dav("number-of-matches-within-limits")
    );
    // Address data as stored, in its own version.
    let answer = query(
        &fx,
        r#"<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
        <D:prop><C:address-data/></D:prop><C:filter><C:prop-filter name="UID">
        <C:text-match match-type="equals">urn:uuid:4</C:text-match></C:prop-filter>
        </C:filter></C:addressbook-query>"#,
    )
    .await;
    assert_eq!(address_data(&answer, "four.vcf").unwrap(), V4);
}

#[tokio::test]
async fn multiget_of_rfc_6352() {
    let fx = address_book().await;
    // RFC 6352 §8.7.1: one vCard and one that does not exist.
    let request = AddressbookMultiget::parse(MULTIGET_8_7_1.as_bytes(), &Limits::DEFAULT).unwrap();
    let answer = fx
        .dav
        .addressbook_multiget(&fx.url("/home/bernard/addressbook/"), &request)
        .await
        .unwrap();
    assert_eq!(names(&answer), ["vcf102.vcf"]);
    assert_eq!(with_status(&answer, 404), ["vcf1.vcf"]);
    assert!(
        address_data(&answer, "vcf102.vcf")
            .unwrap()
            .contains("UID:34222-232@example.com")
    );
    // §8.7.2: vCard 4.0 asked of a vCard 3.0, which the server does not
    // convert.
    let request = AddressbookMultiget::parse(MULTIGET_8_7_2.as_bytes(), &Limits::DEFAULT).unwrap();
    let answer = fx
        .dav
        .addressbook_multiget(&fx.url("/home/bernard/addressbook/"), &request)
        .await
        .unwrap();
    let Outcome::PropStat(stats) = &answer.responses[0].outcome else {
        panic!("{answer:?}");
    };
    let failed = stats.iter().find(|s| s.status.as_u16() == 403).unwrap();
    assert_eq!(failed.error[0].name, SUPPORTED_ADDRESS_DATA_CONVERSION);
    assert!(property(&answer, &property::GETETAG).is_some());
}

#[tokio::test]
async fn preconditions_of_put() {
    let fx = address_book().await;
    let cases = [
        (V102.replace("vcf102", "x"), VCF, NO_UID_CONFLICT),
        (
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\nEND:VCARD\r\n".to_owned(),
            VCF,
            VALID_ADDRESS_DATA,
        ),
        ("not a vcard".to_owned(), VCF, VALID_ADDRESS_DATA),
        (
            V105.replace("105", "106"),
            "text/plain",
            SUPPORTED_ADDRESS_DATA,
        ),
        (
            "BEGIN:VCARD\r\nVERSION:2.1\r\nUID:21\r\nFN:x\r\nEND:VCARD\r\n".to_owned(),
            VCF,
            SUPPORTED_ADDRESS_DATA,
        ),
    ];
    for (card, media_type, condition) in cases {
        let answer = fx
            .put("/home/bernard/addressbook/new.vcf", media_type, &card)
            .await;
        assert_eq!(answer.status.as_u16(), 403, "{card}");
        assert_eq!(answer.conditions(), [condition], "{card}");
    }
    // Replacing a vCard with its own UID is fine; If-None-Match: * is not.
    let path = "/home/bernard/addressbook/vcf102.vcf";
    assert_eq!(fx.put(path, VCF, V102).await.status.as_u16(), 204);
    let answer = fx
        .send(
            "PUT",
            path,
            &[("content-type", VCF), ("if-none-match", "*")],
            V102.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 412);
    let etag = fx.put(path, VCF, V102).await.field("etag").unwrap();
    // Another length: the entity tag is the length and modification
    // time, which two quick writes may share.
    let changed = V102.replace("NICKNAME:me", "NICKNAME:myself");
    let answer = fx
        .send(
            "PUT",
            path,
            &[("content-type", VCF), ("if-match", &etag)],
            changed.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    let answer = fx.send("DELETE", path, &[("if-match", &etag)], b"").await;
    assert_eq!(answer.status.as_u16(), 412);
}

#[tokio::test]
async fn principal_and_hostile_filters() {
    let fx = start(|fs| {
        fs.with_carddav()
            .with_principal("/principals/user/")
            .with_addressbook_home("/addressbooks/user/")
            .with_max_report_results(2)
    })
    .await;
    std::fs::create_dir_all(fx.dir.0.join("principals/user")).unwrap();
    std::fs::create_dir_all(fx.dir.0.join("addressbooks/user")).unwrap();
    let principal = fx
        .dav
        .current_user_principal(&fx.url("/addressbooks/"))
        .await
        .unwrap();
    assert_eq!(principal.as_deref(), Some("/principals/user/"));
    let homes = fx
        .dav
        .addressbook_home_set(&fx.url("/principals/user/"))
        .await
        .unwrap();
    assert_eq!(homes, ["/addressbooks/user/"]);

    let answer = fx
        .send("MKCOL", "/addressbooks/user/book/", &[], MKCOL.as_bytes())
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    for (name, card) in [("a.vcf", V102), ("b.vcf", V104), ("c.vcf", V105)] {
        assert_eq!(
            fx.put(&format!("/addressbooks/user/book/{name}"), VCF, card)
                .await
                .status
                .as_u16(),
            201
        );
    }
    // The server's limit truncates as the client's does.
    let request = AddressbookQuery::parse(
        br#"<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
        <D:prop><D:getetag/></D:prop><C:filter/></C:addressbook-query>"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    let answer = fx
        .dav
        .addressbook_query(&fx.url("/addressbooks/user/book/"), Depth::One, &request)
        .await
        .unwrap();
    assert_eq!(names(&answer).len(), 2);
    assert_eq!(with_status(&answer, 507), ["book"]);
    // Too many tests in a filter.
    let mut body =
        String::from(r#"<C:addressbook-query xmlns:C="urn:ietf:params:xml:ns:carddav"><C:filter>"#);
    for _ in 0..100 {
        body.push_str(r#"<C:prop-filter name="FN"><C:text-match>a</C:text-match></C:prop-filter>"#);
    }
    body.push_str("</C:filter></C:addressbook-query>");
    let request = AddressbookQuery::parse(body.as_bytes(), &Limits::DEFAULT);
    assert!(request.is_err());
    let answer = fx
        .send(
            "REPORT",
            "/addressbooks/user/book/",
            &[("depth", "1")],
            body.as_bytes(),
        )
        .await;
    assert_eq!(
        (answer.status.as_u16(), answer.conditions()),
        (403, vec![SUPPORTED_FILTER])
    );
    // More hrefs than the limit.
    let request = AddressbookMultiget {
        properties: None,
        address_data: None,
        hrefs: (0..3)
            .map(|i| format!("/addressbooks/user/book/{i}.vcf"))
            .collect(),
    };
    let error = fx
        .dav
        .addressbook_multiget(&fx.url("/addressbooks/user/book/"), &request)
        .await
        .unwrap_err();
    assert_eq!(failure(error).0, 507);
}
