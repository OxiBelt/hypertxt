//! The CardDAV client of the peer (RFC 6352), with collection
//! synchronization (RFC 6578).
//!
//! `carddav-client <protocol> <base> <peer>` runs these steps against the
//! server at `base` and prints the name of each that passed, one per
//! line, stopping at the first that fails: `principal` and `home` find
//! the address book home from the root (`DAV:current-user-principal`,
//! `CARDDAV:addressbook-home-set`); `mkcol` makes [`ADDRESSBOOK`] in it
//! with an extended `MKCOL` (RFC 5689); `put` stores two vCards with
//! `If-None-Match: *`, which `put-exists` then sees refused with 412;
//! `sync-initial` lists them; `get` reads one back with its entity tag
//! and `put-match` changes it with `If-Match`, which `put-stale` sends
//! again with the old tag (412); `addressbook-query` finds one card by
//! its `FN`, `multiget` reads both and gets 404 for a missing one;
//! `delete` removes the other with `If-Match`; `sync-incremental`
//! reports the changed and the removed card from the first token, and
//! `delete-addressbook` removes the address book.

use whitetext::carddav::{AddressData, AddressbookMultiget, AddressbookQuery};
use whitetext::webdav::xml::Limits;
use whitetext::webdav::{Depth, MultiStatus, Outcome, property};
use whitetext::webdav_sync::{SyncCollection, SyncLevel};

use crate::groupware::{Peer, Session, TIMEOUT, expected, member_name, member_statuses};
use crate::webdav::{Failure, fail};

/// The name of the address book the steps make in the home.
const ADDRESSBOOK: &str = "whitetext-e2e";

const ADA: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:e2e-ada@whitetext.example\r\n\
FN:Ada Lovelace\r\nN:Lovelace;Ada;;;\r\nEMAIL;TYPE=INTERNET:ada@example.com\r\nEND:VCARD\r\n";

const CHARLES: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:e2e-charles@whitetext.example\r\n\
FN:Charles Babbage\r\nN:Babbage;Charles;;;\r\nEND:VCARD\r\n";

/// The namespaces of the request bodies.
const NAMESPACES: &str = r#"xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav""#;

/// The media type of the vCards the steps store.
const VCARD: &str = "text/vcard; charset=utf-8";

/// Runs the steps against `base`; the names of the steps that passed
/// are in `passed`.
pub(crate) async fn client(
    http2: bool,
    base: &str,
    peer: Peer,
    passed: &mut Vec<&'static str>,
) -> Result<(), Failure> {
    let mut session = Session::new(http2, base, peer)?;
    let result = match tokio::time::timeout(TIMEOUT, run(&mut session)).await {
        Ok(result) => result,
        Err(_) => Err(fail("all", format!("not done within {TIMEOUT:?}"))),
    };
    passed.append(&mut session.passed);
    result
}

async fn run(s: &mut Session) -> Result<(), Failure> {
    let home = s
        .discover(|dav, principal| async move { dav.addressbook_home_set(&principal).await })
        .await?;
    let book = format!("{}/{ADDRESSBOOK}/", home.trim_end_matches('/'));
    let mkcol = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
        <D:mkcol {NAMESPACES}><D:set><D:prop>
        <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>
        <D:displayname>whitetext-e2e</D:displayname></D:prop></D:set></D:mkcol>"#
    );
    let xml = [("content-type", "application/xml; charset=utf-8")];
    s.expect("mkcol", "MKCOL", &book, &xml, Some(mkcol), &[201])
        .await?;
    s.pass("mkcol");

    let ada = format!("{book}ada.vcf");
    let charles = format!("{book}charles.vcf");
    let absent = [("content-type", VCARD), ("if-none-match", "*")];
    let mut charles_tag = None;
    for (url, card) in [(&ada, ADA), (&charles, CHARLES)] {
        let answer = s
            .expect("put", "PUT", url, &absent, Some(card.to_owned()), &[201])
            .await?;
        if url == &charles {
            charles_tag = answer.field("etag");
        }
    }
    s.pass("put");
    s.expect(
        "put-exists",
        "PUT",
        &ada,
        &absent,
        Some(ADA.to_owned()),
        &[412],
    )
    .await?;
    s.pass("put-exists");

    let request = SyncCollection {
        sync_token: None,
        level: Some(SyncLevel::One),
        limit: None,
        properties: vec![property::GETETAG],
    };
    let initial = s
        .dav
        .sync_collection(&book, &request)
        .await
        .map_err(|error| fail("sync-initial", error))?;
    let members = member_statuses(&initial.multistatus, &book);
    let wanted = expected(&[("ada.vcf", 200), ("charles.vcf", 200)]);
    if members != wanted {
        return Err(fail(
            "sync-initial",
            format!("{members:?}, expected {wanted:?}"),
        ));
    }
    s.pass("sync-initial");

    let got = s.expect("get", "GET", &ada, &[], None, &[200]).await?;
    if !got.text().contains("FN:Ada Lovelace") {
        return Err(fail("get", format!("body {:?}", got.text())));
    }
    let old = got
        .field("etag")
        .filter(|tag| !tag.starts_with("W/"))
        .ok_or_else(|| fail("get", "no strong entity tag"))?;
    s.pass("get");
    let changed = ADA.replace("FN:Ada Lovelace", "FN:Ada King Lovelace");
    let matching = [("content-type", VCARD), ("if-match", old.as_str())];
    let replaced = &[200, 204];
    s.expect(
        "put-match",
        "PUT",
        &ada,
        &matching,
        Some(changed.clone()),
        replaced,
    )
    .await?;
    s.pass("put-match");
    s.expect("put-stale", "PUT", &ada, &matching, Some(changed), &[412])
        .await?;
    s.pass("put-stale");

    let query = AddressbookQuery::parse(
        format!(
            r#"<C:addressbook-query {NAMESPACES}><D:prop><D:getetag/><C:address-data/>
            </D:prop><C:filter><C:prop-filter name="FN">
            <C:text-match collation="i;unicode-casemap" match-type="contains"
            >lovelace</C:text-match></C:prop-filter></C:filter></C:addressbook-query>"#
        )
        .as_bytes(),
        &Limits::DEFAULT,
    )
    .map_err(|error| fail("addressbook-query", format!("{error:?}")))?;
    let found = s
        .dav
        .addressbook_query(&book, Depth::One, &query)
        .await
        .map_err(|error| fail("addressbook-query", error))?;
    let members = member_statuses(&found, &book);
    let wanted = expected(&[("ada.vcf", 200)]);
    let data = address_data(&found, "ada.vcf").unwrap_or_default();
    if members != wanted || !data.contains("Ada King Lovelace") {
        return Err(fail(
            "addressbook-query",
            format!("{members:?} {data:?}, expected {wanted:?}"),
        ));
    }
    s.pass("addressbook-query");

    let path = s.path(&book);
    let multiget = AddressbookMultiget::parse(
        format!(
            r#"<C:addressbook-multiget {NAMESPACES}><D:prop><D:getetag/><C:address-data/>
            </D:prop><D:href>{path}ada.vcf</D:href><D:href>{path}charles.vcf</D:href>
            <D:href>{path}missing.vcf</D:href></C:addressbook-multiget>"#
        )
        .as_bytes(),
        &Limits::DEFAULT,
    )
    .map_err(|error| fail("multiget", error))?;
    let found = s
        .dav
        .addressbook_multiget(&book, &multiget)
        .await
        .map_err(|error| fail("multiget", error))?;
    let members = member_statuses(&found, &book);
    let wanted = expected(&[("ada.vcf", 200), ("charles.vcf", 200), ("missing.vcf", 404)]);
    let data = address_data(&found, "charles.vcf").unwrap_or_default();
    if members != wanted || !data.contains("Charles Babbage") {
        return Err(fail(
            "multiget",
            format!("{members:?}, expected {wanted:?}"),
        ));
    }
    s.pass("multiget");

    let tag = charles_tag.ok_or_else(|| fail("delete", "no entity tag of charles.vcf"))?;
    let condition = [("if-match", tag.as_str())];
    s.expect("delete", "DELETE", &charles, &condition, None, replaced)
        .await?;
    s.pass("delete");

    let request = SyncCollection {
        sync_token: Some(initial.sync_token),
        ..request
    };
    let changes = s
        .dav
        .sync_collection(&book, &request)
        .await
        .map_err(|error| fail("sync-incremental", error))?;
    let members = member_statuses(&changes.multistatus, &book);
    let wanted = expected(&[("ada.vcf", 200), ("charles.vcf", 404)]);
    if members != wanted {
        return Err(fail(
            "sync-incremental",
            format!("{members:?}, expected {wanted:?}"),
        ));
    }
    s.pass("sync-incremental");

    s.dav
        .delete(&book, None)
        .await
        .map_err(|error| fail("delete-addressbook", error))?;
    s.pass("delete-addressbook");
    Ok(())
}

/// The address data of the response for the member `name`.
fn address_data(answer: &MultiStatus, name: &str) -> Option<String> {
    answer
        .responses
        .iter()
        .filter(|response| response.hrefs.iter().any(|href| member_name(href) == name))
        .find_map(|response| match &response.outcome {
            Outcome::PropStat(propstats) => propstats
                .iter()
                .filter(|propstat| propstat.status.is_success())
                .find_map(AddressData::from_propstat)
                .map(|data| data.text),
            Outcome::Status(_) => None,
        })
}
