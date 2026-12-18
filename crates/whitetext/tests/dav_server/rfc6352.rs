//! The request bodies of the examples of RFC 6352, as printed, and the
//! vCards they find (as in the `carddav` tests of `whitetext-core`).

/// RFC 6352 §8.6.3, Example: Partial Retrieval of vCards Matching
/// NICKNAME.
pub(crate) const QUERY_8_6_3: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-query xmlns:D="DAV:"
                  xmlns:C="urn:ietf:params:xml:ns:carddav">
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
      <C:text-match collation="i;unicode-casemap"
                    match-type="equals"
      >me</C:text-match>
    </C:prop-filter>
  </C:filter>
</C:addressbook-query>"#;

/// RFC 6352 §8.6.4, Example: Partial Retrieval of vCards Matching a Full
/// Name or Email Address.
pub(crate) const QUERY_8_6_4: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-query xmlns:D="DAV:"
                  xmlns:C="urn:ietf:params:xml:ns:carddav">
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
  <C:filter test="anyof">
    <C:prop-filter name="FN">
      <C:text-match collation="i;unicode-casemap"
                    match-type="contains"
      >daboo</C:text-match>
    </C:prop-filter>
    <C:prop-filter name="EMAIL">
      <C:text-match collation="i;unicode-casemap"
                    match-type="contains"
      >daboo</C:text-match>
    </C:prop-filter>
  </C:filter>
</C:addressbook-query>"#;

/// RFC 6352 §8.6.5, Example: Truncated Results.
pub(crate) const QUERY_8_6_5: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-query xmlns:D="DAV:"
                  xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
  </D:prop>
  <C:filter test="anyof">
    <C:prop-filter name="FN">
      <C:text-match collation="i;unicode-casemap"
                    match-type="contains"
      >daboo</C:text-match>
    </C:prop-filter>
  </C:filter>
  <C:limit>
    <C:nresults>2</C:nresults>
  </C:limit>
</C:addressbook-query>"#;

/// RFC 6352 §8.7.1, Example: CARDDAV:addressbook-multiget Report.
pub(crate) const MULTIGET_8_7_1: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-multiget xmlns:D="DAV:"
                     xmlns:C="urn:ietf:params:xml:ns:carddav">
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
  <D:href>/home/bernard/addressbook/vcf102.vcf</D:href>
  <D:href>/home/bernard/addressbook/vcf1.vcf</D:href>
</C:addressbook-multiget>"#;

/// RFC 6352 §8.7.2, Example: CARDDAV:addressbook-multiget Report (vCard
/// 4.0 data asked for).
pub(crate) const MULTIGET_8_7_2: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-multiget xmlns:D="DAV:"
                     xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
    <C:address-data content-type='text/vcard' version='4.0'/>
  </D:prop>
  <D:href>/home/bernard/addressbook/vcf3.vcf</D:href>
</C:addressbook-multiget>"#;

/// RFC 6352 §8.6.3 and §8.6.4: the address object resources that the
/// examples find, whole (the examples return only some properties).
pub(crate) const V102: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nNICKNAME:me\r\n\
    UID:34222-232@example.com\r\nFN:Cyrus Daboo\r\nN:Daboo;Cyrus\r\n\
    EMAIL:daboo@example.com\r\nTEL;TYPE=WORK:412 605 0499\r\nEND:VCARD\r\n";

/// RFC 6352 §8.6.4.
pub(crate) const V104: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nNICKNAME:oliver\r\n\
    UID:34222-23222@example.com\r\nFN:Oliver Daboo\r\n\
    EMAIL:oliver@example.com\r\nEND:VCARD\r\n";

/// A vCard that the examples of RFC 6352 §8.6.4 do not find.
pub(crate) const OTHER: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nNICKNAME:Lisa\r\n\
    UID:1@example.com\r\nFN:Lisa Dusseault\r\nEMAIL:lisa@example.com\r\nEND:VCARD\r\n";
