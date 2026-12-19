//! Seeds of the targets of the WebDAV extensions (`webdav_ext_xml`,
//! `webdav_ext_fields`, `webdav_ext_eval`).

/// Documents of every body and property the extensions read, most from
/// the examples of their RFCs.
const DOCUMENTS: [&str; 45] = [
    // RFC 3253 §3.8, §3.1.5.
    "<D:expand-property xmlns:D=\"DAV:\"><D:property name=\"version-history\">\
     <D:property name=\"version-set\"><D:property name=\"creator-displayname\"/>\
     </D:property></D:property><D:property name=\"x\" namespace=\"urn:x\"/>\
     <D:property name=\"y\" namespace=\"\"/></D:expand-property>",
    "<D:supported-report-set xmlns:D=\"DAV:\"><D:supported-report><D:report>\
     <D:version-tree/></D:report></D:supported-report></D:supported-report-set>",
    // RFC 5689 §3.4, §5.2.
    "<D:mkcol xmlns:D=\"DAV:\" xmlns:E=\"http://example.com/ns/\" xml:lang=\"en\">\
     <D:set><D:prop><D:resourcetype><D:collection/><E:special-resource/>\
     </D:resourcetype><D:displayname>Special Resource</D:displayname>\
     </D:prop></D:set></D:mkcol>",
    "<D:mkcol-response xmlns:D=\"DAV:\"><D:propstat><D:prop><D:resourcetype/>\
     <D:displayname/></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status>\
     <D:error><D:valid-resourcetype/></D:error></D:propstat></D:mkcol-response>",
    // RFC 5995 §3.2.2, §4.2.
    "<D:add-member xmlns:D=\"DAV:\"> <D:href>/collection;add-member/</D:href>\
     </D:add-member>",
    "<D:error xmlns:D=\"DAV:\"><D:allow-client-defined-uri><D:add-member>\
     <D:href>/c;add-member/</D:href></D:add-member></D:allow-client-defined-uri>\
     </D:error>",
    // RFC 4331 §5.
    "<D:quota-available-bytes xmlns:D=\"DAV:\"> 596650 </D:quota-available-bytes>",
    // RFC 3648 §7, §5.1.
    "<D:orderpatch xmlns:D=\"DAV:\"><D:ordering-type><D:href>http://example.org/o\
     </D:href></D:ordering-type><D:order-member><D:segment>a%2fb</D:segment>\
     <D:position><D:before><D:segment>c</D:segment></D:before></D:position>\
     </D:order-member><D:order-member><D:segment>d</D:segment><D:position><D:last/>\
     </D:position></D:order-member></D:orderpatch>",
    "<D:position xmlns:D=\"DAV:\"><D:after><D:segment>x</D:segment></D:after>\
     </D:position>",
    "<D:ordering-type xmlns:D=\"DAV:\"><D:href>dav:custom</D:href></D:ordering-type>",
    // RFC 4437 §6, §7.
    "<D:mkredirectref xmlns:D=\"DAV:\"><D:reftarget><D:href>/x/y</D:href>\
     </D:reftarget><D:redirect-lifetime><D:permanent/></D:redirect-lifetime>\
     </D:mkredirectref>",
    "<D:updateredirectref xmlns:D=\"DAV:\"><D:redirect-lifetime><D:temporary/>\
     </D:redirect-lifetime></D:updateredirectref>",
    // RFC 5323 §2.2, §5.19, §3, §4.1.
    "<D:searchrequest xmlns:D=\"DAV:\"><D:basicsearch><D:select><D:prop>\
     <D:getcontentlength/></D:prop></D:select><D:from><D:scope><D:href>/x/</D:href>\
     <D:depth>infinity</D:depth><D:include-versions/></D:scope></D:from><D:where>\
     <D:and><D:gt><D:prop><D:getcontentlength/></D:prop><D:literal>10000</D:literal>\
     </D:gt><D:not><D:like caseless=\"yes\"><D:prop><D:displayname/></D:prop>\
     <D:literal>%a\\_b%</D:literal></D:like></D:not><D:or><D:is-collection/>\
     <D:contains>x</D:contains><D:language-matches><D:prop><D:displayname/></D:prop>\
     <D:literal>en</D:literal></D:language-matches></D:or></D:and></D:where>\
     <D:orderby><D:order caseless=\"no\"><D:prop><D:getcontentlength/></D:prop>\
     <D:descending/></D:order><D:order><D:score/></D:order></D:orderby><D:limit>\
     <D:nresults>100</D:nresults></D:limit></D:basicsearch></D:searchrequest>",
    "<D:query-schema-discovery xmlns:D=\"DAV:\"><D:basicsearch><D:from><D:scope>\
     <D:href>/</D:href><D:depth>1</D:depth></D:scope></D:from></D:basicsearch>\
     </D:query-schema-discovery>",
    "<D:multistatus xmlns:D=\"DAV:\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">\
     <D:response><D:href>http://example.org/</D:href><D:status>HTTP/1.1 200 OK\
     </D:status><D:query-schema><D:basicsearchschema><D:properties><D:propdesc>\
     <D:prop><D:getcontentlength/></D:prop><D:datatype><xs:nonNegativeInteger/>\
     </D:datatype><D:searchable/><D:selectable/><D:sortable/></D:propdesc>\
     <D:propdesc><D:any-other-property/><D:caseless/></D:propdesc></D:properties>\
     <D:operators><D:opdesc allow-pcdata=\"yes\"><D:like/><D:operand-property/>\
     <D:operand-literal/></D:opdesc></D:operators></D:basicsearchschema>\
     </D:query-schema></D:response></D:multistatus>",
    "<D:supported-query-grammar-set xmlns:D=\"DAV:\"><D:supported-query-grammar>\
     <D:grammar><D:basicsearch/></D:grammar></D:supported-query-grammar>\
     </D:supported-query-grammar-set>",
    // RFC 8144 §2.1: a PROPFIND answer with properties not found.
    "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/a</D:href><D:propstat>\
     <D:prop><D:getetag>\"1\"</D:getetag></D:prop><D:status>HTTP/1.1 200 OK\
     </D:status></D:propstat><D:propstat><D:prop><D:x/></D:prop>\
     <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response>\
     <D:response><D:href>/b</D:href><D:status>HTTP/1.1 403 Forbidden</D:status>\
     </D:response></D:multistatus>",
    // RFC 3744 §5.5, §5.6, §5.3, §9, §7.1.1.
    "<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/p/alice</D:href>\
     </D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege>\
     <D:write/></D:privilege></D:grant></D:ace><D:ace><D:invert><D:principal>\
     <D:property><D:owner/></D:property></D:principal></D:invert><D:deny>\
     <D:privilege><D:all/></D:privilege></D:deny><D:protected/></D:ace><D:ace>\
     <D:principal><D:authenticated/></D:principal><D:grant><D:privilege>\
     <D:read-acl/></D:privilege></D:grant><D:inherited><D:href>/top</D:href>\
     </D:inherited></D:ace></D:acl>",
    "<D:acl-restrictions xmlns:D=\"DAV:\"><D:grant-only/><D:no-invert/>\
     <D:required-principal><D:all/><D:property><D:owner/></D:property>\
     </D:required-principal></D:acl-restrictions>",
    "<D:supported-privilege-set xmlns:D=\"DAV:\"><D:supported-privilege>\
     <D:privilege><D:all/></D:privilege><D:abstract/><D:description xml:lang=\"en\">\
     Any operation</D:description><D:supported-privilege><D:privilege><D:read/>\
     </D:privilege><D:description>Read</D:description></D:supported-privilege>\
     <D:supported-privilege><D:privilege><D:write/></D:privilege><D:description>\
     Write</D:description><D:supported-privilege><D:privilege><D:bind/>\
     </D:privilege><D:description>Bind</D:description></D:supported-privilege>\
     </D:supported-privilege></D:supported-privilege></D:supported-privilege-set>",
    "<D:acl-principal-prop-set xmlns:D=\"DAV:\"><D:prop><D:displayname/></D:prop>\
     </D:acl-principal-prop-set>",
    "<D:principal-match xmlns:D=\"DAV:\"><D:principal-property><D:owner/>\
     </D:principal-property><D:prop><D:displayname/></D:prop></D:principal-match>",
    "<D:principal-property-search xmlns:D=\"DAV:\"><D:property-search><D:prop>\
     <D:displayname/></D:prop><D:match>doE</D:match></D:property-search><D:prop>\
     <D:displayname/></D:prop><D:apply-to-principal-collection-set/>\
     </D:principal-property-search>",
    "<D:principal-search-property-set xmlns:D=\"DAV:\"><D:principal-search-property>\
     <D:prop><D:displayname/></D:prop><D:description xml:lang=\"en\">Full name\
     </D:description></D:principal-search-property></D:principal-search-property-set>",
    "<D:error xmlns:D=\"DAV:\"><D:need-privileges><D:resource><D:href>/a</D:href>\
     <D:privilege><D:read/></D:privilege></D:resource></D:need-privileges></D:error>",
    "<D:group-member-set xmlns:D=\"DAV:\"><D:href>/p/a</D:href><D:href>/p/b</D:href>\
     </D:group-member-set>",
    "<D:current-user-privilege-set xmlns:D=\"DAV:\"><D:privilege><D:read/>\
     </D:privilege></D:current-user-privilege-set>",
    // RFC 3253 §4.3, §4.4, §3.5, §7.1, §8.2, §3.7, §3.8, §5.3, §3.1.
    "<D:checkout xmlns:D=\"DAV:\"><D:fork-ok/><D:apply-to-version/><D:unreserved/>\
     <D:activity-set><D:href>/act/1</D:href></D:activity-set></D:checkout>",
    "<D:checkin xmlns:D=\"DAV:\"><D:keep-checked-out/><D:fork-ok/></D:checkin>",
    "<D:version-control xmlns:D=\"DAV:\"><D:version><D:href>/his/1/ver/2</D:href>\
     </D:version></D:version-control>",
    "<D:update xmlns:D=\"DAV:\"><D:label-name>tested</D:label-name><D:prop>\
     <D:displayname/></D:prop></D:update>",
    "<D:label xmlns:D=\"DAV:\"><D:set><D:label-name>  released </D:label-name>\
     </D:set></D:label>",
    "<D:options xmlns:D=\"DAV:\"><D:version-history-collection-set/>\
     <D:activity-collection-set/></D:options>",
    "<D:options-response xmlns:D=\"DAV:\"><D:version-history-collection-set>\
     <D:href>/his/</D:href></D:version-history-collection-set>\
     <D:workspace-collection-set/></D:options-response>",
    "<D:version-tree xmlns:D=\"DAV:\"><D:prop><D:version-name/></D:prop>\
     </D:version-tree>",
    "<D:locate-by-history xmlns:D=\"DAV:\"><D:version-history-set>\
     <D:href>/his/1</D:href></D:version-history-set><D:prop><D:version-history/>\
     </D:prop></D:locate-by-history>",
    "<D:auto-version xmlns:D=\"DAV:\"><D:checkout-checkin/></D:auto-version>",
    "<D:checkout-fork xmlns:D=\"DAV:\"><D:discouraged/></D:checkout-fork>",
    "<D:supported-method-set xmlns:D=\"DAV:\"><D:supported-method name=\"CHECKOUT\"/>\
     <D:supported-method name=\"VERSION-CONTROL\"/></D:supported-method-set>",
    // RFC 3253 §11.1, §12.6, §11.3, §12.7, §13.6, §14.1.
    "<D:merge xmlns:D=\"DAV:\"><D:source><D:href>/act/1</D:href></D:source>\
     <D:no-auto-merge/><D:fork-ok/><D:prop><D:checked-in/></D:prop></D:merge>",
    "<D:baseline-control xmlns:D=\"DAV:\"><D:baseline><D:href>/bl/1</D:href>\
     </D:baseline></D:baseline-control>",
    "<D:merge-preview-report xmlns:D=\"DAV:\"><D:update-preview><D:target>\
     <D:href>/a</D:href></D:target><D:version><D:href>/v/2</D:href></D:version>\
     </D:update-preview><D:conflict-preview><D:target><D:href>/b</D:href>\
     </D:target><D:common-ancestor><D:href>/v/1</D:href></D:common-ancestor>\
     <D:version><D:href>/v/3</D:href></D:version></D:conflict-preview>\
     <D:ignore-preview><D:version><D:href>/v/4</D:href></D:version>\
     </D:ignore-preview></D:merge-preview-report>",
    "<D:compare-baseline-report xmlns:D=\"DAV:\"><D:added-version><D:href>/v/1\
     </D:href></D:added-version><D:changed-version><D:href>/v/2</D:href>\
     <D:href>/v/3</D:href></D:changed-version></D:compare-baseline-report>",
    "<D:latest-activity-version-report xmlns:D=\"DAV:\"><D:href>/v/9</D:href>\
     </D:latest-activity-version-report>",
    "<D:version-controlled-binding-set xmlns:D=\"DAV:\">\
     <D:version-controlled-binding><D:binding-name>a</D:binding-name>\
     <D:version-history><D:href>/his/2</D:href></D:version-history>\
     </D:version-controlled-binding></D:version-controlled-binding-set>",
];

pub(crate) fn webdav_ext_xml() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for document in DOCUMENTS {
        for limits in [[0u8, 0], [0xff, 0xff]] {
            let mut seed = limits.to_vec();
            seed.extend_from_slice(document.as_bytes());
            seeds.push(seed);
        }
    }
    // A body that may be empty.
    seeds.push(b"\0\0 \r\n".to_vec());
    seeds
}

pub(crate) fn webdav_ext_fields() -> Vec<Vec<u8>> {
    [
        &b"respond-async, wait=100, return=minimal; foo=\"b\\\"ar\"; baz"[..],
        b"handling=lenient, depth-noroot, return=representation",
        b"return=minimal, odata.include-annotations=\"*\"",
        b"DAV:custom",
        b"http://example.org/ordering",
        b"before a%2fb",
        b"After  x",
        b"first",
        b"T",
        b"<DAV:basicsearch>, <http://example.org/grammar>",
        b"release%20B.3",
        b"The Beach at S%C3%A8te",
        b"  ..  ",
        b"a%E2%80%AEb",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

pub(crate) fn webdav_ext_eval() -> Vec<Vec<u8>> {
    // Deterministic bytes for each mode: any bytes make a program.
    let mut seeds = Vec::new();
    let mut state = 0x2545_f491_u32;
    for mode in 0..4u8 {
        for len in [24usize, 96, 400] {
            let mut seed = vec![mode];
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                seed.push(state.to_le_bytes()[0]);
            }
            seeds.push(seed);
        }
    }
    seeds
}
