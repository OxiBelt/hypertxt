use alloc::string::String;

use super::*;
use crate::webdav::{MultiStatus, Outcome};

const LIMITS: Limits = Limits::DEFAULT;

#[test]
fn rfc_bodies() {
    // RFC 4437 §6.1.
    let body = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
        <D:mkredirectref xmlns:D=\"DAV:\">\
          <D:reftarget><D:href>/i-d/draft-webdav-protocol-08.txt</D:href></D:reftarget>\
        </D:mkredirectref>";
    let request = MkRedirectRef::parse(body.as_bytes(), &LIMITS).unwrap();
    assert_eq!(request.target, "/i-d/draft-webdav-protocol-08.txt");
    assert_eq!(request.lifetime, None);
    assert_eq!(request.effective_lifetime(), Lifetime::Temporary);
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(MkRedirectRef::parse(xml.as_bytes(), &LIMITS), Ok(request));
    // RFC 4437 §7.1.
    let body = "<D:updateredirectref xmlns:D=\"DAV:\">\
          <D:reftarget><D:href>http://example.org/x</D:href></D:reftarget>\
          <D:redirect-lifetime><D:permanent/></D:redirect-lifetime>\
        </D:updateredirectref>";
    let update = UpdateRedirectRef::parse(body.as_bytes(), &LIMITS).unwrap();
    assert_eq!(update.target.as_deref(), Some("http://example.org/x"));
    assert_eq!(update.lifetime, Some(Lifetime::Permanent));
    let xml = update.to_element().to_document().unwrap();
    assert_eq!(
        UpdateRedirectRef::parse(xml.as_bytes(), &LIMITS),
        Ok(update)
    );
    let empty = UpdateRedirectRef::parse(b"<updateredirectref xmlns='DAV:'/>", &LIMITS);
    assert_eq!(empty, Ok(UpdateRedirectRef::default()));
}

#[test]
fn invalid_bodies() {
    for bad in [
        "<mkredirectref xmlns='DAV:'/>",
        "<mkredirectref xmlns='DAV:'><reftarget><href/></reftarget></mkredirectref>",
        "<mkredirectref xmlns='DAV:'><reftarget><href>a b</href></reftarget></mkredirectref>",
        "<mkredirectref xmlns='DAV:'><reftarget><href>#x</href></reftarget></mkredirectref>",
        "<mkredirectref xmlns='DAV:'><reftarget><href>/a</href></reftarget>\
         <redirect-lifetime/></mkredirectref>",
        "<mkredirectref xmlns='DAV:'><reftarget><href>/a</href></reftarget>\
         <redirect-lifetime><permanent/><temporary/></redirect-lifetime></mkredirectref>",
        "<mkredirectref xmlns='DAV:'><reftarget><href>/a</href></reftarget>\
         <reftarget><href>/b</href></reftarget></mkredirectref>",
    ] {
        assert!(
            MkRedirectRef::parse(bad.as_bytes(), &LIMITS).is_err(),
            "{bad}"
        );
    }
    assert!(
        UpdateRedirectRef::parse(
            b"<updateredirectref xmlns='DAV:'><reftarget/></updateredirectref>",
            &LIMITS
        )
        .is_err()
    );
}

#[test]
fn fields_and_redirections() {
    assert_eq!(parse_apply_to_redirect_ref(b"T"), Ok(true));
    assert_eq!(parse_apply_to_redirect_ref(b" F "), Ok(false));
    assert_eq!(parse_apply_to_redirect_ref(b"t"), Ok(true));
    assert_eq!(parse_apply_to_redirect_ref(b"f"), Ok(false));
    for bad in [&b""[..], b"TRUE", b"x"] {
        assert!(parse_apply_to_redirect_ref(bad).is_err());
    }
    assert!(!applies_to_members(&Method::PROPFIND, false));
    assert!(applies_to_members(&Method::REPORT, true));
    assert!(applies_to_members(&Method::COPY, false));
    assert!(applies_to_members(&Method::DELETE, false));
    // §10.1: the relative target resolves against the reference's URI.
    assert_eq!(
        resolve_target(
            "statistics/population/1997.html",
            "http://example.com/geog/stats.html"
        )
        .as_deref(),
        Some("http://example.com/geog/statistics/population/1997.html")
    );
    assert_eq!(resolve_target("/a", "/relative"), None);
    // §11: /x/ targets /a/, request /x/y/z.html.
    assert_eq!(
        location_with_remainder("http://example.com/a/", "/y/z.html"),
        "http://example.com/a/y/z.html"
    );
    assert_eq!(location_with_remainder("http://e/a", ""), "http://e/a");
    assert_eq!(location_with_remainder("http://e/a", "b"), "http://e/a/b");
    assert_eq!(
        location_with_remainder("http://e/a?x#f", "/b"),
        "http://e/a/b?x#f"
    );
    assert_eq!(
        location_with_remainder("http://e/a/?x", ""),
        "http://e/a/?x"
    );
    assert_eq!(location_with_remainder("http://e/a", "?q"), "http://e/a?q");
    assert_eq!(
        location_with_remainder("http://e/a?x", "/b?q"),
        "http://e/a/b?q"
    );
    assert_eq!(
        location_with_remainder("http://e/a?x", "/b"),
        "http://e/a/b?x"
    );
    let head = redirect_head("http://e/a", "a").unwrap();
    assert_eq!(
        head.get(&HeaderName::LOCATION).unwrap().as_bytes(),
        b"http://e/a"
    );
    assert_eq!(
        head.get(&HeaderName::REDIRECT_REF).unwrap().as_bytes(),
        b"a"
    );
    assert!(redirect_head("http://e/\r\n", "a").is_none());
    assert_eq!(Lifetime::Permanent.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(REDIRECTREFS.to_string(), "redirectrefs");
}

#[test]
fn multistatus_response() {
    // RFC 4437 §8.1.
    let response = redirect_response(
        String::from("/MyCollection/nunavut"),
        Lifetime::Temporary,
        String::from("http://example.ca/art/inuit/"),
    );
    let body = MultiStatus {
        responses: alloc::vec![response],
        description: None,
    };
    let xml = body.to_element().unwrap().to_document().unwrap();
    let parsed = MultiStatus::parse(xml.as_bytes(), &LIMITS).unwrap();
    assert_eq!(
        parsed.responses[0].outcome,
        Outcome::Status(StatusCode::FOUND)
    );
    assert_eq!(
        parsed.responses[0].location.as_deref(),
        Some("http://example.ca/art/inuit/")
    );
    for lifetime in [Lifetime::Permanent, Lifetime::Temporary] {
        assert_eq!(Lifetime::from_element(&lifetime.to_element()), Ok(lifetime));
    }
    assert_eq!(
        reftarget(&reftarget_element("http://example.ca/art/inuit/")).as_deref(),
        Ok("http://example.ca/art/inuit/")
    );
    // A property value may hold any relative reference; only requests
    // are held to the server's policy.
    assert_eq!(reftarget(&reftarget_element("#x")).as_deref(), Ok("#x"));
    assert_eq!(reftarget(&reftarget_element("")).as_deref(), Ok(""));
    assert!(reftarget(&reftarget_element("a b")).is_err());
}
