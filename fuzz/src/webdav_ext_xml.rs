//! `webdav_ext_xml`: the request and response bodies and property values
//! of the WebDAV extensions, read from parsed trees.
//!
//! As in `webdav_xml`, two limits bytes come first, then a document. The
//! parsed tree and its first child elements go to every element reader of
//! the extensions (reports, extended `MKCOL`, Add-Member, quotas, ordered
//! collections, redirect references, `SEARCH`, access control and
//! versioning); the document goes to the readers that only take bytes,
//! when its root is theirs. What a reader accepts, written back with its
//! writer, reads again to an equal value: for the readers of documents
//! through the written document, with the same limits. Making a parsed
//! `DAV:multistatus` minimal (RFC 8144) is idempotent, leaves no 404
//! property and writes an answer that reads back.

mod acl;
mod search;
mod versioning;

use core::fmt::Debug;

use whitetext_core::StatusCode;
use whitetext_core::webdav::report::{ExpandProperty, SupportedReportSet};
use whitetext_core::webdav::xml::{self, Element, Limits};
use whitetext_core::webdav::{MultiStatus, Outcome};
use whitetext_core::webdav_add_member::{
    add_member, add_member_element, add_member_from_error, client_defined_uri_error,
};
use whitetext_core::webdav_mkcol::{ExtendedMkcol, MKCOL, MKCOL_RESPONSE, MkcolResponse};
use whitetext_core::webdav_ordering::{OrderPatch, Position, ordering_type, ordering_type_element};
use whitetext_core::webdav_prefer::{minimize, proppatch_succeeded};
use whitetext_core::webdav_quota::{bytes_element, parse_bytes};
use whitetext_core::webdav_redirectref::{
    Lifetime, MkRedirectRef, UpdateRedirectRef, is_legal_target, reftarget, reftarget_element,
};

use crate::input::Input;
use crate::webdav_xml::{limits, reread};

/// The child elements of the root that are read as values too: property
/// values sit one level down in most bodies.
const MAX_CHILDREN: usize = 16;

/// The `webdav_ext_xml` fuzz target.
pub fn webdav_ext_xml(data: &[u8]) {
    let mut input = Input::new(data);
    let limits = limits(input.byte(), input.byte());
    let document = input.rest();
    // The bodies that may be empty read whitespace as their defaults.
    versioning::empty_bodies(document, &limits);
    let Ok(tree) = xml::parse(document, &limits) else {
        return;
    };
    for element in core::iter::once(&tree).chain(tree.elements().take(MAX_CHILDREN)) {
        elements(element, &limits);
        search::elements(element);
        acl::elements(element);
        versioning::elements(element);
    }
    documents(&tree, document, &limits);
    search::documents(&tree, document, &limits);
    acl::documents(&tree, document, &limits);
    versioning::documents(&tree, document, &limits);
}

/// `value`, written as `element` and read with `read`, comes back equal.
fn back<T, E>(value: &T, element: &Element, read: impl FnOnce(&Element) -> Result<T, E>)
where
    T: PartialEq + Debug,
    E: Debug,
{
    match read(element) {
        Ok(again) => assert_eq!(&again, value, "{element:?}"),
        Err(error) => panic!("{value:?} written as {element:?} reads as {error:?}"),
    }
}

/// Whether the root of the document is `DAV:<local>`, so that a reader
/// of documents with that root may accept it.
fn rooted(tree: &Element, local: &str) -> bool {
    tree.name.is_dav(local)
}

/// The element readers of the reports, extended `MKCOL`, Add-Member,
/// quotas, ordered collections, redirect references and RFC 8144.
fn elements(element: &Element, limits: &Limits) {
    if let Ok(report) = ExpandProperty::from_element(element, limits) {
        back(&report, &report.to_element(), |e| {
            ExpandProperty::from_element(e, limits)
        });
    }
    if let Ok(set) = SupportedReportSet::from_element(element) {
        back(&set, &set.to_element(), SupportedReportSet::from_element);
    }
    // The reader takes the root name, so the element's own name too.
    for root in [&MKCOL, &element.name] {
        if let Ok(mkcol) = ExtendedMkcol::from_element(element, root) {
            let written = mkcol.to_element_as(root.clone());
            back(&mkcol, &written, |e| ExtendedMkcol::from_element(e, root));
        }
    }
    if let Ok(response) = MkcolResponse::from_element(element, &element.name) {
        let written = response
            .to_element_as(element.name.clone())
            .expect("a read response has a propstat");
        back(&response, &written, |e| {
            MkcolResponse::from_element(e, &element.name)
        });
    }
    if let Ok(uri) = add_member(element) {
        assert!(!uri.is_empty());
        back(&uri, &add_member_element(&uri), add_member);
    }
    if let Some(uri) = add_member_from_error(element) {
        let written = client_defined_uri_error(Some(&uri));
        assert_eq!(add_member_from_error(&written).as_ref(), Some(&uri));
    }
    if let Ok(bytes) = parse_bytes(element) {
        back(
            &bytes,
            &bytes_element(element.name.clone(), bytes),
            parse_bytes,
        );
    }
    ordering(element);
    redirect(element);
    minimal(element);
}

/// The ordered collections of RFC 3648.
fn ordering(element: &Element) {
    if let Ok(patch) = OrderPatch::from_element(element) {
        back(&patch, &patch.to_element(), OrderPatch::from_element);
    }
    if let Ok(position) = Position::from_element(element) {
        back(&position, &position.to_element(), Position::from_element);
        // The segments of the body are those of the field.
        assert_eq!(
            Position::parse(position.to_value().as_bytes()),
            Ok(position)
        );
    }
    if let Ok(uri) = ordering_type(element) {
        back(&uri, &ordering_type_element(&uri), ordering_type);
    }
}

/// The redirect references of RFC 4437, as values.
fn redirect(element: &Element) {
    if let Ok(lifetime) = Lifetime::from_element(element) {
        back(&lifetime, &lifetime.to_element(), Lifetime::from_element);
    }
    if let Ok(target) = reftarget(element) {
        back(&target, &reftarget_element(&target), reftarget);
    }
}

/// `return=minimal` on a `PROPFIND` or `REPORT` answer (RFC 8144 §2.1).
fn minimal(element: &Element) {
    let Ok(mut answer) = MultiStatus::from_element(element) else {
        return;
    };
    minimize(&mut answer);
    for response in &answer.responses {
        if let Outcome::PropStat(propstats) = &response.outcome {
            assert!(!propstats.is_empty(), "{response:?}");
            assert!(
                propstats.iter().all(|p| p.status != StatusCode::NOT_FOUND),
                "{response:?}"
            );
        }
    }
    let mut twice = answer.clone();
    minimize(&mut twice);
    assert_eq!(twice, answer);
    let written = answer
        .to_element()
        .expect("a minimal answer can be written");
    assert_eq!(MultiStatus::from_element(&written).as_ref(), Ok(&answer));
    if proppatch_succeeded(&answer) {
        let all_ok = answer.responses.iter().all(|r| match &r.outcome {
            Outcome::PropStat(propstats) => propstats.iter().all(|p| p.status == StatusCode::OK),
            Outcome::Status(_) => false,
        });
        assert!(all_ok, "{answer:?}");
    }
}

/// The readers of documents: redirect references, and the documents of
/// readers that also read elements, as a check of their parsers.
fn documents(tree: &Element, document: &[u8], limits: &Limits) {
    if rooted(tree, "mkredirectref")
        && let Ok(request) = MkRedirectRef::parse(document, limits)
    {
        assert!(is_legal_target(&request.target), "{request:?}");
        let read = |doc: &[u8]| MkRedirectRef::parse(doc, limits);
        reread(&request.to_element(), read, &request);
    }
    if rooted(tree, "updateredirectref")
        && let Ok(request) = UpdateRedirectRef::parse(document, limits)
    {
        assert!(request.target.as_deref().is_none_or(is_legal_target));
        let read = |doc: &[u8]| UpdateRedirectRef::parse(doc, limits);
        reread(&request.to_element(), read, &request);
    }
    if rooted(tree, "orderpatch") {
        let parsed = OrderPatch::parse(document, limits);
        assert_eq!(parsed, OrderPatch::from_element(tree));
    }
    if rooted(tree, "expand-property") {
        let parsed = ExpandProperty::parse(document, limits);
        assert_eq!(parsed, ExpandProperty::from_element(tree, limits));
    }
    if rooted(tree, "mkcol") {
        let parsed = ExtendedMkcol::parse(document, limits);
        assert_eq!(parsed, ExtendedMkcol::from_element(tree, &MKCOL));
    }
    if rooted(tree, "mkcol-response") {
        let parsed = MkcolResponse::parse(document, limits);
        assert_eq!(parsed, MkcolResponse::from_element(tree, &MKCOL_RESPONSE));
    }
}
