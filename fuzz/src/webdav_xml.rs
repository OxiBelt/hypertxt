//! `webdav_xml`: the XML parser of WebDAV and the request and response
//! bodies read from its trees.
//!
//! A limits selector byte comes first (the defaults, or small limits the
//! fuzzer can reach), then a document. A parsed tree written with
//! `to_document` parses again, with the same limits, to an equal tree.
//! Every body reader given the tree either refuses it or reads a value
//! whose element, written and read again, gives the same value.

use hypertxt_core::webdav::xml::{self, Element, Limits};
use hypertxt_core::webdav::{
    Bind, Condition, LockDiscovery, LockInfo, MultiStatus, PropFind, PropPatch, SupportedLock,
    parse_unbind, unbind_element,
};

/// The `webdav_xml` fuzz target.
pub fn webdav_xml(data: &[u8]) {
    let Some((&selector, document)) = data.split_first() else {
        return;
    };
    let limits = limits(selector);
    let Ok(tree) = xml::parse(document, &limits) else {
        return;
    };
    let written = tree.to_document().expect("a parsed tree can be written");
    let again = xml::parse(written.as_bytes(), &limits).expect("a written tree parses");
    assert_eq!(again, tree, "{written}");
    bodies(&tree, &limits);
}

/// Small limits when the top bit of `selector` is set.
fn limits(selector: u8) -> Limits {
    let mut limits = Limits::DEFAULT;
    if selector & 0x80 != 0 {
        limits.max_depth = usize::from(selector & 0x07) + 1;
        limits.max_elements = usize::from(selector & 0x3f) + 1;
        limits.max_attributes = usize::from(selector & 0x03);
        limits.max_namespaces = usize::from(selector >> 4 & 0x03) + 1;
        limits.max_namespace_len = usize::from(selector & 0x1f) + 1;
    }
    limits
}

/// Reads `tree` as every body, and checks that what is read survives
/// being written as an element and read again.
fn bodies(tree: &Element, limits: &Limits) {
    if let Ok(body) = PropFind::from_element(tree) {
        assert_eq!(PropFind::from_element(&body.to_element()), Ok(body));
    }
    if let Ok(body) = PropPatch::from_element(tree) {
        let element = PropPatch::to_element(&body);
        assert_eq!(PropPatch::from_element(&element), Ok(body));
    }
    if let Ok(body) = LockInfo::from_element(tree) {
        assert_eq!(LockInfo::from_element(&body.to_element()), Ok(body));
    }
    if let Ok(body) = LockDiscovery::from_element(tree) {
        assert_eq!(LockDiscovery::from_element(&body.to_element()), Ok(body));
    }
    if let Ok(body) = SupportedLock::from_element(tree) {
        assert_eq!(SupportedLock::from_element(&body.to_element()), Ok(body));
    }
    if let Ok(body) = MultiStatus::from_element(tree) {
        let element = body
            .to_element()
            .expect("a read multistatus can be written");
        assert_eq!(MultiStatus::from_element(&element), Ok(body));
    }
    let conditions = Condition::from_error(tree);
    if !conditions.is_empty() {
        let element = Condition::to_error(&conditions);
        assert_eq!(Condition::from_error(&element), conditions);
    }
    // The BIND bodies are read from documents; write the tree back to
    // give them one.
    let Ok(document) = tree.to_document() else {
        return;
    };
    let document = document.as_bytes();
    if let Ok(bind) = Bind::parse_bind(document, limits) {
        reread(&bind.to_bind(), |doc| Bind::parse_bind(doc, limits), &bind);
    }
    if let Ok(bind) = Bind::parse_rebind(document, limits) {
        reread(
            &bind.to_rebind(),
            |doc| Bind::parse_rebind(doc, limits),
            &bind,
        );
    }
    if let Ok(segment) = parse_unbind(document, limits) {
        reread(
            &unbind_element(&segment),
            |doc| parse_unbind(doc, limits),
            &segment,
        );
    }
}

/// Writes `element` as a document and reads it with `read`, which must
/// give `expected`.
fn reread<T, E>(element: &Element, read: impl Fn(&[u8]) -> Result<T, E>, expected: &T)
where
    T: PartialEq + core::fmt::Debug,
    E: core::fmt::Debug,
{
    let document = element
        .to_document()
        .expect("a body element can be written");
    let value = read(document.as_bytes()).expect("a written body reads back");
    assert_eq!(&value, expected, "{document}");
}
