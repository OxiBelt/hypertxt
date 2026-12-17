//! `POST` to add members to WebDAV collections (RFC 5995), without I/O.
//!
//! A collection advertises an "Add-Member" URI in its protected
//! `DAV:add-member` property ([`add_member_element`], [`add_member`]): a
//! `POST` to that URI stores the request content as a new internal member
//! of the collection, whose URI the server chooses and returns in
//! `Location` with 201 (Created). The URI may be the collection's own,
//! and must be on the same server (§3.1). The preconditions of `PUT` in
//! the collection apply to such a `POST` too.
//!
//! A client may suggest a name in the `Slug` field of AtomPub (RFC 5023
//! §9.7, §3.3 here): [`decode_slug`] and [`encode_slug`]. A collection
//! that only takes members named by the server refuses `PUT` (and other
//! ways to name a new member) with [`ALLOW_CLIENT_DEFINED_URI`], which may
//! name the Add-Member URI ([`client_defined_uri_error`],
//! [`add_member_from_error`]).
//!
//! `PROPFIND` with `DAV:allprop` should not return `DAV:add-member`, and
//! servers must list it in `DAV:supported-live-property-set` (§3.2.1).

use alloc::string::String;
use alloc::vec::Vec;

use crate::webdav::body::{BodyError, expect, href, required, value_text};
use crate::webdav::xml::{Element, Name};

/// `DAV:add-member` (RFC 5995 §3.2.1), a protected property of
/// collections.
pub const ADD_MEMBER: Name = Name::dav("add-member");
/// `DAV:allow-client-defined-uri` (RFC 5995 §4.1): the server lets
/// clients choose the last path segment of new resources.
pub const ALLOW_CLIENT_DEFINED_URI: Name = Name::dav("allow-client-defined-uri");

/// The `DAV:add-member` property value for `uri`.
pub fn add_member_element(uri: &str) -> Element {
    Element::new(ADD_MEMBER).with_child(href(uri))
}

/// Reads a `DAV:add-member` property value: its URI.
pub fn add_member(element: &Element) -> Result<String, BodyError> {
    expect(element, "add-member")?;
    let uri = value_text(required(element, "href")?);
    if uri.is_empty() {
        return Err(BodyError::Invalid("href"));
    }
    Ok(uri)
}

/// The `DAV:error` body of a refused request that named a new member
/// (RFC 5995 §4.1), with the collection's Add-Member URI if given.
pub fn client_defined_uri_error(add_member_uri: Option<&str>) -> Element {
    let mut condition = Element::new(ALLOW_CLIENT_DEFINED_URI);
    if let Some(uri) = add_member_uri {
        condition = condition.with_child(add_member_element(uri));
    }
    Element::new(Name::dav("error")).with_child(condition)
}

/// The Add-Member URI in a `DAV:error` element that holds
/// `DAV:allow-client-defined-uri`, if it names one.
pub fn add_member_from_error(error: &Element) -> Option<String> {
    let condition = error.child(&ALLOW_CLIENT_DEFINED_URI)?;
    add_member(condition.child(&ADD_MEMBER)?).ok()
}

/// A path segment for a member from decoded `Slug` text: the text with
/// surrounding whitespace removed, percent-encoded so that it is one
/// segment (`/` included). Returns `None` for text that is empty, `.` or
/// `..`, or holds control characters (Unicode `Cc`), line or paragraph
/// separators, or the bidirectional and zero-width format characters
/// that can make a name display unlike what it is (such as U+202E). Other
/// format characters pass, encoded. A server still applies its own
/// naming rules, such as those of its file system, and picks another
/// name when the segment is taken (RFC 5023 §9.7 leaves the name to the
/// server).
pub fn slug_segment(slug: &str) -> Option<String> {
    let slug = slug.trim();
    if slug.is_empty() || slug == "." || slug == ".." || slug.chars().any(is_hidden) {
        return None;
    }
    Some(crate::uri::percent::encode(
        slug.as_bytes(),
        &crate::uri::percent::PATH_SEGMENT,
    ))
}

/// Whether `c` is a control character or one that hides or reorders text.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Decodes a `Slug` field value (RFC 5023 §9.7): text of printable ASCII
/// and whitespace in which `%XX` sequences encode UTF-8. Fails on other
/// bytes, a malformed `%` sequence or invalid UTF-8.
///
/// The text is the client's and is not sanitized: it can hold `/`, `..`,
/// NUL or other control characters. A server that builds a member's name
/// from it must not use it as a path segment or file name directly; see
/// [`slug_segment`].
pub fn decode_slug(value: &[u8]) -> Option<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b'%' => {
                let hi = hex(*value.get(i + 1)?)?;
                let lo = hex(*value.get(i + 2)?)?;
                bytes.push(hi << 4 | lo);
                i += 3;
                continue;
            }
            b @ (0x20..=0x7e | b'\t') => bytes.push(b),
            _ => return None,
        }
        i += 1;
    }
    String::from_utf8(bytes).ok()
}

/// Encodes `slug` for the `Slug` field (RFC 5023 §9.7): `%` and every
/// byte outside printable ASCII is percent-encoded.
pub fn encode_slug(slug: &str) -> String {
    let mut out = String::with_capacity(slug.len());
    for &b in slug.as_bytes() {
        if (0x20..0x7f).contains(&b) && b != b'%' {
            out.push(char::from(b));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webdav::xml::{self, Limits};

    #[test]
    fn property() {
        // RFC 5995 §3.2.2.
        let body =
            "<add-member xmlns='DAV:'>\n  <href>/collection;add-member/</href>\n</add-member>";
        let element = xml::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(
            add_member(&element).as_deref(),
            Ok("/collection;add-member/")
        );
        assert_eq!(add_member_element("/c/"), {
            let xml = add_member_element("/c/").to_xml().unwrap();
            xml::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap()
        });
        for bad in [
            "<add-member xmlns='DAV:'/>",
            "<add-member xmlns='DAV:'><href/></add-member>",
        ] {
            let element = xml::parse(bad.as_bytes(), &Limits::DEFAULT).unwrap();
            assert!(add_member(&element).is_err(), "{bad}");
        }
    }

    #[test]
    fn errors() {
        // RFC 5995 §4.2.
        let body = "<error xmlns='DAV:'><allow-client-defined-uri><add-member>\
            <href>/collection;add-member/</href></add-member></allow-client-defined-uri></error>";
        let element = xml::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(
            add_member_from_error(&element).as_deref(),
            Some("/collection;add-member/")
        );
        let written = client_defined_uri_error(Some("/collection;add-member/"));
        assert_eq!(
            add_member_from_error(&written),
            add_member_from_error(&element)
        );
        let bare = client_defined_uri_error(None);
        assert_eq!(add_member_from_error(&bare), None);
        let conditions = crate::webdav::Condition::from_error(&bare);
        assert_eq!(conditions[0].name, ALLOW_CLIENT_DEFINED_URI);
    }

    #[test]
    fn slugs() {
        assert_eq!(
            decode_slug(b"Sample Title").as_deref(),
            Some("Sample Title")
        );
        assert_eq!(
            decode_slug(b"caf%C3%A9 %25").as_deref(),
            Some("caf\u{e9} %")
        );
        for bad in [&b"%"[..], b"%4", b"%zz", b"a\x7f", b"\xc3\xa9", b"%C3"] {
            assert_eq!(decode_slug(bad), None, "{bad:?}");
        }
        assert_eq!(encode_slug("caf\u{e9} 100%"), "caf%C3%A9 100%25");
        assert_eq!(
            decode_slug(encode_slug("x\ny").as_bytes()).as_deref(),
            Some("x\ny")
        );
    }

    #[test]
    fn slug_segments() {
        assert_eq!(
            slug_segment(" caf\u{e9} a/b ").as_deref(),
            Some("caf%C3%A9%20a%2Fb")
        );
        assert_eq!(slug_segment("..a").as_deref(), Some("..a"));
        for bad in [
            "",
            "  ",
            ".",
            "..",
            " .. ",
            "a\0b",
            "a\ny",
            "\u{85}",
            "a\u{202E}b",
            "\u{2028}",
            "\u{FEFF}a",
        ] {
            assert_eq!(slug_segment(bad), None, "{bad:?}");
        }
    }
}
