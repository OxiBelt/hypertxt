//! The bodies and properties of the binding extensions (RFC 5842).

use alloc::string::String;
use alloc::vec::Vec;

use super::body::{BodyError, expect, href, parse_root, required, text_element, value_text};
use super::xml::{Element, Limits, Name, Node};

/// A `BIND` or `REBIND` request body (RFC 5842 §4, §6): bind `segment`
/// in the request collection to the resource at `href`, which for
/// `REBIND` loses its old binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    /// The path segment of the new binding, percent-encoded as in a URI
    /// (RFC 5842 §3.2, RFC 3986 §3.3). A parsed segment is a non-empty
    /// sequence of `pchar` and neither `.` nor `..`, so it never contains
    /// `/`; a server still decodes it and checks the result before using
    /// it as a file name.
    pub segment: String,
    /// The resource to bind.
    pub href: String,
}

impl Bind {
    /// Parses a `DAV:bind` body.
    pub fn parse_bind(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "bind")?, "bind")
    }

    /// Parses a `DAV:rebind` body.
    pub fn parse_rebind(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "rebind")?, "rebind")
    }

    fn from_element(element: &Element, local: &'static str) -> Result<Self, BodyError> {
        expect(element, local)?;
        let href = value_text(required(element, "href")?);
        if href.is_empty() {
            return Err(BodyError::Invalid("href"));
        }
        Ok(Self {
            segment: segment(element)?,
            href,
        })
    }

    /// The `DAV:bind` element.
    pub fn to_bind(&self) -> Element {
        self.to_element("bind")
    }

    /// The `DAV:rebind` element.
    pub fn to_rebind(&self) -> Element {
        self.to_element("rebind")
    }

    fn to_element(&self, local: &'static str) -> Element {
        Element::new(Name::dav(local))
            .with_child(text_element("segment", self.segment.as_str()))
            .with_child(href(self.href.as_str()))
    }
}

/// The `DAV:segment` of `element`, checked with [`is_segment`].
fn segment(element: &Element) -> Result<String, BodyError> {
    let segment = value_text(required(element, "segment")?);
    if !is_segment(&segment) {
        return Err(BodyError::Invalid("segment"));
    }
    Ok(segment)
}

/// Whether `segment` is a non-empty path segment of `pchar`s (RFC 3986
/// §3.3: unreserved and sub-delimiter characters, `:`, `@` and valid
/// percent-encodings) other than the dot segments `.` and `..`.
pub fn is_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    if bytes.is_empty() || segment == "." || segment == ".." {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = |j: usize| bytes.get(j).is_some_and(u8::is_ascii_hexdigit);
                if !hex(i + 1) || !hex(i + 2) {
                    return false;
                }
                i += 3;
                continue;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => {}
            b'-' | b'.' | b'_' | b'~' => {}
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' => {}
            b':' | b'@' => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

/// Parses an `UNBIND` request body, `DAV:unbind` (RFC 5842 §5), and
/// returns the segment to unbind from the request collection.
pub fn parse_unbind(body: &[u8], limits: &Limits) -> Result<String, BodyError> {
    let element = parse_root(body, limits, "unbind")?;
    segment(&element)
}

/// The `DAV:unbind` element for `segment`.
pub fn unbind_element(segment: &str) -> Element {
    Element::new(Name::dav("unbind")).with_child(text_element("segment", segment))
}

/// The `DAV:resource-id` property value (RFC 5842 §3.1): a URI that
/// names the resource whatever its bindings.
pub fn resource_id_element(uri: &str) -> Element {
    Element::new(Name::dav("resource-id")).with_child(href(uri))
}

/// Reads a `DAV:resource-id` property.
pub fn resource_id(element: &Element) -> Result<String, BodyError> {
    expect(element, "resource-id")?;
    Ok(value_text(required(element, "href")?))
}

/// A binding to a resource, as `DAV:parent-set` lists them (RFC 5842
/// §3.2): the collection and the segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parent {
    /// The collection.
    pub href: String,
    /// The segment of the binding in it.
    pub segment: String,
}

/// Reads a `DAV:parent-set` property.
pub fn parent_set(element: &Element) -> Result<Vec<Parent>, BodyError> {
    expect(element, "parent-set")?;
    element
        .elements()
        .filter(|e| e.name.is_dav("parent"))
        .map(|parent| {
            Ok(Parent {
                href: value_text(required(parent, "href")?),
                segment: value_text(required(parent, "segment")?),
            })
        })
        .collect()
}

/// The `DAV:parent-set` property for `parents`.
pub fn parent_set_element(parents: &[Parent]) -> Element {
    let mut element = Element::new(Name::dav("parent-set"));
    for parent in parents {
        let entry = Element::new(Name::dav("parent"))
            .with_child(href(parent.href.as_str()))
            .with_child(text_element("segment", parent.segment.as_str()));
        element.children.push(Node::Element(entry));
    }
    element
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webdav::xml;

    #[test]
    fn bind_bodies() {
        // RFC 5842 §4.1.
        let body = "<?xml version='1.0' encoding='utf-8' ?>\
            <D:bind xmlns:D='DAV:'><D:segment>bar.html</D:segment>\
            <D:href>http://www.example.com/foo.html</D:href></D:bind>";
        let bind = Bind::parse_bind(body.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(bind.segment, "bar.html");
        assert_eq!(bind.href, "http://www.example.com/foo.html");
        let xml = bind.to_bind().to_document().unwrap();
        assert_eq!(
            Bind::parse_bind(xml.as_bytes(), &Limits::DEFAULT),
            Ok(bind.clone())
        );
        assert!(Bind::parse_rebind(xml.as_bytes(), &Limits::DEFAULT).is_err());
        let rebind = bind.to_rebind().to_document().unwrap();
        assert_eq!(
            Bind::parse_rebind(rebind.as_bytes(), &Limits::DEFAULT),
            Ok(bind)
        );
        let unbind = unbind_element("CollY").to_document().unwrap();
        assert_eq!(
            parse_unbind(unbind.as_bytes(), &Limits::DEFAULT).as_deref(),
            Ok("CollY")
        );
        for bad in [" ", "a/b", ".", "..", "a b", "%2", "%zz", "\u{e9}"] {
            let body = alloc::format!("<unbind xmlns='DAV:'><segment>{bad}</segment></unbind>");
            assert!(
                parse_unbind(body.as_bytes(), &Limits::DEFAULT).is_err(),
                "{bad}"
            );
        }
        for good in ["a%2Fb", "...", "x:y@z", "%C3%A9", "a!$&'()*+,;="] {
            assert!(is_segment(good), "{good}");
        }
        let no_href = "<bind xmlns='DAV:'><segment>a</segment><href/></bind>";
        assert!(Bind::parse_bind(no_href.as_bytes(), &Limits::DEFAULT).is_err());
    }

    #[test]
    fn properties() {
        let id = resource_id_element("urn:uuid:2f0b4c5e-0000-0000-0000-000000000001");
        assert_eq!(
            resource_id(&id).as_deref(),
            Ok("urn:uuid:2f0b4c5e-0000-0000-0000-000000000001")
        );
        let parents = alloc::vec![
            Parent {
                href: String::from("http://www.example.com/CollX"),
                segment: String::from("bar.html"),
            },
            Parent {
                href: String::from("http://www.example.com/CollY"),
                segment: String::from("foo.html"),
            },
        ];
        let xml = parent_set_element(&parents).to_xml().unwrap();
        let parsed = xml::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(parent_set(&parsed), Ok(parents));
    }
}
