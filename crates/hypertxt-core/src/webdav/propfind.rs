//! `PROPFIND` and `PROPPATCH` request bodies (RFC 4918 §9.1, §9.2,
//! §14.19, §14.20) and the names of the live properties (§15).

use alloc::vec::Vec;

use super::body::{BodyError, expect, parse_root, required, single, with_language};
use super::xml::{Element, Limits, Name, Node};

/// The names of the properties RFC 4918 §15 and RFC 5842 §3 define.
pub mod property {
    use super::Name;

    /// `DAV:creationdate` (RFC 4918 §15.1).
    pub const CREATIONDATE: Name = Name::dav("creationdate");
    /// `DAV:displayname` (RFC 4918 §15.2).
    pub const DISPLAYNAME: Name = Name::dav("displayname");
    /// `DAV:getcontentlanguage` (RFC 4918 §15.3).
    pub const GETCONTENTLANGUAGE: Name = Name::dav("getcontentlanguage");
    /// `DAV:getcontentlength` (RFC 4918 §15.4).
    pub const GETCONTENTLENGTH: Name = Name::dav("getcontentlength");
    /// `DAV:getcontenttype` (RFC 4918 §15.5).
    pub const GETCONTENTTYPE: Name = Name::dav("getcontenttype");
    /// `DAV:getetag` (RFC 4918 §15.6).
    pub const GETETAG: Name = Name::dav("getetag");
    /// `DAV:getlastmodified` (RFC 4918 §15.7).
    pub const GETLASTMODIFIED: Name = Name::dav("getlastmodified");
    /// `DAV:lockdiscovery` (RFC 4918 §15.8).
    pub const LOCKDISCOVERY: Name = Name::dav("lockdiscovery");
    /// `DAV:resourcetype` (RFC 4918 §15.9).
    pub const RESOURCETYPE: Name = Name::dav("resourcetype");
    /// `DAV:supportedlock` (RFC 4918 §15.10).
    pub const SUPPORTEDLOCK: Name = Name::dav("supportedlock");
    /// `DAV:resource-id` (RFC 5842 §3.1).
    pub const RESOURCE_ID: Name = Name::dav("resource-id");
    /// `DAV:parent-set` (RFC 5842 §3.2).
    pub const PARENT_SET: Name = Name::dav("parent-set");
}

/// What a `PROPFIND` request asks for (RFC 4918 §9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropFind {
    /// `DAV:propname`: the names of all properties, without values.
    PropName,
    /// `DAV:allprop`: the dead properties and the live properties RFC
    /// 4918 defines, plus those named in `DAV:include`.
    AllProp {
        /// The properties named in `DAV:include`.
        include: Vec<Name>,
    },
    /// `DAV:prop`: the named properties.
    Prop(Vec<Name>),
}

impl PropFind {
    /// Parses a request body. An empty body means `allprop` (RFC 4918
    /// §9.1); elements that WebDAV does not define are ignored (§17).
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        if body
            .iter()
            .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            return Ok(Self::AllProp {
                include: Vec::new(),
            });
        }
        Self::from_element(&parse_root(body, limits, "propfind")?)
    }

    /// Reads a `DAV:propfind` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "propfind")?;
        let include = single(element, "include")?;
        let mut found = None;
        for child in element.elements() {
            let kind = match &child.name {
                n if n.is_dav("propname") => Self::PropName,
                n if n.is_dav("allprop") => Self::AllProp {
                    include: include.map(names).unwrap_or_default(),
                },
                n if n.is_dav("prop") => Self::Prop(names(child)),
                _ => continue,
            };
            // Exactly one of the three.
            if found.replace(kind).is_some() {
                return Err(BodyError::Invalid("propfind"));
            }
        }
        match found {
            // `DAV:include` goes with `DAV:allprop` only.
            Some(Self::AllProp { .. }) => {}
            Some(_) if include.is_some() => return Err(BodyError::Invalid("include")),
            Some(_) => {}
            None => return Err(BodyError::Invalid("propfind")),
        }
        found.ok_or(BodyError::Invalid("propfind"))
    }

    /// The `DAV:propfind` element.
    pub fn to_element(&self) -> Element {
        let root = Element::new(Name::dav("propfind"));
        match self {
            Self::PropName => root.with_child(Element::new(Name::dav("propname"))),
            Self::AllProp { include } if include.is_empty() => {
                root.with_child(Element::new(Name::dav("allprop")))
            }
            Self::AllProp { include } => root
                .with_child(Element::new(Name::dav("allprop")))
                .with_child(name_list("include", include)),
            Self::Prop(names) => root.with_child(name_list("prop", names)),
        }
    }
}

/// The names of the child elements of `element`.
fn names(element: &Element) -> Vec<Name> {
    element.elements().map(|e| e.name.clone()).collect()
}

/// `DAV:<local>` holding an empty element for each name.
fn name_list(local: &'static str, names: &[Name]) -> Element {
    let mut list = Element::new(Name::dav(local));
    for name in names {
        list.children
            .push(Node::Element(Element::new(name.clone())));
    }
    list
}

/// One instruction of a `PROPPATCH` request, in document order (RFC 4918
/// §9.2: they are applied in order, all or none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropPatch {
    /// `DAV:set`: the property element, named as the property, holding its
    /// new value. Its attributes are part of the value, and it carries the
    /// `xml:lang` that was in scope for it in the request, if any (RFC
    /// 4918 §4.3).
    Set(Element),
    /// `DAV:remove`: the name of a property to remove.
    Remove(Name),
}

impl PropPatch {
    /// Parses a `DAV:propertyupdate` request body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Vec<Self>, BodyError> {
        Self::from_element(&parse_root(body, limits, "propertyupdate")?)
    }

    /// Reads a `DAV:propertyupdate` element. It must hold at least one
    /// instruction.
    pub fn from_element(element: &Element) -> Result<Vec<Self>, BodyError> {
        expect(element, "propertyupdate")?;
        let mut instructions = Vec::new();
        for child in element.elements() {
            let set = if child.name.is_dav("set") {
                true
            } else if child.name.is_dav("remove") {
                false
            } else {
                continue;
            };
            let prop = required(child, "prop")?;
            for property in prop.elements() {
                instructions.push(if set {
                    Self::Set(with_language(property, &[element, child, prop]))
                } else {
                    Self::Remove(property.name.clone())
                });
            }
        }
        if instructions.is_empty() {
            return Err(BodyError::Invalid("propertyupdate"));
        }
        Ok(instructions)
    }

    /// The `DAV:propertyupdate` element for `instructions`; consecutive
    /// instructions of one kind share a `DAV:set` or `DAV:remove`.
    pub fn to_element(instructions: &[Self]) -> Element {
        let mut root = Element::new(Name::dav("propertyupdate"));
        let mut current: Option<(bool, Element)> = None;
        for instruction in instructions {
            let (set, property) = match instruction {
                Self::Set(property) => (true, property.clone()),
                Self::Remove(name) => (false, Element::new(name.clone())),
            };
            match &mut current {
                Some((kind, prop)) if *kind == set => {
                    prop.children.push(Node::Element(property));
                }
                _ => {
                    if let Some(done) = current.take() {
                        root.children.push(Node::Element(wrap(done)));
                    }
                    let prop = Element::new(Name::dav("prop")).with_child(property);
                    current = Some((set, prop));
                }
            }
        }
        if let Some(done) = current {
            root.children.push(Node::Element(wrap(done)));
        }
        root
    }
}

fn wrap((set, prop): (bool, Element)) -> Element {
    let local = if set { "set" } else { "remove" };
    Element::new(Name::dav(local)).with_child(prop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webdav::xml::Limits;

    fn parse(body: &str) -> Result<PropFind, BodyError> {
        PropFind::parse(body.as_bytes(), &Limits::DEFAULT)
    }

    #[test]
    fn propfind_forms() {
        assert_eq!(
            parse(""),
            Ok(PropFind::AllProp {
                include: Vec::new()
            })
        );
        assert_eq!(
            parse("<propfind xmlns='DAV:'><propname/></propfind>"),
            Ok(PropFind::PropName)
        );
        // RFC 4918 §9.1.6, with an unknown element that is ignored.
        let allprop = parse(
            "<D:propfind xmlns:D='DAV:'><D:allprop/><x:unknown xmlns:x='urn:x'/>\
             <D:include><D:supported-live-property-set/>\
             <D:supported-report-set/></D:include></D:propfind>",
        )
        .unwrap();
        assert_eq!(
            allprop,
            PropFind::AllProp {
                include: alloc::vec![
                    Name::dav("supported-live-property-set"),
                    Name::dav("supported-report-set")
                ]
            }
        );
        let prop = parse(
            "<D:propfind xmlns:D='DAV:'><D:prop xmlns:R='urn:r'>\
             <R:bigbox/><D:getetag/></D:prop></D:propfind>",
        )
        .unwrap();
        assert_eq!(
            prop,
            PropFind::Prop(alloc::vec![Name::new("urn:r", "bigbox"), property::GETETAG])
        );
        for form in [PropFind::PropName, allprop, prop] {
            let xml = form.to_element().to_document().unwrap();
            assert_eq!(parse(&xml), Ok(form));
        }
    }

    #[test]
    fn propfind_errors() {
        for bad in [
            "<D:propfind xmlns:D='DAV:'/>",
            "<D:propfind xmlns:D='DAV:'><D:propname/><D:allprop/></D:propfind>",
            "<D:propertyupdate xmlns:D='DAV:'/>",
            "<propfind><propname/></propfind>",
            "<D:propfind xmlns:D='DAV:'><D:prop/><D:include/></D:propfind>",
            "<D:propfind xmlns:D='DAV:'><D:allprop/><D:include/><D:include/></D:propfind>",
        ] {
            assert!(matches!(parse(bad), Err(BodyError::Invalid(_))), "{bad}");
        }
        assert!(matches!(parse("<a"), Err(BodyError::Xml(_))));
    }

    #[test]
    fn proppatch_language_in_scope() {
        // RFC 4918 §4.3.1: the language of D:prop applies to the property.
        let body = "<?xml version='1.0' encoding='utf-8' ?>\
            <D:propertyupdate xmlns:D='DAV:'><D:set>\
            <D:prop xml:lang='en' xmlns:x='http://example.com/ns'>\
            <x:author><x:name>Jane Doe</x:name></x:author></D:prop></D:set>\
            </D:propertyupdate>";
        let patch = PropPatch::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        let PropPatch::Set(author) = &patch[0] else {
            panic!("{patch:?}");
        };
        let lang = Name::new(crate::webdav::xml::XML_NAMESPACE, "lang");
        assert_eq!(author.attribute(&lang), Some("en"));
        let xml = PropPatch::to_element(&patch).to_document().unwrap();
        assert_eq!(
            PropPatch::parse(xml.as_bytes(), &Limits::DEFAULT),
            Ok(patch)
        );
    }

    #[test]
    fn proppatch_in_order() {
        // RFC 4918 §9.2.2.
        let body = "<?xml version='1.0' encoding='utf-8' ?>\
            <D:propertyupdate xmlns:D='DAV:' xmlns:Z='http://ns.example.com/standards/z39.50/'>\
            <D:set><D:prop><Z:Authors><Z:Author>Jim Whitehead</Z:Author>\
            <Z:Author>Roy Fielding</Z:Author></Z:Authors></D:prop></D:set>\
            <D:remove><D:prop><Z:Copyright-Owner/></D:prop></D:remove>\
            <D:set><D:prop><Z:a xml:lang='en'>x</Z:a></D:prop></D:set>\
            </D:propertyupdate>";
        let patch = PropPatch::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        let z = "http://ns.example.com/standards/z39.50/";
        assert_eq!(patch.len(), 3);
        assert!(
            matches!(&patch[0], PropPatch::Set(e) if e.name == Name::new(z, "Authors")
            && e.elements().count() == 2)
        );
        assert_eq!(patch[1], PropPatch::Remove(Name::new(z, "Copyright-Owner")));
        let xml = PropPatch::to_element(&patch).to_document().unwrap();
        assert_eq!(
            PropPatch::parse(xml.as_bytes(), &Limits::DEFAULT),
            Ok(patch)
        );
        let empty = "<D:propertyupdate xmlns:D='DAV:'><D:set><D:prop/></D:set></D:propertyupdate>";
        assert!(PropPatch::parse(empty.as_bytes(), &Limits::DEFAULT).is_err());
        let two = "<D:propertyupdate xmlns:D='DAV:'><D:set><D:prop><a/></D:prop>\
            <D:prop><b/></D:prop></D:set></D:propertyupdate>";
        assert!(PropPatch::parse(two.as_bytes(), &Limits::DEFAULT).is_err());
        let no_prop = "<D:propertyupdate xmlns:D='DAV:'><D:set/></D:propertyupdate>";
        assert!(PropPatch::parse(no_prop.as_bytes(), &Limits::DEFAULT).is_err());
    }
}
