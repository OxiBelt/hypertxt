//! The query schema of `DAV:basicsearch` (RFC 5323 §4, §5.19).

use alloc::string::String;
use alloc::vec::Vec;

use crate::status::StatusCode;
use crate::webdav::body::{BodyError, expect, href, parse_root, required, single, value_text};
use crate::webdav::xml::{Element, Limits, Name, Node};
use crate::webdav::{parse_status, status_element};

/// `DAV:basicsearchschema` (RFC 5323 §5.19): what a search arbiter can
/// search, select and sort, and which operators it supports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BasicSearchSchema {
    /// `DAV:properties`.
    pub properties: Vec<PropDesc>,
    /// `DAV:operators`.
    pub operators: Vec<OpDesc>,
}

/// `DAV:propdesc` (RFC 5323 §5.19.2): how some properties can be used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PropDesc {
    /// The properties described; empty for `DAV:any-other-property`,
    /// the properties no other description names.
    pub properties: Vec<Name>,
    /// `DAV:datatype`: an XML Schema type such as `xs:dateTime`, by
    /// element name (§5.19.3).
    pub datatype: Option<Name>,
    /// `DAV:searchable`: usable in `DAV:where`.
    pub searchable: bool,
    /// `DAV:selectable`: usable in `DAV:select`.
    pub selectable: bool,
    /// `DAV:sortable`: usable in `DAV:orderby`.
    pub sortable: bool,
    /// `DAV:caseless`: compared without regard to case by default
    /// (§5.18).
    pub caseless: bool,
}

/// `DAV:opdesc` (RFC 5323 §5.19.7): an operator and its operands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpDesc {
    /// The operator element, such as `DAV:eq`.
    pub operator: Name,
    /// The operands, in order.
    pub operands: Vec<Operand>,
    /// The `allow-pcdata` attribute: the operator takes text content,
    /// as `DAV:contains` does.
    pub allow_pcdata: bool,
}

/// An operand marker of a `DAV:opdesc` (RFC 5323 §5.19.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operand {
    /// `DAV:operand-property`.
    Property,
    /// `DAV:operand-literal`.
    Literal,
    /// `DAV:operand-typed-literal`.
    TypedLiteral,
}

impl Operand {
    const ALL: [(Self, &'static str); 3] = [
        (Self::Property, "operand-property"),
        (Self::Literal, "operand-literal"),
        (Self::TypedLiteral, "operand-typed-literal"),
    ];

    fn local(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(operand, _)| *operand == self)
            .map_or("operand-literal", |(_, local)| local)
    }
}

impl BasicSearchSchema {
    /// Reads a `DAV:basicsearchschema` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "basicsearchschema")?;
        let properties = required(element, "properties")?
            .elements()
            .filter(|e| e.name.is_dav("propdesc"))
            .map(PropDesc::from_element)
            .collect::<Result<_, _>>()?;
        let operators = required(element, "operators")?
            .elements()
            .filter(|e| e.name.is_dav("opdesc"))
            .map(OpDesc::from_element)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            properties,
            operators,
        })
    }

    /// The `DAV:basicsearchschema` element.
    pub fn to_element(&self) -> Element {
        let mut properties = Element::new(Name::dav("properties"));
        for desc in &self.properties {
            properties.children.push(Node::Element(desc.to_element()));
        }
        let mut operators = Element::new(Name::dav("operators"));
        for desc in &self.operators {
            operators.children.push(Node::Element(desc.to_element()));
        }
        Element::new(Name::dav("basicsearchschema"))
            .with_child(properties)
            .with_child(operators)
    }

    /// The description that applies to `property`: the one naming it, or
    /// else the `DAV:any-other-property` one.
    pub fn describe(&self, property: &Name) -> Option<&PropDesc> {
        self.properties
            .iter()
            .find(|desc| desc.properties.contains(property))
            .or_else(|| {
                self.properties
                    .iter()
                    .find(|desc| desc.properties.is_empty())
            })
    }

    /// The description of `operator`, if it is supported.
    pub fn operator(&self, operator: &Name) -> Option<&OpDesc> {
        self.operators
            .iter()
            .find(|desc| desc.operator == *operator)
    }
}

impl PropDesc {
    fn from_element(element: &Element) -> Result<Self, BodyError> {
        let properties = match (
            single(element, "prop")?,
            single(element, "any-other-property")?,
        ) {
            (Some(prop), None) => {
                let names: Vec<Name> = prop.elements().map(|e| e.name.clone()).collect();
                if names.is_empty() {
                    return Err(BodyError::Invalid("propdesc"));
                }
                names
            }
            (None, Some(_)) => Vec::new(),
            _ => return Err(BodyError::Invalid("propdesc")),
        };
        let datatype = match single(element, "datatype")? {
            Some(datatype) => Some(
                datatype
                    .elements()
                    .next()
                    .ok_or(BodyError::Invalid("datatype"))?
                    .name
                    .clone(),
            ),
            None => None,
        };
        Ok(Self {
            properties,
            datatype,
            searchable: single(element, "searchable")?.is_some(),
            selectable: single(element, "selectable")?.is_some(),
            sortable: single(element, "sortable")?.is_some(),
            caseless: single(element, "caseless")?.is_some(),
        })
    }

    fn to_element(&self) -> Element {
        let names = if self.properties.is_empty() {
            Element::new(Name::dav("any-other-property"))
        } else {
            let mut prop = Element::new(Name::dav("prop"));
            for name in &self.properties {
                prop.children
                    .push(Node::Element(Element::new(name.clone())));
            }
            prop
        };
        let mut element = Element::new(Name::dav("propdesc")).with_child(names);
        if let Some(datatype) = &self.datatype {
            element = element.with_child(
                Element::new(Name::dav("datatype")).with_child(Element::new(datatype.clone())),
            );
        }
        for (set, local) in [
            (self.searchable, "searchable"),
            (self.selectable, "selectable"),
            (self.sortable, "sortable"),
            (self.caseless, "caseless"),
        ] {
            if set {
                element = element.with_child(Element::new(Name::dav(local)));
            }
        }
        element
    }
}

impl OpDesc {
    /// An operator description without text content.
    pub fn new(operator: Name, operands: impl Into<Vec<Operand>>) -> Self {
        Self {
            operator,
            operands: operands.into(),
            allow_pcdata: false,
        }
    }

    fn from_element(element: &Element) -> Result<Self, BodyError> {
        let mut children = element.elements();
        let operator = children
            .next()
            .ok_or(BodyError::Invalid("opdesc"))?
            .name
            .clone();
        let operands = children
            .map(|child| {
                Operand::ALL
                    .iter()
                    .find(|(_, local)| child.name.is_dav(local))
                    .map(|(operand, _)| *operand)
                    .ok_or(BodyError::Invalid("opdesc"))
            })
            .collect::<Result<_, _>>()?;
        let allow_pcdata = match element.attribute(&Name::local("allow-pcdata")) {
            None | Some("no") => false,
            Some("yes") => true,
            Some(_) => return Err(BodyError::Invalid("allow-pcdata")),
        };
        Ok(Self {
            operator,
            operands,
            allow_pcdata,
        })
    }

    fn to_element(&self) -> Element {
        let mut element =
            Element::new(Name::dav("opdesc")).with_child(Element::new(self.operator.clone()));
        for operand in &self.operands {
            element = element.with_child(Element::new(Name::dav(operand.local())));
        }
        if self.allow_pcdata {
            element = element.with_attribute(Name::local("allow-pcdata"), "yes");
        }
        element
    }
}

/// The answer to a `DAV:query-schema-discovery` request (RFC 5323 §4.1):
/// a `DAV:multistatus` with one response for the search arbiter `uri`,
/// holding `schema` (such as a `DAV:basicsearchschema`) in a
/// `DAV:query-schema`. Sent with 207 (Multi-Status).
pub fn query_schema_response(uri: &str, schema: Element) -> Element {
    let response = Element::new(Name::dav("response"))
        .with_child(href(uri))
        .with_child(status_element(StatusCode::OK))
        .with_child(Element::new(Name::dav("query-schema")).with_child(schema));
    Element::new(Name::dav("multistatus")).with_child(response)
}

/// A query schema read from a `DAV:query-schema-discovery` answer: the
/// search arbiter, the status and the schema element, if one was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuerySchema {
    /// The search arbiter.
    pub href: String,
    /// The status of the response; 200 (OK) when there is a schema.
    pub status: StatusCode,
    /// The child of `DAV:query-schema`, such as a
    /// `DAV:basicsearchschema`.
    pub schema: Option<Element>,
}

impl QuerySchema {
    /// Parses a `DAV:query-schema-discovery` answer: the first response
    /// of its `DAV:multistatus`.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let root = parse_root(body, limits, "multistatus")?;
        let response = root
            .elements()
            .find(|e| e.name.is_dav("response"))
            .ok_or(BodyError::Invalid("response"))?;
        let status = parse_status(required(response, "status")?)?;
        let schema = match single(response, "query-schema")? {
            Some(schema) => Some(
                schema
                    .elements()
                    .next()
                    .ok_or(BodyError::Invalid("query-schema"))?
                    .clone(),
            ),
            None => None,
        };
        Ok(Self {
            href: value_text(required(response, "href")?),
            status,
            schema,
        })
    }
}
