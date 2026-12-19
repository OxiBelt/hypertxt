//! The XML of WebDAV request and response bodies (RFC 4918 §8.1, §14).
//!
//! A small, strict reader and writer for XML 1.0 with namespaces, enough
//! for WebDAV bodies and the dead properties they carry. Parsing builds an
//! [`Element`] tree whose names are resolved against their namespace
//! declarations, so `<D:prop xmlns:D="DAV:">` and `<prop xmlns="DAV:">`
//! give the same [`Name`]. Writing assigns prefixes again.
//!
//! The reader treats its input as untrusted:
//!
//! - a document type declaration (`<!DOCTYPE`) is refused, so there are
//!   no entity definitions, no external entities and no entity expansion
//!   (RFC 4918 §20.6 warns against both);
//! - only the predefined entities and character references are known;
//! - the input must be UTF-8 (an XML declaration naming another encoding
//!   is refused);
//! - nesting depth, element, attribute and namespace counts and the
//!   length of namespace names are limited by
//!   [`Limits`], and parsing uses no recursion, so hostile nesting cannot
//!   exhaust the stack. The caller bounds the input length.
//!
//! Comments and processing instructions are skipped, CDATA sections become
//! text, line ends are normalized to `\n` (XML 1.0 §2.11) and attribute
//! values are normalized (§3.3.3).

mod chars;
mod name;
mod parse;
mod write;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub(crate) use chars::is_ncname;
pub use name::{Name, Namespace};
pub use parse::parse;
pub use write::InvalidName;

/// The namespace of the WebDAV elements (RFC 4918 §21.1).
pub const DAV_NAMESPACE: &str = "DAV:";

/// The namespace bound to the `xml` prefix (Namespaces in XML 1.0 §3),
/// such as the one of `xml:lang`.
pub const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// An attribute of an element. Namespace declarations are not attributes:
/// they are resolved when parsing and generated when writing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// The expanded name.
    pub name: Name,
    /// The value, with references expanded.
    pub value: String,
}

/// A child of an element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// An element.
    Element(Element),
    /// Character data, with references expanded and CDATA sections
    /// merged in.
    Text(String),
}

/// An element and its content.
///
/// `Element` implements `Drop` (to drop deep trees without recursion), so
/// its fields cannot be moved out by destructuring: use
/// [`core::mem::take`] on them instead. A parsed tree has no empty or
/// adjacent text nodes; a tree built in code may, and they are merged
/// when the tree is written and read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element {
    /// The expanded name.
    pub name: Name,
    /// The attributes, in document order.
    pub attributes: Vec<Attribute>,
    /// The content, in document order.
    pub children: Vec<Node>,
}

impl Element {
    /// An empty element.
    pub fn new(name: Name) -> Self {
        Self {
            name,
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Adds a child element.
    pub fn with_child(mut self, child: Element) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    /// Adds text.
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.children.push(Node::Text(text.into()));
        self
    }

    /// Adds an attribute.
    pub fn with_attribute(mut self, name: Name, value: impl Into<String>) -> Self {
        self.attributes.push(Attribute {
            name,
            value: value.into(),
        });
        self
    }

    /// The child elements, without the text between them.
    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(element) => Some(element),
            Node::Text(_) => None,
        })
    }

    /// The first child element named `name`.
    pub fn child(&self, name: &Name) -> Option<&Element> {
        self.elements().find(|element| element.name == *name)
    }

    /// The first child element named `local` in the `DAV:` namespace.
    pub fn dav_child(&self, local: &str) -> Option<&Element> {
        self.elements().find(|element| element.name.is_dav(local))
    }

    /// The value of the attribute named `name`.
    pub fn attribute(&self, name: &Name) -> Option<&str> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name == *name)
            .map(|attribute| attribute.value.as_str())
    }

    /// The text directly in the element, concatenated.
    pub fn text(&self) -> String {
        let mut text = String::new();
        for node in &self.children {
            if let Node::Text(t) = node {
                text.push_str(t);
            }
        }
        text
    }

    /// Whether the element holds only whitespace text, if any: WebDAV
    /// ignores whitespace between its elements (RFC 4918 Appendix A).
    pub fn has_no_text(&self) -> bool {
        self.children.iter().all(|node| match node {
            Node::Text(t) => t.chars().all(chars::is_whitespace),
            Node::Element(_) => true,
        })
    }

    /// Writes the element as a UTF-8 document with an XML declaration.
    /// The `DAV:` namespace gets the prefix `D`, other namespaces `ns0`,
    /// `ns1` and so on, all declared on this element. Characters that
    /// XML cannot carry become U+FFFD.
    ///
    /// Fails on a name that cannot be written (see [`InvalidName`]); the
    /// names of a parsed tree always can.
    pub fn to_document(&self) -> Result<String, InvalidName> {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        write::write(self, &mut out)?;
        Ok(out)
    }

    /// Writes the element alone, as [`to_document`](Self::to_document)
    /// does but without the XML declaration.
    pub fn to_xml(&self) -> Result<String, InvalidName> {
        let mut out = String::new();
        write::write(self, &mut out)?;
        Ok(out)
    }
}

impl Drop for Element {
    /// Drops the descendants without recursion, so that dropping a deep
    /// tree cannot exhaust the stack.
    fn drop(&mut self) {
        let mut pending: Vec<Element> = Vec::new();
        let take = |children: &mut Vec<Node>, pending: &mut Vec<Element>| {
            for node in children.drain(..) {
                if let Node::Element(element) = node
                    && !element.children.is_empty()
                {
                    pending.push(element);
                }
            }
        };
        take(&mut self.children, &mut pending);
        while let Some(mut element) = pending.pop() {
            take(&mut element.children, &mut pending);
        }
    }
}

/// Bounds on what a parsed document may hold.
///
/// The parser and the writer do not recurse, and dropping an [`Element`]
/// does not either, but the derived `Clone`, `PartialEq` and `Debug` do:
/// `max_depth` also bounds their recursion on a parsed tree, so keep it
/// small. The work per attribute is logarithmic in `max_attributes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The deepest nesting of elements; the root is at depth 1.
    pub max_depth: usize,
    /// The most elements in the document.
    pub max_elements: usize,
    /// The most attributes on one element, namespace declarations aside.
    pub max_attributes: usize,
    /// The most distinct namespace names in the document, which is also
    /// the most namespace declarations on one element. A written document
    /// declares all its namespaces on its root, so a tree read with these
    /// limits reads back with them once written.
    pub max_namespaces: usize,
    /// The longest namespace name, in bytes. Names compare by content
    /// when they come from different documents, so this bounds the cost
    /// of comparing or hashing a [`Name`].
    pub max_namespace_len: usize,
}

impl Limits {
    /// 64 levels, 100 000 elements, 64 attributes per element, 1 024
    /// namespaces and namespace names of up to 2 KiB.
    pub const DEFAULT: Self = Self {
        max_depth: 64,
        max_elements: 100_000,
        max_attributes: 64,
        max_namespaces: 1024,
        max_namespace_len: 2048,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a document was refused, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlError {
    kind: XmlErrorKind,
    offset: usize,
}

impl XmlError {
    pub(crate) fn new(kind: XmlErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }

    /// What is wrong.
    pub fn kind(&self) -> XmlErrorKind {
        self.kind
    }

    /// The byte offset in the input where it was found.
    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// What is wrong with a document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlErrorKind {
    /// The input is not UTF-8, or the XML declaration names another
    /// encoding.
    Encoding,
    /// The document has a document type declaration, which is refused.
    Doctype,
    /// The document is not well-formed XML.
    Syntax,
    /// A reference to an entity other than the predefined ones.
    UnknownEntity,
    /// A character that XML does not allow, or a reference to one.
    InvalidChar,
    /// An element closes with another name than it opened with.
    MismatchedTag,
    /// The same attribute twice on an element.
    DuplicateAttribute,
    /// A prefix without a namespace declaration in scope, or a
    /// declaration that Namespaces in XML forbids.
    Namespace,
    /// The input ends inside the document.
    UnexpectedEnd,
    /// Something follows the root element other than comments,
    /// processing instructions and whitespace.
    TrailingContent,
    /// A [`Limits`] bound was exceeded.
    Limit,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            XmlErrorKind::Encoding => "unsupported character encoding",
            XmlErrorKind::Doctype => "document type declarations are not allowed",
            XmlErrorKind::Syntax => "malformed XML",
            XmlErrorKind::UnknownEntity => "unknown entity reference",
            XmlErrorKind::InvalidChar => "character not allowed in XML",
            XmlErrorKind::MismatchedTag => "mismatched end tag",
            XmlErrorKind::DuplicateAttribute => "duplicate attribute",
            XmlErrorKind::Namespace => "namespace error",
            XmlErrorKind::UnexpectedEnd => "unexpected end of document",
            XmlErrorKind::TrailingContent => "content after the root element",
            XmlErrorKind::Limit => "document exceeds a limit",
        };
        write!(f, "{what} at byte {}", self.offset)
    }
}

impl core::error::Error for XmlError {}

#[cfg(test)]
mod tests;
