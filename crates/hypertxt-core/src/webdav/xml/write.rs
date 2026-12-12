//! The XML writer, without recursion.
//!
//! A first pass gives each namespace a prefix and checks the names; the
//! second writes the document, with every namespace declared once on the
//! root element, so that the output holds each namespace name once.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::chars::{is_char, is_ncname};
use super::{DAV_NAMESPACE, Element, Name, Namespace, Node, XML_NAMESPACE};

/// The namespace of namespace declarations, which names cannot be in.
const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// A tree that cannot be written as it is, because of this name: its
/// local name is not an XML `NCName`; it is an attribute named `xmlns` in
/// no namespace, or an attribute that appears twice on its element; or its
/// namespace name is empty, holds characters XML cannot carry, or is the
/// one of namespace declarations. Writing it would make markup that reads
/// back as another document, or not at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidName(pub Name);

impl fmt::Display for InvalidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid XML name {}", self.0)
    }
}

impl core::error::Error for InvalidName {}

/// The prefixes given to the namespaces of a tree.
///
/// Names usually share their namespace string (a parsed tree always
/// does), so a namespace is looked up by the address of its string first,
/// and compared by content only once per distinct string: long namespace
/// names cost their length a bounded number of times.
#[derive(Default)]
struct Prefixes {
    /// The namespaces and their prefixes, in order of first use.
    assigned: Vec<(Namespace, String)>,
    by_content: BTreeMap<Namespace, usize>,
    by_address: BTreeMap<(usize, usize), usize>,
}

/// Where the string of `namespace` is: two live strings at the same place
/// with the same length are the same string.
fn address(namespace: &Namespace) -> (usize, usize) {
    (namespace.as_str().as_ptr() as usize, namespace.len())
}

impl Prefixes {
    /// Checks `name` and gives its namespace a prefix; returns the index
    /// of the namespace, `None` for no namespace or the `xml` one.
    fn assign(&mut self, name: &Name, attribute: bool) -> Result<Option<usize>, InvalidName> {
        let invalid = || InvalidName(name.clone());
        if !is_ncname(&name.local) {
            return Err(invalid());
        }
        let Some(namespace) = &name.namespace else {
            return if attribute && name.local == "xmlns" {
                Err(invalid())
            } else {
                Ok(None)
            };
        };
        if let Some(&index) = self.by_address.get(&address(namespace)) {
            return Ok(Some(index));
        }
        if namespace.is_empty()
            || namespace.as_str() == XMLNS_NAMESPACE
            || !namespace.chars().all(is_char)
        {
            return Err(invalid());
        }
        if namespace.as_str() == XML_NAMESPACE {
            return Ok(None);
        }
        let count = self.assigned.len();
        let index = *self.by_content.entry(namespace.clone()).or_insert_with(|| {
            let prefix = if namespace.as_str() == DAV_NAMESPACE {
                String::from("D")
            } else {
                format!("ns{count}")
            };
            self.assigned.push((namespace.clone(), prefix));
            count
        });
        // The string stays alive while the tree is borrowed, so its
        // address names it for the whole write.
        self.by_address.insert(address(namespace), index);
        Ok(Some(index))
    }

    /// `prefix:local` for a name that [`assign`](Self::assign) accepted.
    fn qualify(&self, name: &Name, out: &mut String) {
        if let Some(namespace) = &name.namespace {
            if namespace.as_str() == XML_NAMESPACE {
                out.push_str("xml:");
            } else if let Some(&index) = self.by_address.get(&address(namespace))
                && let Some((_, prefix)) = self.assigned.get(index)
            {
                out.push_str(prefix);
                out.push(':');
            }
        }
        out.push_str(&name.local);
    }
}

/// Gives every namespace of the tree a prefix and checks its names.
fn assign_all(root: &Element) -> Result<Prefixes, InvalidName> {
    let mut prefixes = Prefixes::default();
    let mut pending = alloc::vec![root];
    while let Some(element) = pending.pop() {
        prefixes.assign(&element.name, false)?;
        let mut seen = BTreeSet::new();
        for attribute in &element.attributes {
            let index = prefixes.assign(&attribute.name, true)?;
            // The xml namespace has no index; tell it from no namespace.
            let key = match &attribute.name.namespace {
                Some(ns) if ns.as_str() == XML_NAMESPACE => Some(usize::MAX),
                _ => index,
            };
            if !seen.insert((key, &*attribute.name.local)) {
                return Err(InvalidName(attribute.name.clone()));
            }
        }
        // In document order: the first child is taken next.
        pending.extend(element.children.iter().rev().filter_map(|node| match node {
            Node::Element(child) => Some(child),
            Node::Text(_) => None,
        }));
    }
    Ok(prefixes)
}

enum Step<'e> {
    Open(&'e Element),
    Text(&'e str),
    Close(&'e Element),
}

/// Writes `root` to `out`.
pub(super) fn write(root: &Element, out: &mut String) -> Result<(), InvalidName> {
    let prefixes = assign_all(root)?;
    let mut steps = alloc::vec![Step::Open(root)];
    let mut first = true;
    while let Some(step) = steps.pop() {
        match step {
            Step::Open(element) => {
                out.push('<');
                prefixes.qualify(&element.name, out);
                if first {
                    first = false;
                    for (namespace, prefix) in &prefixes.assigned {
                        out.push_str(" xmlns:");
                        out.push_str(prefix);
                        out.push_str("=\"");
                        escape(namespace, true, out);
                        out.push('"');
                    }
                }
                for attribute in &element.attributes {
                    out.push(' ');
                    prefixes.qualify(&attribute.name, out);
                    out.push_str("=\"");
                    escape(&attribute.value, true, out);
                    out.push('"');
                }
                if element.children.is_empty() {
                    out.push_str("/>");
                    continue;
                }
                out.push('>');
                steps.push(Step::Close(element));
                for child in element.children.iter().rev() {
                    steps.push(match child {
                        Node::Element(child) => Step::Open(child),
                        Node::Text(text) => Step::Text(text),
                    });
                }
            }
            Step::Text(text) => escape(text, false, out),
            Step::Close(element) => {
                out.push_str("</");
                prefixes.qualify(&element.name, out);
                out.push('>');
            }
        }
    }
    Ok(())
}

/// Escapes `text` for content or a double-quoted attribute value.
/// Characters XML cannot carry become U+FFFD.
fn escape(text: &str, attribute: bool, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\t' if attribute => out.push_str("&#x9;"),
            '\n' if attribute => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if is_char(c) => out.push(c),
            _ => out.push('\u{FFFD}'),
        }
    }
}
