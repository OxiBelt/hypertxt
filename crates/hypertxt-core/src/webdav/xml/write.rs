//! The XML writer, without recursion.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::chars::{is_char, is_ncname};
use super::{DAV_NAMESPACE, Element, Name, Namespace, Node, XML_NAMESPACE};

/// The namespace of namespace declarations, which names cannot be in.
const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// A name that cannot be written: its local name is not an XML `NCName`,
/// it is an attribute named `xmlns` in no namespace, or its namespace name
/// is empty or the one of namespace declarations. Writing such a name
/// would make markup that reads back as another document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidName(pub Name);

impl fmt::Display for InvalidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid XML name {}", self.0)
    }
}

impl core::error::Error for InvalidName {}

enum Step<'e> {
    Open(&'e Element),
    Text(&'e str),
    /// The end tag, and the namespaces the element declared.
    Close(&'e Element, Vec<Namespace>),
}

/// The prefixes given to namespaces, and which are declared in scope.
struct Prefixes {
    assigned: BTreeMap<Namespace, String>,
    /// Namespaces declared by the open elements.
    declared: BTreeSet<Namespace>,
}

impl Prefixes {
    /// `prefix:local` for `name`, noting a declaration it needs.
    fn qualify(
        &mut self,
        name: &Name,
        attribute: bool,
        declare: &mut Vec<(String, Namespace)>,
    ) -> Result<String, InvalidName> {
        let invalid = || InvalidName(name.clone());
        if !is_ncname(&name.local) {
            return Err(invalid());
        }
        let Some(namespace) = &name.namespace else {
            if attribute && name.local == "xmlns" {
                return Err(invalid());
            }
            return Ok(String::from(&*name.local));
        };
        if namespace.is_empty() || namespace.as_str() == XMLNS_NAMESPACE {
            return Err(invalid());
        }
        if namespace.as_str() == XML_NAMESPACE {
            return Ok(format!("xml:{}", name.local));
        }
        let count = self.assigned.len();
        let prefix = self
            .assigned
            .entry(namespace.clone())
            .or_insert_with(|| {
                if namespace.as_str() == DAV_NAMESPACE {
                    String::from("D")
                } else {
                    format!("ns{count}")
                }
            })
            .clone();
        if self.declared.insert(namespace.clone()) {
            declare.push((prefix.clone(), namespace.clone()));
        }
        Ok(format!("{prefix}:{}", name.local))
    }
}

/// Writes `root` to `out`.
pub(super) fn write(root: &Element, out: &mut String) -> Result<(), InvalidName> {
    let mut prefixes = Prefixes {
        assigned: BTreeMap::new(),
        declared: BTreeSet::new(),
    };
    let mut steps = alloc::vec![Step::Open(root)];
    while let Some(step) = steps.pop() {
        match step {
            Step::Open(element) => {
                let mut declare = Vec::new();
                let tag = prefixes.qualify(&element.name, false, &mut declare)?;
                let mut attributes = Vec::with_capacity(element.attributes.len());
                for attribute in &element.attributes {
                    let name = prefixes.qualify(&attribute.name, true, &mut declare)?;
                    attributes.push((name, attribute.value.as_str()));
                }
                out.push('<');
                out.push_str(&tag);
                for (prefix, namespace) in &declare {
                    out.push_str(" xmlns:");
                    out.push_str(prefix);
                    out.push_str("=\"");
                    escape(namespace, true, out);
                    out.push('"');
                }
                for (name, value) in attributes {
                    out.push(' ');
                    out.push_str(&name);
                    out.push_str("=\"");
                    escape(value, true, out);
                    out.push('"');
                }
                let declared = declare.into_iter().map(|(_, ns)| ns).collect();
                if element.children.is_empty() {
                    out.push_str("/>");
                    end_scope(&mut prefixes, declared);
                    continue;
                }
                out.push('>');
                steps.push(Step::Close(element, declared));
                for child in element.children.iter().rev() {
                    steps.push(match child {
                        Node::Element(child) => Step::Open(child),
                        Node::Text(text) => Step::Text(text),
                    });
                }
            }
            Step::Text(text) => escape(text, false, out),
            Step::Close(element, declared) => {
                // The element's declarations are still in scope here, so
                // its name needs none.
                let tag = prefixes.qualify(&element.name, false, &mut Vec::new())?;
                out.push_str("</");
                out.push_str(&tag);
                out.push('>');
                end_scope(&mut prefixes, declared);
            }
        }
    }
    Ok(())
}

fn end_scope(prefixes: &mut Prefixes, declared: Vec<Namespace>) {
    for namespace in declared {
        prefixes.declared.remove(&namespace);
    }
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
