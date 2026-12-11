//! The XML writer, without recursion.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::chars::is_char;
use super::{DAV_NAMESPACE, Element, Name, Node, XML_NAMESPACE};

enum Step<'e> {
    Open(&'e Element),
    Text(&'e str),
    /// The end tag, and how many declarations were in scope before the
    /// element's.
    Close(&'e Element, usize),
}

/// The prefixes given to namespaces, and which are declared in scope.
struct Prefixes {
    assigned: Vec<(String, String)>,
    /// Namespaces declared by the open elements, innermost last.
    declared: Vec<String>,
}

impl Prefixes {
    /// The prefix of `namespace`, and whether it needs a declaration here.
    fn prefix(&mut self, namespace: &str) -> (String, bool) {
        if namespace == XML_NAMESPACE {
            return (String::from("xml"), false);
        }
        let prefix = match self.assigned.iter().find(|(ns, _)| ns == namespace) {
            Some((_, prefix)) => prefix.clone(),
            None => {
                let prefix = if namespace == DAV_NAMESPACE {
                    String::from("D")
                } else {
                    format!("ns{}", self.assigned.len())
                };
                self.assigned
                    .push((String::from(namespace), prefix.clone()));
                prefix
            }
        };
        let declared = self.declared.iter().any(|ns| ns == namespace);
        if !declared {
            self.declared.push(String::from(namespace));
        }
        (prefix, !declared)
    }

    /// `prefix:local` for `name`, noting a declaration it needs.
    fn qualify(&mut self, name: &Name, declare: &mut Vec<(String, String)>) -> String {
        match &name.namespace {
            None => String::from(&*name.local),
            Some(namespace) => {
                let (prefix, needed) = self.prefix(namespace);
                if needed {
                    declare.push((prefix.clone(), String::from(&**namespace)));
                }
                format!("{prefix}:{}", name.local)
            }
        }
    }
}

/// Writes `root` to `out`.
pub(super) fn write(root: &Element, out: &mut String) {
    let mut prefixes = Prefixes {
        assigned: Vec::new(),
        declared: Vec::new(),
    };
    let mut steps = alloc::vec![Step::Open(root)];
    while let Some(step) = steps.pop() {
        match step {
            Step::Open(element) => {
                let scope = prefixes.declared.len();
                let mut declare = Vec::new();
                let tag = prefixes.qualify(&element.name, &mut declare);
                let attributes: Vec<(String, &str)> = element
                    .attributes
                    .iter()
                    .map(|a| (prefixes.qualify(&a.name, &mut declare), a.value.as_str()))
                    .collect();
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
                if element.children.is_empty() {
                    out.push_str("/>");
                    prefixes.declared.truncate(scope);
                    continue;
                }
                out.push('>');
                steps.push(Step::Close(element, scope));
                for child in element.children.iter().rev() {
                    steps.push(match child {
                        Node::Element(child) => Step::Open(child),
                        Node::Text(text) => Step::Text(text),
                    });
                }
            }
            Step::Text(text) => escape(text, false, out),
            Step::Close(element, scope) => {
                // The prefixes are still the element's: its declarations
                // are in scope until here.
                let mut none = Vec::new();
                let tag = prefixes.qualify(&element.name, &mut none);
                out.push_str("</");
                out.push_str(&tag);
                out.push('>');
                prefixes.declared.truncate(scope);
            }
        }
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
