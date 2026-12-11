//! The XML reader: a single pass over the input with an explicit stack of
//! open elements.

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::chars::{is_char, is_name_char, is_name_start_char, is_ncname, is_whitespace};
use super::{
    Attribute, Element, Limits, Name, Namespace, Node, XML_NAMESPACE, XmlError,
    XmlErrorKind as Kind,
};

/// The namespace of namespace declarations, which no prefix may bind.
const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// Parses a document and returns its root element.
///
/// See the [module documentation](super) for what is accepted and
/// refused.
pub fn parse(input: &[u8], limits: &Limits) -> Result<Element> {
    let text =
        core::str::from_utf8(input).map_err(|e| XmlError::new(Kind::Encoding, e.valid_up_to()))?;
    let mut parser = Parser {
        s: text,
        pos: 0,
        limits: *limits,
        elements: 0,
        bindings: BTreeMap::new(),
        interned: BTreeMap::new(),
    };
    parser.document()
}

struct Parser<'a> {
    s: &'a str,
    pos: usize,
    limits: Limits,
    elements: usize,
    /// The namespace declarations in scope: for each prefix ("" for the
    /// default namespace), its bindings, innermost last (`None` when the
    /// default namespace is undeclared).
    bindings: BTreeMap<&'a str, Vec<Option<Namespace>>>,
    /// One string per namespace name of the document, shared by its names.
    interned: BTreeMap<String, Namespace>,
}

/// An element whose end tag has not been read yet.
struct Open<'a> {
    element: Element,
    /// The name as written, which the end tag must repeat.
    qname: &'a str,
    /// The prefixes the element declares, to unbind at its end.
    declared: Vec<&'a str>,
}

type Result<T> = core::result::Result<T, XmlError>;

impl<'a> Parser<'a> {
    fn error(&self, kind: Kind) -> XmlError {
        XmlError::new(kind, self.pos)
    }

    fn rest(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn expect(&mut self, prefix: &str) -> Result<()> {
        if self.starts_with(prefix) {
            self.pos += prefix.len();
            Ok(())
        } else if self.rest().len() < prefix.len() && prefix.starts_with(self.rest()) {
            Err(self.error(Kind::UnexpectedEnd))
        } else {
            Err(self.error(Kind::Syntax))
        }
    }

    /// Skips whitespace and returns whether there was any.
    fn skip_whitespace(&mut self) -> bool {
        let start = self.pos;
        while let Some(c) = self.peek().filter(|&c| is_whitespace(c)) {
            self.pos += c.len_utf8();
        }
        self.pos > start
    }

    fn document(&mut self) -> Result<Element> {
        if self.starts_with("\u{FEFF}") {
            self.pos += 3;
        }
        if self.starts_with("<?xml") {
            match self.s[self.pos + 5..].chars().next() {
                Some(c) if is_whitespace(c) => self.xml_declaration()?,
                None => return Err(XmlError::new(Kind::UnexpectedEnd, self.s.len())),
                // A processing instruction whose target starts with "xml".
                Some(_) => {}
            }
        }
        // The prolog.
        loop {
            self.skip_whitespace();
            if self.starts_with("<!--") {
                self.comment()?;
            } else if self.starts_with("<?") {
                self.processing_instruction()?;
            } else if self.starts_with("<!DOCTYPE") {
                return Err(self.error(Kind::Doctype));
            } else if self.starts_with("<!") {
                return Err(self.error(self.truncated_markup()));
            } else if self.starts_with("<") {
                break;
            } else if self.pos == self.s.len() {
                return Err(self.error(Kind::UnexpectedEnd));
            } else {
                return Err(self.error(Kind::Syntax));
            }
        }
        let root = self.root()?;
        // What may follow the root.
        loop {
            self.skip_whitespace();
            if self.pos == self.s.len() {
                return Ok(root);
            } else if self.starts_with("<!--") {
                self.comment()?;
            } else if self.starts_with("<?") {
                self.processing_instruction()?;
            } else {
                return Err(self.error(Kind::TrailingContent));
            }
        }
    }

    /// `<?xml version="1.0" encoding="..." standalone="..."?>`, in that
    /// order, encoding and standalone optional: only the encoding matters,
    /// and it must be UTF-8 (or its subset US-ASCII).
    fn xml_declaration(&mut self) -> Result<()> {
        self.pos += 5;
        let mut next = 0;
        loop {
            let spaced = self.skip_whitespace();
            if self.starts_with("?>") {
                self.pos += 2;
                return if next > 0 {
                    Ok(())
                } else {
                    Err(self.error(Kind::Syntax))
                };
            }
            if self.pos == self.s.len() {
                return Err(self.error(Kind::UnexpectedEnd));
            }
            if !spaced {
                return Err(self.error(Kind::Syntax));
            }
            let start = self.pos;
            let name = self.name()?;
            self.skip_whitespace();
            self.expect("=")?;
            self.skip_whitespace();
            let quote = match self.peek() {
                Some(q @ ('"' | '\'')) => q,
                None => return Err(self.error(Kind::UnexpectedEnd)),
                _ => return Err(self.error(Kind::Syntax)),
            };
            self.pos += 1;
            let Some(len) = self.rest().find(quote) else {
                return Err(XmlError::new(Kind::UnexpectedEnd, self.s.len()));
            };
            let value = &self.rest()[..len];
            self.pos += len + 1;
            next = match (next, name) {
                (0, "version") if is_version(value) => 1,
                (1, "encoding") if is_utf8(value) => 2,
                (1, "encoding") if is_encoding_name(value) => {
                    return Err(XmlError::new(Kind::Encoding, start));
                }
                (1 | 2, "standalone") if matches!(value, "yes" | "no") => 3,
                _ => return Err(XmlError::new(Kind::Syntax, start)),
            };
        }
    }

    /// What is wrong with markup starting with `<!` that is not a comment
    /// or CDATA section: the input may end in the middle of one.
    fn truncated_markup(&self) -> Kind {
        let rest = self.rest();
        if ["<!--", "<![CDATA[", "<!DOCTYPE"]
            .iter()
            .any(|markup| markup.starts_with(rest))
        {
            Kind::UnexpectedEnd
        } else {
            Kind::Syntax
        }
    }

    /// `<!-- ... -->`, skipped.
    fn comment(&mut self) -> Result<()> {
        self.pos += 4;
        let Some(end) = self.rest().find("--") else {
            return Err(XmlError::new(Kind::UnexpectedEnd, self.s.len()));
        };
        self.check_chars(&self.rest()[..end])?;
        self.pos += end;
        // `--` may only close the comment.
        self.expect("-->")
    }

    /// `<?target ...?>`, skipped. The target `xml` is reserved.
    fn processing_instruction(&mut self) -> Result<()> {
        self.pos += 2;
        let target = self.name()?;
        if target.eq_ignore_ascii_case("xml") || target.contains(':') {
            return Err(self.error(Kind::Syntax));
        }
        if self.starts_with("?>") {
            self.pos += 2;
            return Ok(());
        }
        if !self.skip_whitespace() {
            return Err(self.error(if self.pos == self.s.len() {
                Kind::UnexpectedEnd
            } else {
                Kind::Syntax
            }));
        }
        let Some(end) = self.rest().find("?>") else {
            return Err(XmlError::new(Kind::UnexpectedEnd, self.s.len()));
        };
        self.check_chars(&self.rest()[..end])?;
        self.pos += end + 2;
        Ok(())
    }

    fn check_chars(&self, text: &str) -> Result<()> {
        match text.char_indices().find(|&(_, c)| !is_char(c)) {
            Some((i, _)) => Err(XmlError::new(Kind::InvalidChar, self.pos + i)),
            None => Ok(()),
        }
    }

    /// A `Name` (with colons allowed, checked later as a qualified name).
    fn name(&mut self) -> Result<&'a str> {
        let start = self.pos;
        match self.peek() {
            Some(c) if is_name_start_char(c) || c == ':' => self.pos += c.len_utf8(),
            Some(_) => return Err(self.error(Kind::Syntax)),
            None => return Err(self.error(Kind::UnexpectedEnd)),
        }
        while let Some(c) = self.peek().filter(|&c| is_name_char(c) || c == ':') {
            self.pos += c.len_utf8();
        }
        Ok(&self.s[start..self.pos])
    }

    /// A qualified name: `prefix:local` or `local`, both `NCName`s.
    fn qname(&mut self) -> Result<&'a str> {
        let start = self.pos;
        let name = self.name()?;
        let valid = match name.split_once(':') {
            Some((prefix, local)) => is_ncname(prefix) && is_ncname(local),
            None => is_ncname(name),
        };
        if valid {
            Ok(name)
        } else {
            Err(XmlError::new(Kind::Namespace, start))
        }
    }

    /// The root element and everything in it.
    fn root(&mut self) -> Result<Element> {
        let mut stack: Vec<Open<'a>> = Vec::new();
        let first = self.start_tag(0)?;
        match first {
            Tag::Empty(element) => return Ok(element),
            Tag::Open(open) => stack.push(open),
        }
        loop {
            if self.starts_with("</") {
                let Some(open) = stack.pop() else {
                    return Err(self.error(Kind::Syntax));
                };
                self.pos += 2;
                let at = self.pos;
                let qname = self.qname()?;
                if qname != open.qname {
                    return Err(XmlError::new(Kind::MismatchedTag, at));
                }
                self.skip_whitespace();
                self.expect(">")?;
                self.unbind(&open.declared);
                match stack.last_mut() {
                    Some(parent) => parent.element.children.push(Node::Element(open.element)),
                    None => return Ok(open.element),
                }
            } else if self.starts_with("<!--") {
                self.comment()?;
            } else if self.starts_with("<![CDATA[") {
                self.pos += 9;
                let Some(end) = self.rest().find("]]>") else {
                    return Err(XmlError::new(Kind::UnexpectedEnd, self.s.len()));
                };
                let raw = &self.rest()[..end];
                self.check_chars(raw)?;
                self.pos += end + 3;
                if let Some(open) = stack.last_mut() {
                    push_text(&mut open.element, &normalize_line_ends(raw));
                }
            } else if self.starts_with("<?") {
                self.processing_instruction()?;
            } else if self.starts_with("<!") {
                return Err(self.error(self.truncated_markup()));
            } else if self.starts_with("<") {
                match self.start_tag(stack.len())? {
                    Tag::Empty(element) => {
                        if let Some(parent) = stack.last_mut() {
                            parent.element.children.push(Node::Element(element));
                        }
                    }
                    Tag::Open(open) => stack.push(open),
                }
            } else if self.pos == self.s.len() {
                return Err(self.error(Kind::UnexpectedEnd));
            } else {
                let text = self.char_data()?;
                if let Some(open) = stack.last_mut() {
                    push_text(&mut open.element, &text);
                }
            }
        }
    }

    /// Character data up to the next `<`, with references expanded.
    fn char_data(&mut self) -> Result<String> {
        let mut text = String::new();
        while let Some(c) = self.peek() {
            match c {
                '<' => break,
                '&' => text.push(self.reference()?),
                '\r' => {
                    self.pos += 1;
                    if self.starts_with("\n") {
                        self.pos += 1;
                    }
                    text.push('\n');
                }
                ']' if self.starts_with("]]>") => return Err(self.error(Kind::Syntax)),
                c if is_char(c) => {
                    text.push(c);
                    self.pos += c.len_utf8();
                }
                _ => return Err(self.error(Kind::InvalidChar)),
            }
        }
        Ok(text)
    }

    /// `&name;`, `&#n;` or `&#xh;`.
    fn reference(&mut self) -> Result<char> {
        let start = self.pos;
        self.pos += 1;
        let Some(len) = self.rest().find(';') else {
            return Err(XmlError::new(Kind::UnexpectedEnd, self.s.len()));
        };
        let body = &self.rest()[..len];
        self.pos += len + 1;
        let code = if let Some(hex) = body.strip_prefix("#x") {
            parse_digits(hex, 16)
        } else if let Some(dec) = body.strip_prefix('#') {
            parse_digits(dec, 10)
        } else {
            return match body {
                "lt" => Ok('<'),
                "gt" => Ok('>'),
                "amp" => Ok('&'),
                "apos" => Ok('\''),
                "quot" => Ok('"'),
                _ if is_ncname(body) => Err(XmlError::new(Kind::UnknownEntity, start)),
                _ => Err(XmlError::new(Kind::Syntax, start)),
            };
        };
        match code {
            Some(code) => match char::from_u32(code) {
                Some(c) if is_char(c) => Ok(c),
                // A surrogate, beyond U+10FFFF, or excluded by `Char`.
                _ => Err(XmlError::new(Kind::InvalidChar, start)),
            },
            None => Err(XmlError::new(Kind::Syntax, start)),
        }
    }

    /// A start tag or empty-element tag, `self.pos` at its `<`; `depth` is
    /// the number of open elements around it.
    fn start_tag(&mut self, depth: usize) -> Result<Tag<'a>> {
        let at = self.pos;
        if depth >= self.limits.max_depth || self.elements >= self.limits.max_elements {
            return Err(self.error(Kind::Limit));
        }
        self.elements += 1;
        self.pos += 1;
        let qname = self.qname()?;
        let mut raw: Vec<(&'a str, String, usize)> = Vec::new();
        let mut seen = BTreeSet::new();
        let (mut attributes, mut declarations) = (0, 0);
        let empty = loop {
            let spaced = self.skip_whitespace();
            if self.starts_with("/>") {
                self.pos += 2;
                break true;
            }
            if self.starts_with(">") {
                self.pos += 1;
                break false;
            }
            if self.pos == self.s.len() {
                return Err(self.error(Kind::UnexpectedEnd));
            }
            if !spaced {
                return Err(self.error(Kind::Syntax));
            }
            let name_at = self.pos;
            let name = self.qname()?;
            let (count, limit) = if name == "xmlns" || name.starts_with("xmlns:") {
                (&mut declarations, self.limits.max_namespaces)
            } else {
                (&mut attributes, self.limits.max_attributes)
            };
            if *count >= limit {
                return Err(XmlError::new(Kind::Limit, name_at));
            }
            *count += 1;
            if !seen.insert(name) {
                return Err(XmlError::new(Kind::DuplicateAttribute, name_at));
            }
            self.skip_whitespace();
            self.expect("=")?;
            self.skip_whitespace();
            let value = self.attribute_value()?;
            raw.push((name, value, name_at));
        };
        let declared = self.declare_namespaces(&raw)?;
        let name = self
            .resolve(qname, true)
            .ok_or(XmlError::new(Kind::Namespace, at))?;
        let mut element = Element::new(name);
        let mut expanded = BTreeSet::new();
        for (qname, value, name_at) in raw {
            if qname == "xmlns" || qname.starts_with("xmlns:") {
                continue;
            }
            let name = self
                .resolve(qname, false)
                .ok_or(XmlError::new(Kind::Namespace, name_at))?;
            // Two prefixes for one namespace still name one attribute;
            // namespaces are interned, so their addresses tell them apart.
            let key = name
                .namespace
                .as_ref()
                .map(|ns| (ns.as_str().as_ptr() as usize, ns.len()));
            if !expanded.insert((key, name.local.clone())) {
                return Err(XmlError::new(Kind::DuplicateAttribute, name_at));
            }
            element.attributes.push(Attribute { name, value });
        }
        if empty {
            self.unbind(&declared);
            Ok(Tag::Empty(element))
        } else {
            Ok(Tag::Open(Open {
                element,
                qname,
                declared,
            }))
        }
    }

    /// Ends the bindings of `prefixes`, declared by an element that ends.
    fn unbind(&mut self, prefixes: &[&'a str]) {
        for prefix in prefixes {
            if let Some(stack) = self.bindings.get_mut(prefix) {
                stack.pop();
                if stack.is_empty() {
                    self.bindings.remove(prefix);
                }
            }
        }
    }

    /// Adds the namespace declarations among `raw` to the scope and
    /// returns their prefixes.
    fn declare_namespaces(&mut self, raw: &[(&'a str, String, usize)]) -> Result<Vec<&'a str>> {
        let mut declared = Vec::new();
        for (qname, value, at) in raw {
            let prefix = if *qname == "xmlns" {
                ""
            } else if let Some(prefix) = qname.strip_prefix("xmlns:") {
                prefix
            } else {
                continue;
            };
            if value.len() > self.limits.max_namespace_len {
                return Err(XmlError::new(Kind::Limit, *at));
            }
            let error = XmlError::new(Kind::Namespace, *at);
            let reserved = value == XML_NAMESPACE || value == XMLNS_NAMESPACE;
            match prefix {
                "xmlns" => return Err(error),
                "xml" if value != XML_NAMESPACE => return Err(error),
                // Always bound; declaring it changes nothing.
                "xml" => continue,
                // Namespaces in XML 1.0 cannot undeclare a prefix.
                _ if !prefix.is_empty() && value.is_empty() => return Err(error),
                _ if reserved => return Err(error),
                _ => {}
            }
            let namespace = if value.is_empty() {
                None
            } else {
                // Each declaration is in the input, so looking it up costs
                // at most its length times the depth of the map.
                let distinct = self.interned.len();
                let interned = match self.interned.get(value) {
                    Some(interned) => interned.clone(),
                    None if distinct >= self.limits.max_namespaces => {
                        return Err(XmlError::new(Kind::Limit, *at));
                    }
                    None => {
                        let interned = Namespace::from(value.as_str());
                        self.interned.insert(value.clone(), interned.clone());
                        interned
                    }
                };
                Some(interned)
            };
            self.bindings.entry(prefix).or_default().push(namespace);
            declared.push(prefix);
        }
        Ok(declared)
    }

    /// The expanded name of `qname`; unprefixed attributes are in no
    /// namespace, unprefixed elements in the default one.
    fn resolve(&self, qname: &str, element: bool) -> Option<Name> {
        let (prefix, local) = match qname.split_once(':') {
            Some((prefix, local)) => (prefix, local),
            None if !element => return Some(Name::local(String::from(qname))),
            None => ("", qname),
        };
        let namespace = if prefix == "xml" {
            Some(Namespace::from_static(XML_NAMESPACE))
        } else {
            match self.bindings.get(prefix).and_then(|stack| stack.last()) {
                Some(namespace) => namespace.clone(),
                None if prefix.is_empty() => None,
                None => return None,
            }
        };
        Some(Name {
            namespace,
            local: Cow::Owned(String::from(local)),
        })
    }

    /// A quoted attribute value, with references expanded and whitespace
    /// normalized (XML 1.0 §3.3.3).
    fn attribute_value(&mut self) -> Result<String> {
        let quote = match self.peek() {
            Some(q @ ('"' | '\'')) => q,
            None => return Err(self.error(Kind::UnexpectedEnd)),
            _ => return Err(self.error(Kind::Syntax)),
        };
        self.pos += 1;
        let mut value = String::new();
        loop {
            match self.peek() {
                None => return Err(self.error(Kind::UnexpectedEnd)),
                Some(c) if c == quote => {
                    self.pos += 1;
                    return Ok(value);
                }
                Some('<') => return Err(self.error(Kind::Syntax)),
                Some('&') => value.push(self.reference()?),
                Some('\r') => {
                    self.pos += 1;
                    if self.starts_with("\n") {
                        self.pos += 1;
                    }
                    value.push(' ');
                }
                Some(c) if is_whitespace(c) => {
                    self.pos += 1;
                    value.push(' ');
                }
                Some(c) if is_char(c) => {
                    self.pos += c.len_utf8();
                    value.push(c);
                }
                Some(_) => return Err(self.error(Kind::InvalidChar)),
            }
        }
    }
}

/// `VersionNum`: `1.` and digits.
fn is_version(value: &str) -> bool {
    value
        .strip_prefix("1.")
        .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether an encoding name means UTF-8 or its subset US-ASCII.
fn is_utf8(value: &str) -> bool {
    value.eq_ignore_ascii_case("utf-8") || value.eq_ignore_ascii_case("us-ascii")
}

/// `EncName`: a letter, then letters, digits, `.`, `_` and `-`.
fn is_encoding_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

enum Tag<'a> {
    Empty(Element),
    Open(Open<'a>),
}

fn push_text(element: &mut Element, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(Node::Text(last)) = element.children.last_mut() {
        last.push_str(text);
    } else {
        element.children.push(Node::Text(String::from(text)));
    }
}

fn normalize_line_ends(raw: &str) -> Cow<'_, str> {
    if raw.contains('\r') {
        Cow::Owned(raw.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(raw)
    }
}

/// Digits of a character reference, without sign or leading `+`. A value
/// too large for a `u32` saturates, so that it reads as no character.
fn parse_digits(digits: &str, radix: u32) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    let mut value: u32 = 0;
    for c in digits.chars() {
        let digit = c.to_digit(radix)?;
        value = value.saturating_mul(radix).saturating_add(digit);
    }
    Some(value)
}
