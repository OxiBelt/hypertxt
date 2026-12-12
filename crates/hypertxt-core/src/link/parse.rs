//! The parsing algorithms of RFC 8288 Appendix B.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::{Link, TargetAttribute};
use crate::ext_value::ExtValue;

/// Whether `b` is optional or bad whitespace.
fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// A cursor over a field value.
struct Cursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn skip_ows(&mut self) {
        while self.peek().is_some_and(is_ows) {
            self.pos += 1;
        }
    }

    /// Consumes up to, not including, the first byte for which `stop` holds.
    fn take_until(&mut self, stop: impl Fn(u8) -> bool) -> &[u8] {
        let start = self.pos;
        while self.peek().is_some_and(|b| !stop(b)) {
            self.pos += 1;
        }
        &self.input[start..self.pos]
    }

    /// Parsing a Quoted String (Appendix B.4); the cursor is on `"`.
    fn quoted_string(&mut self) -> Vec<u8> {
        self.pos += 1;
        let mut out = Vec::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'\\' => match self.peek() {
                    Some(next) => {
                        out.push(next);
                        self.pos += 1;
                    }
                    None => break,
                },
                b'"' => break,
                _ => out.push(b),
            }
        }
        out
    }
}

/// Text from field bytes: UTF-8 when it is, ISO-8859-1 otherwise (field
/// values are octets; RFC 9110 §5.5).
fn text(bytes: &[u8]) -> String {
    match core::str::from_utf8(bytes) {
        Ok(s) => String::from(s),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

/// A parameter as Appendix B.3 returns it: the name in lowercase and the
/// unquoted value.
struct Param {
    name: String,
    value: Vec<u8>,
}

/// Parsing Parameters (Appendix B.3).
fn parameters(c: &mut Cursor<'_>) -> Vec<Param> {
    let mut params = Vec::new();
    loop {
        c.skip_ows();
        if c.peek() != Some(b';') {
            return params;
        }
        c.pos += 1;
        c.skip_ows();
        let name = text(c.take_until(|b| is_ows(b) || matches!(b, b'=' | b';' | b',')))
            .to_ascii_lowercase();
        c.skip_ows();
        let value = if c.peek() == Some(b'=') {
            c.pos += 1;
            c.skip_ows();
            if c.peek() == Some(b'"') {
                c.quoted_string()
            } else {
                c.take_until(|b| matches!(b, b';' | b','))
                    .trim_ascii_end()
                    .to_vec()
            }
        } else {
            Vec::new()
        };
        params.push(Param { name, value });
        c.skip_ows();
        if matches!(c.peek(), None | Some(b',')) {
            return params;
        }
    }
}

/// Parsing a Link Field Value (Appendix B.2), appending to `links`. Commas
/// between link-values, and empty list elements (RFC 9110 §5.6.1), are
/// skipped; parsing stops at the first link-value that does not start
/// with `<` or whose `>` is missing. NUL, CR and LF, which no field value
/// holds, end the input, so that every parsed link serializes to a valid
/// field value.
pub(super) fn field_value(input: &[u8], links: &mut Vec<Link>) {
    let end = input
        .iter()
        .position(|&b| matches!(b, 0 | b'\r' | b'\n'))
        .unwrap_or(input.len());
    let mut c = Cursor {
        input: &input[..end],
        pos: 0,
    };
    loop {
        c.skip_ows();
        while c.peek() == Some(b',') {
            c.pos += 1;
            c.skip_ows();
        }
        if c.peek() != Some(b'<') {
            return;
        }
        c.pos += 1;
        let target = text(c.take_until(|b| b == b'>'));
        if c.peek() != Some(b'>') {
            return;
        }
        c.pos += 1;
        links.push(link(target, parameters(&mut c)));
    }
}

/// Builds a link from its target and parameters (Appendix B.2 steps 9 to
/// 16). Sets keep the work O(n log n) in the number of parameters and
/// relation types.
fn link(target: String, params: Vec<Param>) -> Link {
    let mut link = Link {
        target,
        ..Link::default()
    };
    let mut rel_seen = false;
    let mut rels = BTreeSet::new();
    // Names that may appear once (§3.4.1), with their extended forms, so
    // that a parsed link serializes to one that parses back the same.
    let mut once_seen = BTreeSet::new();
    let mut starred = BTreeSet::new();
    let mut attributes: Vec<(bool, TargetAttribute)> = Vec::new();
    for Param { name, value } in params {
        match name.as_str() {
            "" => {}
            "rel" => {
                if !rel_seen {
                    rel_seen = true;
                    for r in text(&value).split([' ', '\t']).filter(|r| !r.is_empty()) {
                        let r = r.to_ascii_lowercase();
                        if rels.insert(r.clone()) {
                            link.rel.push(r);
                        }
                    }
                }
            }
            "anchor" => {
                if link.anchor.is_none() {
                    link.anchor = Some(text(&value));
                }
            }
            _ => {
                let once = matches!(
                    name.as_str(),
                    "media" | "media*" | "title" | "title*" | "type" | "type*"
                );
                // Only an attribute that is kept counts: an extended value
                // that does not decode leaves the next one its place.
                if once && once_seen.contains(&name) {
                    continue;
                }
                let once_key = once.then(|| name.clone());
                let attribute = match name.strip_suffix('*') {
                    // `rel` and `anchor` have no extended form (Appendix B.2
                    // step 16.2 lets them be declined), and `x**` is no
                    // extended form of a valid name; an extended value that
                    // does not decode is dropped, so that the plain form
                    // applies (§3.4.2).
                    Some(base) => {
                        if base.is_empty()
                            || base.ends_with('*')
                            || matches!(base, "rel" | "anchor")
                        {
                            continue;
                        }
                        let Ok(v) = ExtValue::parse(&value) else {
                            continue;
                        };
                        starred.insert(String::from(base));
                        (
                            true,
                            TargetAttribute {
                                name: String::from(base),
                                language: v.language().map(String::from),
                                value: v.into_value(),
                            },
                        )
                    }
                    None => (
                        false,
                        TargetAttribute {
                            name,
                            value: text(&value),
                            language: None,
                        },
                    ),
                };
                once_seen.extend(once_key);
                attributes.push(attribute);
            }
        }
    }
    // A decoded `name*` replaces every plain `name` (Appendix B.2 step 16).
    link.attributes = attributes
        .into_iter()
        .filter(|(star, a)| *star || !starred.contains(&a.name))
        .map(|(_, a)| a)
        .collect();
    link
}
