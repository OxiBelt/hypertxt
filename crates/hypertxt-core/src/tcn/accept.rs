//! The `Accept-Features` request field (RFC 2295 §8.2), and what a
//! remote variant selection algorithm can learn from it.

use alloc::string::String;
use alloc::vec::Vec;

use super::feature::{Cursor, FeatureList, FeatureTag, Predicate, TagValue, in_range, product};
use super::{Extension, InvalidTcn, header_value};
use crate::syntax::{split_list, trim_ows};
use crate::token::is_token;
use crate::{HeaderMap, HeaderName, HeaderValue};

/// A feature expression of `Accept-Features` (`feature-expr`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FeatureExpr {
    /// `ftag`: the tag is present.
    Present(FeatureTag),
    /// `!ftag`: the tag is absent.
    Absent(FeatureTag),
    /// `ftag=V`: the tag is present with the value `V`.
    Equals(FeatureTag, TagValue),
    /// `ftag!=V`: the tag is present, but not with the value `V`.
    NotEquals(FeatureTag, TagValue),
    /// `ftag={V}`: the tag is present with the value `V` and no other.
    Exactly(FeatureTag, TagValue),
    /// `*`: the field does not describe the whole feature set.
    Any,
}

impl FeatureExpr {
    fn tag(&self) -> Option<&FeatureTag> {
        match self {
            Self::Present(tag)
            | Self::Absent(tag)
            | Self::Equals(tag, _)
            | Self::NotEquals(tag, _)
            | Self::Exactly(tag, _) => Some(tag),
            Self::Any => None,
        }
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Present(tag) => Predicate::Present(tag.clone()).write(out),
            Self::Absent(tag) => Predicate::Absent(tag.clone()).write(out),
            Self::Equals(tag, value) => Predicate::Equals(tag.clone(), value.clone()).write(out),
            Self::NotEquals(tag, value) => {
                Predicate::NotEquals(tag.clone(), value.clone()).write(out);
            }
            Self::Exactly(tag, value) => {
                tag.write(out);
                out.push_str("={");
                value.write(out);
                out.push('}');
            }
            Self::Any => out.push('*'),
        }
    }
}

/// The `Accept-Features` request field (RFC 2295 §8.2): what the user
/// agent tells about its feature set. A request without it is as if it
/// said `*`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AcceptFeatures {
    /// Each expression with its extensions (`feature-extension`, which
    /// RFC 2295 defines none of).
    entries: Vec<(FeatureExpr, Vec<Extension>)>,
    /// Whether no expression is `*`.
    complete: bool,
}

impl AcceptFeatures {
    /// A field of `exprs`, without extensions.
    pub fn new(exprs: Vec<FeatureExpr>) -> Self {
        Self {
            complete: !exprs.contains(&FeatureExpr::Any),
            entries: exprs.into_iter().map(|expr| (expr, Vec::new())).collect(),
        }
    }

    /// Parses one field value.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidTcn> {
        let mut accept = Self::new(Vec::new());
        accept.push(value)?;
        Ok(accept)
    }

    /// Reads every `Accept-Features` line of `headers` as one list:
    /// `Ok(None)` when there is none, which means `*`.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidTcn> {
        let mut accept = None;
        for value in headers.get_all(HeaderName::ACCEPT_FEATURES) {
            accept
                .get_or_insert_with(|| Self::new(Vec::new()))
                .push(value.as_bytes())?;
        }
        Ok(accept)
    }

    fn push(&mut self, value: &[u8]) -> Result<(), InvalidTcn> {
        for item in split_list(value).ok_or(InvalidTcn)? {
            let item = trim_ows(item);
            if !item.is_empty() {
                let entry = entry(item).ok_or(InvalidTcn)?;
                self.complete &= entry.0 != FeatureExpr::Any;
                self.entries.push(entry);
            }
        }
        Ok(())
    }

    /// The expressions, in order.
    pub fn exprs(&self) -> impl Iterator<Item = &FeatureExpr> {
        self.entries.iter().map(|(expr, _)| expr)
    }

    /// The extensions of each expression, in order.
    pub fn extensions(&self) -> impl Iterator<Item = (&FeatureExpr, &[Extension])> {
        self.entries
            .iter()
            .map(|(expr, extensions)| (expr, extensions.as_slice()))
    }

    /// Whether the field describes the whole feature set (no `*`).
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    fn about<'a>(&'a self, tag: &'a FeatureTag) -> impl Iterator<Item = &'a FeatureExpr> {
        self.exprs().filter(move |expr| expr.tag() == Some(tag))
    }

    /// Whether `tag` is present: `None` when the field does not tell.
    fn present(&self, tag: &FeatureTag) -> Option<bool> {
        let mut present = None;
        for expr in self.about(tag) {
            present = Some(!matches!(expr, FeatureExpr::Absent(_)));
        }
        present.or_else(|| self.is_complete().then_some(false))
    }

    /// Whether `tag` is present with `value`.
    fn has_value(&self, tag: &FeatureTag, value: &TagValue) -> Option<bool> {
        if self.present(tag) == Some(false) {
            return Some(false);
        }
        let mut found = None;
        for expr in self.about(tag) {
            match expr {
                FeatureExpr::Exactly(_, only) => return Some(only == value),
                FeatureExpr::Equals(_, known) if known == value => found = Some(true),
                FeatureExpr::NotEquals(_, known) if known == value => found = Some(false),
                _ => {}
            }
        }
        // Without `*`, the values listed are all the values.
        found.or_else(|| self.is_complete().then_some(false))
    }

    /// All the values of `tag`, when the field tells them.
    fn all_values(&self, tag: &FeatureTag) -> Option<Vec<TagValue>> {
        if self.present(tag) == Some(false) {
            return Some(Vec::new());
        }
        let mut values = Vec::new();
        for expr in self.about(tag) {
            match expr {
                FeatureExpr::Exactly(_, only) => return Some(alloc::vec![only.clone()]),
                FeatureExpr::Equals(_, value) => values.push(value.clone()),
                _ => {}
            }
        }
        self.is_complete().then_some(values)
    }

    /// A range on a tag with values the field does not all list: the
    /// highest value is at least the highest one listed, so a listed one
    /// above `high` makes it false, and one from `low` up makes it true
    /// when there is no `high`.
    fn partial_range(&self, tag: &FeatureTag, low: Option<u64>, high: Option<u64>) -> Option<bool> {
        let known = self
            .about(tag)
            .filter_map(|expr| match expr {
                FeatureExpr::Equals(_, value) => value.number(),
                _ => None,
            })
            .max()?;
        match high {
            Some(high) if known > high => Some(false),
            None if known >= low.unwrap_or(0) => Some(true),
            _ => None,
        }
    }

    /// The truth value of `predicate` for the user agent's feature set,
    /// as far as this field tells it (§8.2): `None` when it cannot be
    /// determined. With `blex, colordepth={5}, *`, `colordepth=[4-]` is
    /// true, `!blex` false, and `wuxta` cannot be determined.
    pub fn truth(&self, predicate: &Predicate) -> Option<bool> {
        match predicate {
            Predicate::Present(tag) => self.present(tag),
            Predicate::Absent(tag) => self.present(tag).map(|present| !present),
            Predicate::Equals(tag, value) => self.has_value(tag, value),
            Predicate::NotEquals(tag, value) => {
                match (self.present(tag), self.has_value(tag, value)) {
                    (Some(false), _) | (_, Some(true)) => Some(false),
                    (Some(true), Some(false)) => Some(true),
                    _ => None,
                }
            }
            Predicate::Range(tag, low, high) => match self.all_values(tag) {
                Some(values) => Some(in_range(&values, *low, *high)),
                None => self.partial_range(tag, *low, *high),
            },
        }
    }

    /// The quality degradation factor of a features attribute for the
    /// user agent (§6.4), when this field determines every element:
    /// `None` otherwise. A bag is true when any predicate is, false when
    /// all are.
    pub fn quality(&self, features: &FeatureList) -> Option<f64> {
        let mut factors = Vec::with_capacity(features.elements().len());
        for element in features.elements() {
            let mut truth = Some(false);
            for predicate in element.predicates() {
                match self.truth(predicate) {
                    Some(true) => {
                        truth = Some(true);
                        break;
                    }
                    Some(false) => {}
                    None => truth = None,
                }
            }
            factors.push(element.factor(truth?));
        }
        Some(product(factors))
    }

    /// The field value.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut value = String::new();
        for (i, (expr, extensions)) in self.entries.iter().enumerate() {
            if i > 0 {
                value.push_str(", ");
            }
            expr.write(&mut value);
            for extension in extensions {
                value.push(';');
                extension.write(&mut value);
            }
        }
        header_value(value)
    }
}

/// Reads `feature-expr *( ";" feature-extension )`.
fn entry(item: &[u8]) -> Option<(FeatureExpr, Vec<Extension>)> {
    let mut cursor = Cursor::new(item);
    let expr = expr(&mut cursor)?;
    let mut extensions = Vec::new();
    loop {
        cursor.skip_ows();
        if cursor.at_end() {
            return Some((expr, extensions));
        }
        if !cursor.eat(b';') {
            return None;
        }
        cursor.skip_ows();
        extensions.push(extension(&mut cursor)?);
    }
}

fn expr(cursor: &mut Cursor<'_>) -> Option<FeatureExpr> {
    let start = cursor.position();
    if cursor.token() == b"*" {
        // `*` alone; `*=x` is about the tag `*`.
        let after = cursor.position();
        cursor.skip_ows();
        if matches!(cursor.peek(), None | Some(b';')) {
            cursor.set_position(after);
            return Some(FeatureExpr::Any);
        }
    }
    cursor.set_position(start);
    // `ftag = { V }`, which the predicate reader does not know.
    if cursor.peek() != Some(b'!') {
        let tag = cursor.tag()?;
        cursor.skip_ows();
        if cursor.eat(b'=') {
            cursor.skip_ows();
            if cursor.eat(b'{') {
                cursor.skip_ows();
                let value = cursor.value()?;
                cursor.skip_ows();
                return cursor.eat(b'}').then_some(FeatureExpr::Exactly(tag, value));
            }
        }
        cursor.set_position(start);
    }
    Some(match cursor.predicate(true)? {
        Predicate::Present(tag) => FeatureExpr::Present(tag),
        Predicate::Absent(tag) => FeatureExpr::Absent(tag),
        Predicate::Equals(tag, value) => FeatureExpr::Equals(tag, value),
        Predicate::NotEquals(tag, value) => FeatureExpr::NotEquals(tag, value),
        Predicate::Range(..) => return None,
    })
}

/// `token [ "=" ( token / quoted-string ) ]`.
fn extension(cursor: &mut Cursor<'_>) -> Option<Extension> {
    let name = cursor.token();
    if !is_token(name) {
        return None;
    }
    let name = core::str::from_utf8(name).ok()?;
    let start = cursor.position();
    cursor.skip_ows();
    if !cursor.eat(b'=') {
        cursor.set_position(start);
        return Extension::new(name, None).ok();
    }
    cursor.skip_ows();
    let value_start = cursor.position();
    if cursor.peek() == Some(b'"') {
        cursor.quoted()?;
    } else {
        cursor.token();
    }
    let raw = core::str::from_utf8(cursor.since(value_start)).ok()?;
    Extension::new(name, Some(raw)).ok()
}

#[cfg(test)]
mod tests;
