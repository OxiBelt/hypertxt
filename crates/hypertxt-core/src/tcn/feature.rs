//! Feature negotiation (RFC 2295 §6): feature tags and their values,
//! feature sets, feature predicates and the features attribute of a
//! variant description.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::InvalidTcn;
use crate::syntax::quoted_end;
use crate::token::{is_tchar, is_token};

/// A feature tag (`ftag`, RFC 2295 §6.1): ASCII text, compared without
/// regard to case and kept in lowercase; a token and a quoted-string
/// with the same text are the same tag.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FeatureTag(String);

impl FeatureTag {
    /// A tag with the text `text`: visible ASCII, spaces and tabs, not
    /// empty.
    pub fn new(text: &str) -> Result<Self, InvalidTcn> {
        let valid = text
            .bytes()
            .all(|b| b == b' ' || b == b'\t' || b.is_ascii_graphic());
        if text.is_empty() || !valid {
            return Err(InvalidTcn);
        }
        Ok(Self(text.to_ascii_lowercase()))
    }

    /// The text, in lowercase.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Writes the tag: a token when that reads back as the same tag, a
    /// quoted-string otherwise (a `!` would read as a negation or `!=`,
    /// and `*` stands for any feature in `Accept-Features`).
    pub(crate) fn write(&self, out: &mut String) {
        if is_token(self.0.as_bytes()) && !self.0.contains('!') && self.0 != "*" {
            out.push_str(&self.0);
            return;
        }
        out.push('"');
        for c in self.0.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
    }
}

/// A feature tag value (`tag-value`, RFC 2295 §6.1.1): bytes, compared
/// octet by octet with `%` `HEX` `HEX` escapes decoded; a token and a
/// quoted-string with the same text are the same value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TagValue(Vec<u8>);

impl TagValue {
    /// A value with the decoded bytes `bytes`.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The decoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The value as a number (`1*DIGIT`), if it is one; numbers past
    /// `u64::MAX` count as `u64::MAX`.
    pub fn number(&self) -> Option<u64> {
        number(&self.0)
    }

    /// Reads an escaped value.
    fn decode(bytes: &[u8]) -> Self {
        Self(percent_decode(bytes))
    }

    /// Writes the value as a token, escaping with `%` every byte that is
    /// not a token character, and `%` itself; an empty value is `""`.
    pub(crate) fn write(&self, out: &mut String) {
        if self.0.is_empty() {
            out.push_str("\"\"");
            return;
        }
        for &b in &self.0 {
            if is_tchar(b) && b != b'%' {
                out.push(char::from(b));
            } else {
                out.push_str(&alloc::format!("%{b:02X}"));
            }
        }
    }
}

/// Decodes `%` `HEX` `HEX` escapes: each is one byte, and any other byte
/// (a `%` without two hex digits included) is itself.
pub(crate) fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(&high), Some(&low)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(high), Some(low)) = (hex(high), hex(low))
        {
            // Two hex digits make at most 0xff.
            out.push(u8::try_from(high * 16 + low).unwrap_or(u8::MAX));
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// `1*DIGIT` as a number, saturating at `u64::MAX`.
fn number(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(bytes.iter().fold(0u64, |n, &d| {
        n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
    }))
}

/// The feature set of a user agent (RFC 2295 §6.2): the tags that are
/// present, each with its (possibly empty) set of values. A tag not in
/// the set is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeatureSet {
    records: Vec<(FeatureTag, Vec<TagValue>)>,
}

impl FeatureSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes `tag` present, without adding a value.
    pub fn insert(&mut self, tag: FeatureTag) {
        self.record(tag);
    }

    /// Makes `tag` present with `value`, among any others.
    pub fn insert_value(&mut self, tag: FeatureTag, value: TagValue) {
        let values = self.record(tag);
        if !values.contains(&value) {
            values.push(value);
        }
    }

    fn record(&mut self, tag: FeatureTag) -> &mut Vec<TagValue> {
        let index = match self.records.iter().position(|(known, _)| *known == tag) {
            Some(index) => index,
            None => {
                self.records.push((tag, Vec::new()));
                self.records.len() - 1
            }
        };
        &mut self.records[index].1
    }

    /// Whether `tag` is present.
    pub fn contains(&self, tag: &FeatureTag) -> bool {
        self.records.iter().any(|(known, _)| known == tag)
    }

    /// The values of `tag`: empty when it is absent or has none.
    pub fn values(&self, tag: &FeatureTag) -> &[TagValue] {
        self.records
            .iter()
            .find(|(known, _)| known == tag)
            .map_or(&[], |(_, values)| values.as_slice())
    }
}

/// A feature predicate (`fpred`, RFC 2295 §6.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Predicate {
    /// `ftag`: the feature is present.
    Present(FeatureTag),
    /// `!ftag`: the feature is absent.
    Absent(FeatureTag),
    /// `ftag=V`: the feature is present with the value `V`.
    Equals(FeatureTag, TagValue),
    /// `ftag!=V`: the feature is present, but not with the value `V`.
    /// §6.3 words it "not present with the value V"; its examples and
    /// those of §8.2 count `screenwidth!=640` as false for an absent
    /// `screenwidth`, and §8.2 gives the same syntax this meaning, so an
    /// absent feature makes it false.
    NotEquals(FeatureTag, TagValue),
    /// `ftag=[N-M]`: the feature has a numeric value, and its highest
    /// numeric value is from `N` (0 if missing) to `M` (unbounded if
    /// missing).
    Range(FeatureTag, Option<u64>, Option<u64>),
}

impl Predicate {
    /// Parses one predicate, such as `!blex`, `paper=A4` or
    /// `dpi=[300-599]`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidTcn> {
        let mut cursor = Cursor::new(bytes);
        let predicate = cursor.predicate(false).ok_or(InvalidTcn)?;
        if !cursor.at_end() {
            return Err(InvalidTcn);
        }
        Ok(predicate)
    }

    /// The tag the predicate is about.
    pub fn tag(&self) -> &FeatureTag {
        match self {
            Self::Present(tag)
            | Self::Absent(tag)
            | Self::Equals(tag, _)
            | Self::NotEquals(tag, _)
            | Self::Range(tag, _, _) => tag,
        }
    }

    /// The truth value of the predicate for the feature set `set`
    /// (§6.3).
    pub fn evaluate(&self, set: &FeatureSet) -> bool {
        match self {
            Self::Present(tag) => set.contains(tag),
            Self::Absent(tag) => !set.contains(tag),
            Self::Equals(tag, value) => set.values(tag).contains(value),
            Self::NotEquals(tag, value) => set.contains(tag) && !set.values(tag).contains(value),
            Self::Range(tag, low, high) => in_range(set.values(tag), *low, *high),
        }
    }

    pub(crate) fn write(&self, out: &mut String) {
        match self {
            Self::Present(tag) => tag.write(out),
            Self::Absent(tag) => {
                out.push('!');
                tag.write(out);
            }
            Self::Equals(tag, value) | Self::NotEquals(tag, value) => {
                tag.write(out);
                out.push_str(if matches!(self, Self::Equals(..)) {
                    "="
                } else {
                    "!="
                });
                value.write(out);
            }
            Self::Range(tag, low, high) => {
                tag.write(out);
                out.push_str("=[");
                if let Some(low) = low {
                    out.push_str(&alloc::format!("{low}"));
                }
                out.push('-');
                if let Some(high) = high {
                    out.push_str(&alloc::format!("{high}"));
                }
                out.push(']');
            }
        }
    }
}

/// Whether the highest numeric value of `values` is from `low` to
/// `high`; false without a numeric value.
pub(crate) fn in_range(values: &[TagValue], low: Option<u64>, high: Option<u64>) -> bool {
    values
        .iter()
        .filter_map(TagValue::number)
        .max()
        .is_some_and(|max| max >= low.unwrap_or(0) && high.is_none_or(|high| max <= high))
}

/// An element of a features attribute (`feature-list-element`, RFC 2295
/// §6.4): a predicate or a bag of predicates (true when any is), and
/// the factors it yields when true and when false, in thousandths.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FeatureElement {
    predicates: Vec<Predicate>,
    bag: bool,
    true_improvement: u32,
    false_degradation: u32,
}

/// The largest `short-float` (`999.999`), in thousandths.
const MAX_FACTOR: u32 = 999_999;

impl FeatureElement {
    /// An element of one predicate, with the default factors (1 when
    /// true, 0 when false).
    pub fn new(predicate: Predicate) -> Self {
        Self {
            predicates: alloc::vec![predicate],
            bag: false,
            true_improvement: 1000,
            false_degradation: 0,
        }
    }

    /// A bag (`fpred-bag`), true when any of `predicates` is, with the
    /// default factors; `predicates` must not be empty.
    pub fn bag(predicates: Vec<Predicate>) -> Result<Self, InvalidTcn> {
        if predicates.is_empty() {
            return Err(InvalidTcn);
        }
        Ok(Self {
            predicates,
            bag: true,
            true_improvement: 1000,
            false_degradation: 0,
        })
    }

    /// `self` with the factors `true_improvement` and
    /// `false_degradation`, in thousandths, each at most `999_999`
    /// (`999.999`).
    pub fn with_factors(
        mut self,
        true_improvement: u32,
        false_degradation: u32,
    ) -> Result<Self, InvalidTcn> {
        if true_improvement > MAX_FACTOR || false_degradation > MAX_FACTOR {
            return Err(InvalidTcn);
        }
        self.true_improvement = true_improvement;
        self.false_degradation = false_degradation;
        Ok(self)
    }

    /// The predicates: one, or those of a bag.
    pub fn predicates(&self) -> &[Predicate] {
        &self.predicates
    }

    /// Whether this is a bag.
    pub fn is_bag(&self) -> bool {
        self.bag
    }

    /// The factor when true, in thousandths.
    pub fn true_improvement(&self) -> u32 {
        self.true_improvement
    }

    /// The factor when false, in thousandths.
    pub fn false_degradation(&self) -> u32 {
        self.false_degradation
    }

    /// The factor this element yields for a truth value, in thousandths.
    pub fn factor(&self, truth: bool) -> u32 {
        if truth {
            self.true_improvement
        } else {
            self.false_degradation
        }
    }

    fn write(&self, out: &mut String) {
        if self.bag {
            out.push('[');
        }
        for (i, predicate) in self.predicates.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            predicate.write(out);
        }
        if self.bag {
            out.push(']');
        }
        // The defaults: 1 and 0, or 1 and 1 once an improvement is given.
        match (self.true_improvement, self.false_degradation) {
            (1000, 0) => {}
            (improvement, 1000) => {
                out.push_str(";+");
                write_factor(improvement, out);
            }
            (1000, degradation) => {
                out.push_str(";-");
                write_factor(degradation, out);
            }
            (improvement, degradation) => {
                out.push_str(";+");
                write_factor(improvement, out);
                out.push('-');
                write_factor(degradation, out);
            }
        }
    }
}

/// The product of factors in thousandths: 0 as soon as one is 0, and at
/// most `f64::MAX`, so that it never becomes infinite or NaN.
pub(crate) fn product(factors: impl IntoIterator<Item = u32>) -> f64 {
    let mut product = 1.0f64;
    for factor in factors {
        if factor == 0 {
            return 0.0;
        }
        product = (product * f64::from(factor) / 1000.0).min(f64::MAX);
    }
    product
}

/// Writes thousandths as a `short-float`.
fn write_factor(thousandths: u32, out: &mut String) {
    out.push_str(&alloc::format!("{}", thousandths / 1000));
    let fraction = thousandths % 1000;
    if fraction > 0 {
        let digits = alloc::format!("{fraction:03}");
        out.push('.');
        out.push_str(digits.trim_end_matches('0'));
    }
}

/// The features attribute of a variant description (`feature-list`, RFC
/// 2295 §6.4): elements whose factors multiply into the quality
/// degradation factor of the features.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FeatureList {
    elements: Vec<FeatureElement>,
}

impl FeatureList {
    /// A list of `elements`, of which there must be at least one.
    pub fn new(elements: Vec<FeatureElement>) -> Result<Self, InvalidTcn> {
        if elements.is_empty() {
            return Err(InvalidTcn);
        }
        Ok(Self { elements })
    }

    /// Parses the elements, separated by whitespace, such as
    /// `!textonly [blebber !wolx] colordepth=3;+0.7`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidTcn> {
        let mut cursor = Cursor::new(bytes);
        let mut elements = Vec::new();
        loop {
            let spaced = cursor.skip_ows();
            if cursor.at_end() {
                break;
            }
            if !spaced && !elements.is_empty() {
                return Err(InvalidTcn);
            }
            elements.push(cursor.element().ok_or(InvalidTcn)?);
        }
        Self::new(elements)
    }

    /// The elements, in order.
    pub fn elements(&self) -> &[FeatureElement] {
        &self.elements
    }

    /// The quality degradation factor for the feature set `set`: the
    /// product of the factors of all elements (§6.4); it can exceed 1,
    /// and stays finite.
    pub fn quality(&self, set: &FeatureSet) -> f64 {
        product(self.elements.iter().map(|element| {
            let truth = element.predicates.iter().any(|p| p.evaluate(set));
            element.factor(truth)
        }))
    }

    pub(crate) fn write(&self, out: &mut String) {
        for (i, element) in self.elements.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            element.write(out);
        }
    }
}

impl fmt::Display for Predicate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.write(&mut out);
        f.write_str(&out)
    }
}

/// The text of the features attribute, as [`FeatureList::parse`] reads
/// it.
impl fmt::Display for FeatureList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.write(&mut out);
        f.write_str(&out)
    }
}

/// A reader of the feature syntax.
pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn set_position(&mut self, pos: usize) {
        self.pos = pos;
    }

    /// The bytes from `start` to here.
    pub(crate) fn since(&self, start: usize) -> &'a [u8] {
        &self.bytes[start..self.pos]
    }

    pub(crate) fn at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    pub(crate) fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.pos += 1;
        }
        found
    }

    /// Skips spaces and tabs; whether there were any.
    pub(crate) fn skip_ows(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
        self.pos > start
    }

    /// The token characters from here on, possibly none.
    pub(crate) fn token(&mut self) -> &'a [u8] {
        let start = self.pos;
        while self.peek().is_some_and(is_tchar) {
            self.pos += 1;
        }
        &self.bytes[start..self.pos]
    }

    /// A quoted-string, unescaped.
    pub(crate) fn quoted(&mut self) -> Option<Vec<u8>> {
        let len = quoted_end(&self.bytes[self.pos..])?;
        let inner = &self.bytes[self.pos + 1..self.pos + len - 1];
        self.pos += len;
        let mut out = Vec::with_capacity(inner.len());
        let mut escaped = false;
        for &b in inner {
            if b == b'\\' && !escaped {
                escaped = true;
                continue;
            }
            escaped = false;
            out.push(b);
        }
        Some(out)
    }

    /// A feature tag. A token tag ends before a `!=` that follows it.
    pub(crate) fn tag(&mut self) -> Option<FeatureTag> {
        if self.peek() == Some(b'"') {
            let text = self.quoted()?;
            return FeatureTag::new(core::str::from_utf8(&text).ok()?).ok();
        }
        let mut token = self.token();
        if token.len() > 1 && token.ends_with(b"!") && self.peek() == Some(b'=') {
            token = &token[..token.len() - 1];
            self.pos -= 1;
        }
        FeatureTag::new(core::str::from_utf8(token).ok()?).ok()
    }

    /// A tag value: a token or a quoted-string, `%` escapes decoded.
    pub(crate) fn value(&mut self) -> Option<TagValue> {
        if self.peek() == Some(b'"') {
            return Some(TagValue::decode(&self.quoted()?));
        }
        let token = self.token();
        (!token.is_empty()).then(|| TagValue::decode(token))
    }

    /// A predicate; with `spaced`, whitespace may surround `=` and `!=`
    /// (comma lists such as `Accept-Features`, unlike whitespace lists).
    pub(crate) fn predicate(&mut self, spaced: bool) -> Option<Predicate> {
        if self.peek() == Some(b'!') && self.bytes.get(self.pos + 1) != Some(&b'=') {
            self.pos += 1;
            return Some(Predicate::Absent(self.tag()?));
        }
        let tag = self.tag()?;
        let after_tag = self.pos;
        if spaced {
            self.skip_ows();
        }
        let negated = self.eat(b'!');
        if !self.eat(b'=') {
            self.pos = after_tag;
            return (!negated).then_some(Predicate::Present(tag));
        }
        if spaced {
            self.skip_ows();
        }
        if !negated && self.eat(b'[') {
            return self.range(tag);
        }
        let value = self.value()?;
        Some(if negated {
            Predicate::NotEquals(tag, value)
        } else {
            Predicate::Equals(tag, value)
        })
    }

    /// `[ number ] "-" [ number ] "]"`, after the `[`; whitespace is
    /// allowed inside, as RFC 2295 examples write it.
    fn range(&mut self, tag: FeatureTag) -> Option<Predicate> {
        self.skip_ows();
        let low = number(self.digits());
        self.skip_ows();
        if !self.eat(b'-') {
            return None;
        }
        self.skip_ows();
        let high = number(self.digits());
        self.skip_ows();
        self.eat(b']').then_some(Predicate::Range(tag, low, high))
    }

    fn digits(&mut self) -> &'a [u8] {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        &self.bytes[start..self.pos]
    }

    /// A `feature-list-element`.
    fn element(&mut self) -> Option<FeatureElement> {
        let mut element = if self.eat(b'[') {
            let mut predicates = Vec::new();
            loop {
                let spaced = self.skip_ows();
                if self.eat(b']') {
                    break;
                }
                // Predicates in a bag are separated by whitespace.
                if !predicates.is_empty() && !spaced {
                    return None;
                }
                predicates.push(self.predicate(false)?);
            }
            FeatureElement::bag(predicates).ok()?
        } else {
            FeatureElement::new(self.predicate(false)?)
        };
        if self.eat(b';') {
            let improvement = if self.eat(b'+') {
                Some(self.factor()?)
            } else {
                None
            };
            let degradation = if self.eat(b'-') {
                Some(self.factor()?)
            } else {
                None
            };
            let default_degradation = if improvement.is_some() { 1000 } else { 0 };
            element = element
                .with_factors(
                    improvement.unwrap_or(1000),
                    degradation.unwrap_or(default_degradation),
                )
                .ok()?;
        }
        Some(element)
    }

    /// A `short-float` (`1*3DIGIT [ "." 0*3DIGIT ]`), in thousandths.
    fn factor(&mut self) -> Option<u32> {
        let whole = self.digits();
        if whole.is_empty() || whole.len() > 3 {
            return None;
        }
        let mut thousandths = whole
            .iter()
            .fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'))
            * 1000;
        if self.eat(b'.') {
            let fraction = self.digits();
            if fraction.len() > 3 {
                return None;
            }
            for (i, &d) in fraction.iter().enumerate() {
                thousandths += u32::from(d - b'0') * [100, 10, 1][i];
            }
        }
        Some(thousandths)
    }
}

#[cfg(test)]
mod tests;
