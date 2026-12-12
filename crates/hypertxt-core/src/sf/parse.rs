//! Parsing Structured Fields (RFC 9651 §4.2).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{
    BareItem, Decimal, Dictionary, InnerList, Item, Key, List, ListEntry, Parameters, Token,
    is_key_char, is_key_start, is_token_char, is_token_start,
};
use crate::encoding::BASE64;

/// A field value that is not a valid Structured Field of the expected type
/// (RFC 9651 §4.2). The whole field must then be ignored, or the message
/// treated as malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    offset: usize,
    reason: &'static str,
}

impl ParseError {
    /// The offset in the (combined) field value at which parsing failed.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// What was wrong, in a few words.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid structured field: {} at offset {}",
            self.reason, self.offset
        )
    }
}

impl core::error::Error for ParseError {}

impl Item {
    /// Parses a field value as an Item (RFC 9651 §4.2, §4.2.3).
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        parse_field(input, Parser::item)
    }

    /// Parses an Item field sent as several field lines, combined with
    /// `", "` as RFC 9110 §5.3 and RFC 9651 §4.2 require. The combination of
    /// several lines is rarely an Item; it parses only when a String or
    /// Display String was split across lines, whose value then holds the
    /// comma (§4.2).
    pub fn parse_lines<I>(lines: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::parse(&combine(lines))
    }
}

impl List {
    /// Parses a field value as a List (RFC 9651 §4.2, §4.2.1).
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        parse_field(input, Parser::list)
    }

    /// Parses a List field sent as several field lines (for example
    /// `HeaderMap::get_all`), combined with `", "` as RFC 9110 §5.3 and
    /// RFC 9651 §4.2 require. No lines is an empty List.
    pub fn parse_lines<I>(lines: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::parse(&combine(lines))
    }
}

impl Dictionary {
    /// Parses a field value as a Dictionary (RFC 9651 §4.2, §4.2.2).
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        parse_field(input, Parser::dictionary)
    }

    /// Parses a Dictionary field sent as several field lines, combined with
    /// `", "` as RFC 9110 §5.3 and RFC 9651 §4.2 require. No lines is an
    /// empty Dictionary.
    pub fn parse_lines<I>(lines: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::parse(&combine(lines))
    }
}

/// The field lines joined with `", "`.
fn combine<I>(lines: I) -> Vec<u8>
where
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
{
    let mut out = Vec::new();
    for (i, line) in lines.into_iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(line.as_ref());
    }
    out
}

/// The top-level steps of RFC 9651 §4.2.
fn parse_field<'a, T>(
    input: &'a [u8],
    parse: impl FnOnce(&mut Parser<'a>) -> Result<T, ParseError>,
) -> Result<T, ParseError> {
    if let Some(offset) = input.iter().position(|b| !b.is_ascii()) {
        return Err(ParseError {
            offset,
            reason: "non-ASCII byte",
        });
    }
    let mut p = Parser { input, pos: 0 };
    p.skip_sp();
    let output = parse(&mut p)?;
    p.skip_sp();
    if p.pos < input.len() {
        return Err(p.error("unexpected trailing characters"));
    }
    Ok(output)
}

/// A cursor over an ASCII field value.
struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn error(&self, reason: &'static str) -> ParseError {
        ParseError {
            offset: self.pos,
            reason,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn skip_sp(&mut self) {
        while self.eat(b' ') {}
    }

    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    /// The separator after a List or Dictionary member (steps 2.2 to 2.6
    /// of §4.2.1, 2.6 to 2.10 of §4.2.2): `Ok(true)` when the input ends.
    fn member_separator(&mut self) -> Result<bool, ParseError> {
        self.skip_ows();
        if self.is_empty() {
            return Ok(true);
        }
        if !self.eat(b',') {
            return Err(self.error("expected a comma"));
        }
        self.skip_ows();
        if self.is_empty() {
            return Err(self.error("trailing comma"));
        }
        Ok(false)
    }

    /// Parsing a List (§4.2.1).
    fn list(&mut self) -> Result<List, ParseError> {
        let mut members = Vec::new();
        while !self.is_empty() {
            members.push(self.item_or_inner_list()?);
            if self.member_separator()? {
                break;
            }
        }
        Ok(List(members))
    }

    /// Parsing an Item or Inner List (§4.2.1.1).
    fn item_or_inner_list(&mut self) -> Result<ListEntry, ParseError> {
        if self.peek() == Some(b'(') {
            self.inner_list().map(ListEntry::InnerList)
        } else {
            self.item().map(ListEntry::Item)
        }
    }

    /// Parsing an Inner List (§4.2.1.2).
    fn inner_list(&mut self) -> Result<InnerList, ParseError> {
        if !self.eat(b'(') {
            return Err(self.error("expected an inner list"));
        }
        let mut items = Vec::new();
        while !self.is_empty() {
            self.skip_sp();
            if self.eat(b')') {
                let params = self.parameters()?;
                return Ok(InnerList { items, params });
            }
            items.push(self.item()?);
            if !matches!(self.peek(), Some(b' ' | b')')) {
                return Err(self.error("expected a space or the end of the inner list"));
            }
        }
        Err(self.error("unterminated inner list"))
    }

    /// Parsing a Dictionary (§4.2.2).
    fn dictionary(&mut self) -> Result<Dictionary, ParseError> {
        let mut dictionary = Dictionary::new();
        let mut index = BTreeMap::new();
        while !self.is_empty() {
            let key = self.key()?;
            let member = if self.eat(b'=') {
                self.item_or_inner_list()?
            } else {
                let params = self.parameters()?;
                ListEntry::Item(Item {
                    bare_item: BareItem::Boolean(true),
                    params,
                })
            };
            insert(&mut dictionary.0, &mut index, key, member);
            if self.member_separator()? {
                break;
            }
        }
        Ok(dictionary)
    }

    /// Parsing an Item (§4.2.3).
    fn item(&mut self) -> Result<Item, ParseError> {
        let bare_item = self.bare_item()?;
        let params = self.parameters()?;
        Ok(Item { bare_item, params })
    }

    /// Parsing a Bare Item (§4.2.3.1).
    fn bare_item(&mut self) -> Result<BareItem, ParseError> {
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'"') => self.string().map(BareItem::String),
            Some(b) if is_token_start(b) => Ok(BareItem::Token(self.token())),
            Some(b':') => self.byte_sequence().map(BareItem::ByteSequence),
            Some(b'?') => self.boolean().map(BareItem::Boolean),
            Some(b'@') => self.date().map(BareItem::Date),
            Some(b'%') => self.display_string().map(BareItem::DisplayString),
            _ => Err(self.error("unrecognized item type")),
        }
    }

    /// Parsing Parameters (§4.2.3.2).
    fn parameters(&mut self) -> Result<Parameters, ParseError> {
        let mut params = Parameters::new();
        let mut index = BTreeMap::new();
        while self.eat(b';') {
            self.skip_sp();
            let key = self.key()?;
            let value = if self.eat(b'=') {
                self.bare_item()?
            } else {
                BareItem::Boolean(true)
            };
            insert(&mut params.0, &mut index, key, value);
        }
        Ok(params)
    }

    /// Parsing a Key (§4.2.3.3).
    fn key(&mut self) -> Result<Key, ParseError> {
        match self.peek() {
            Some(b) if is_key_start(b) => {}
            _ => return Err(self.error("expected a key")),
        }
        let start = self.pos;
        while matches!(self.peek(), Some(b) if is_key_char(b)) {
            self.pos += 1;
        }
        Ok(Key(self.ascii(start)))
    }

    /// The input from `start` to the cursor, which is ASCII.
    fn ascii(&self, start: usize) -> String {
        self.input[start..self.pos]
            .iter()
            .map(|&b| char::from(b))
            .collect()
    }

    /// Parsing an Integer or Decimal (§4.2.4).
    fn number(&mut self) -> Result<BareItem, ParseError> {
        let negative = self.eat(b'-');
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return Err(self.error("expected a digit"));
        }
        // At most 15 digits for an Integer and 12 + 3 for a Decimal, so the
        // value fits an i64 with room to spare.
        let mut integer: i64 = 0;
        let mut digits = 0;
        let mut fraction: Option<(i64, usize)> = None;
        while let Some(b) = self.peek() {
            match (b, &mut fraction) {
                (b'0'..=b'9', None) => {
                    if digits == 15 {
                        return Err(self.error("integer has more than 15 digits"));
                    }
                    integer = integer * 10 + i64::from(b - b'0');
                    digits += 1;
                }
                (b'0'..=b'9', Some((value, count))) => {
                    if *count == 3 {
                        return Err(self.error("decimal has more than 3 fractional digits"));
                    }
                    *value = *value * 10 + i64::from(b - b'0');
                    *count += 1;
                }
                (b'.', None) => {
                    if digits > 12 {
                        return Err(self.error("decimal has more than 12 integer digits"));
                    }
                    fraction = Some((0, 0));
                }
                _ => break,
            }
            self.pos += 1;
        }
        let sign = if negative { -1 } else { 1 };
        match fraction {
            None => Ok(BareItem::Integer(sign * integer)),
            Some((_, 0)) => Err(self.error("decimal ends with a point")),
            Some((value, count)) => {
                let scale = [100, 10, 1][count - 1];
                let thousandths = integer * 1000 + value * scale;
                Ok(BareItem::Decimal(Decimal(sign * thousandths)))
            }
        }
    }

    /// Parsing a String (§4.2.5).
    fn string(&mut self) -> Result<String, ParseError> {
        if !self.eat(b'"') {
            return Err(self.error("expected a string"));
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'\\' => match self.peek() {
                    Some(next @ (b'"' | b'\\')) => {
                        self.pos += 1;
                        out.push(char::from(next));
                    }
                    Some(_) => return Err(self.error("invalid escape in string")),
                    None => break,
                },
                b'"' => return Ok(out),
                0x00..=0x1f | 0x7f..=0xff => {
                    self.pos -= 1;
                    return Err(self.error("control character in string"));
                }
                _ => out.push(char::from(b)),
            }
        }
        Err(self.error("unterminated string"))
    }

    /// Parsing a Token (§4.2.6); the caller checked the first character.
    fn token(&mut self) -> Token {
        let start = self.pos;
        self.pos += 1;
        while matches!(self.peek(), Some(b) if is_token_char(b)) {
            self.pos += 1;
        }
        Token(self.ascii(start))
    }

    /// Parsing a Byte Sequence (§4.2.7).
    fn byte_sequence(&mut self) -> Result<Vec<u8>, ParseError> {
        if !self.eat(b':') {
            return Err(self.error("expected a byte sequence"));
        }
        let rest = &self.input[self.pos..];
        let Some(len) = rest.iter().position(|&b| b == b':') else {
            return Err(self.error("unterminated byte sequence"));
        };
        let content = &rest[..len];
        let start = self.pos;
        // §4.2.7 lets a parser accept missing or extra `=` padding and
        // non-zero pad bits: leave the padding out and decode leniently.
        let data_len = content.len() - content.iter().rev().take_while(|&&b| b == b'=').count();
        let decoded = BASE64
            .decode_lenient(&content[..data_len])
            .map_err(|e| ParseError {
                offset: start + e.position(),
                reason: "invalid base64 in byte sequence",
            })?;
        self.pos += len + 1;
        Ok(decoded)
    }

    /// Parsing a Boolean (§4.2.8).
    fn boolean(&mut self) -> Result<bool, ParseError> {
        if !self.eat(b'?') {
            return Err(self.error("expected a boolean"));
        }
        if self.eat(b'1') {
            Ok(true)
        } else if self.eat(b'0') {
            Ok(false)
        } else {
            Err(self.error("invalid boolean"))
        }
    }

    /// Parsing a Date (§4.2.9).
    fn date(&mut self) -> Result<i64, ParseError> {
        if !self.eat(b'@') {
            return Err(self.error("expected a date"));
        }
        match self.number()? {
            BareItem::Integer(n) => Ok(n),
            _ => Err(self.error("date is not an integer")),
        }
    }

    /// Parsing a Display String (§4.2.10).
    fn display_string(&mut self) -> Result<String, ParseError> {
        if !(self.eat(b'%') && self.eat(b'"')) {
            return Err(self.error("expected a display string"));
        }
        let mut bytes = Vec::new();
        while let Some(b) = self.peek() {
            match b {
                0x00..=0x1f | 0x7f..=0xff => {
                    return Err(self.error("control character in display string"));
                }
                b'%' => {
                    let hex = self.input.get(self.pos + 1..self.pos + 3);
                    let octet = match hex {
                        Some(&[hi, lo]) => lower_hex(hi).zip(lower_hex(lo)),
                        _ => None,
                    };
                    let Some((hi, lo)) = octet else {
                        return Err(self.error("invalid percent-encoding in display string"));
                    };
                    bytes.push(hi << 4 | lo);
                    self.pos += 3;
                }
                b'"' => {
                    let start = self.pos;
                    self.pos += 1;
                    return String::from_utf8(bytes).map_err(|_| ParseError {
                        offset: start,
                        reason: "display string is not UTF-8",
                    });
                }
                _ => {
                    bytes.push(b);
                    self.pos += 1;
                }
            }
        }
        Err(self.error("unterminated display string"))
    }
}

/// Adds a parsed member to an ordered map: a duplicate key overwrites the
/// value in the position of the first one (RFC 9651 §4.2.2 step 2.4,
/// §4.2.3.2 step 2.7). `index` maps the keys to their positions, so that a
/// field of many keys parses in O(n log n) rather than O(n²).
fn insert<V>(members: &mut Vec<(Key, V)>, index: &mut BTreeMap<String, usize>, key: Key, value: V) {
    match index.get(key.as_str()) {
        Some(&i) => members[i].1 = value,
        None => {
            index.insert(key.0.clone(), members.len());
            members.push((key, value));
        }
    }
}

/// The value of a lowercase hexadecimal digit.
fn lower_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}
