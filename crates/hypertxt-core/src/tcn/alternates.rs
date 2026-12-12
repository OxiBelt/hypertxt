//! The `Alternates` response field (RFC 2295 §8.3) and the variant
//! descriptions it lists (§5).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::feature::{Cursor, FeatureList, percent_decode};
use super::{Extension, InvalidTcn, RvsaVersion, header_value, is_uri_reference};
use crate::syntax::{media_type_essence, quoted_end, qvalue, split_list, trim_ows, write_qvalue};
use crate::token::is_token;
use crate::{HeaderMap, HeaderName, HeaderValue};

/// A variant description (RFC 2295 §5): the URI of a variant, its source
/// quality and the attributes that describe it, each at most once.
#[derive(Clone, Debug, PartialEq)]
pub struct VariantDescription {
    uri: String,
    source_quality: u16,
    media_type: Option<String>,
    charset: Option<String>,
    languages: Vec<String>,
    length: Option<u64>,
    features: Option<FeatureList>,
    description: Option<(String, Option<String>)>,
    /// Names in lowercase, values raw as written.
    extensions: Vec<(String, String)>,
}

impl VariantDescription {
    /// A description of the variant at `uri` (relative to the request
    /// URI, or absolute) with the source quality `source_quality` in
    /// thousandths, at most 1000 (§5.3).
    pub fn new(uri: &str, source_quality: u16) -> Result<Self, InvalidTcn> {
        if !is_uri_reference(uri) || source_quality > 1000 {
            return Err(InvalidTcn);
        }
        Ok(Self {
            uri: String::from(uri),
            source_quality,
            media_type: None,
            charset: None,
            languages: Vec::new(),
            length: None,
            features: None,
            description: None,
            extensions: Vec::new(),
        })
    }

    /// `self` with the `type` attribute: a media type without a
    /// `charset` parameter, which goes in the `charset` attribute
    /// instead (§5.4).
    pub fn with_type(mut self, media_type: &str) -> Result<Self, InvalidTcn> {
        media_type_essence(media_type.as_bytes()).ok_or(InvalidTcn)?;
        if has_charset(media_type.as_bytes()) {
            return Err(InvalidTcn);
        }
        self.media_type = Some(String::from(media_type.trim_matches([' ', '\t'])));
        Ok(self)
    }

    /// `self` with the `charset` attribute, a token.
    pub fn with_charset(mut self, charset: &str) -> Result<Self, InvalidTcn> {
        if !is_token(charset.as_bytes()) {
            return Err(InvalidTcn);
        }
        self.charset = Some(String::from(charset));
        Ok(self)
    }

    /// `self` with the `language` attribute: one or more language tags.
    pub fn with_languages(mut self, languages: &[&str]) -> Result<Self, InvalidTcn> {
        if languages.is_empty() || !languages.iter().all(|tag| is_language_tag(tag.as_bytes())) {
            return Err(InvalidTcn);
        }
        self.languages = languages.iter().map(|&tag| String::from(tag)).collect();
        Ok(self)
    }

    /// `self` with the `length` attribute: the length of the variant
    /// alone, in octets.
    pub fn with_length(mut self, length: u64) -> Self {
        self.length = Some(length);
        self
    }

    /// `self` with the `features` attribute (§6.4).
    pub fn with_features(mut self, features: FeatureList) -> Self {
        self.features = Some(features);
        self
    }

    /// `self` with the `description` attribute: text for people, in
    /// any language, and optionally the tag of that language (§5.6).
    pub fn with_description(
        mut self,
        text: &str,
        language: Option<&str>,
    ) -> Result<Self, InvalidTcn> {
        if language.is_some_and(|tag| !is_language_tag(tag.as_bytes())) {
            return Err(InvalidTcn);
        }
        self.description = Some((String::from(text), language.map(String::from)));
        Ok(self)
    }

    /// `self` with an extension attribute (§5.7): `name`, a token other
    /// than the attributes above and those already added, and `value`,
    /// raw as it is to be written (tokens, quoted-strings, inner
    /// whitespace and separators other than braces). Servers use names
    /// that start with `x-` for experiments.
    pub fn with_extension(mut self, name: &str, value: &str) -> Result<Self, InvalidTcn> {
        let name = name.to_ascii_lowercase();
        if self.extensions.iter().any(|(known, _)| *known == name) {
            return Err(InvalidTcn);
        }
        self.push_extension(name, value)?;
        Ok(self)
    }

    /// Adds an extension attribute whose name is known to be new.
    fn push_extension(&mut self, name: String, value: &str) -> Result<(), InvalidTcn> {
        let padded = value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']);
        if !is_token(name.as_bytes())
            || KNOWN.contains(&name.as_str())
            || padded
            || !is_extension_value(value.as_bytes())
        {
            return Err(InvalidTcn);
        }
        self.extensions.push((name, String::from(value)));
        Ok(())
    }

    /// The URI of the variant, as written: relative to the request URI,
    /// or absolute and on any host (§5.2). From a peer, it is unchecked
    /// data; see §14.2 before using or caching what it names.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The source quality, in thousandths.
    pub fn source_quality(&self) -> u16 {
        self.source_quality
    }

    /// The media type, as written.
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// The charset.
    pub fn charset(&self) -> Option<&str> {
        self.charset.as_deref()
    }

    /// The language tags, as written; empty without the attribute.
    pub fn languages(&self) -> impl Iterator<Item = &str> {
        self.languages.iter().map(String::as_str)
    }

    /// The length, in octets.
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// The features attribute.
    pub fn features(&self) -> Option<&FeatureList> {
        self.features.as_ref()
    }

    /// The description, decoded, and the tag of its language. From a
    /// peer, the text may hold any character, controls and line breaks
    /// included: sanitise it before showing it.
    pub fn description(&self) -> Option<(&str, Option<&str>)> {
        self.description
            .as_ref()
            .map(|(text, language)| (text.as_str(), language.as_deref()))
    }

    /// The extension attributes: names in lowercase, values raw.
    pub fn extensions(&self) -> impl Iterator<Item = (&str, &str)> {
        self.extensions
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// Reads the attributes after the URI and source quality.
    fn read_attributes(mut self, mut rest: &[u8]) -> Result<Self, InvalidTcn> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        loop {
            rest = trim_ows(rest);
            if rest.is_empty() {
                return Ok(self);
            }
            if rest[0] != b'{' {
                return Err(InvalidTcn);
            }
            let end = attribute_end(rest).ok_or(InvalidTcn)?;
            let attribute = trim_ows(&rest[1..end]);
            rest = &rest[end + 1..];
            let name_end = attribute
                .iter()
                .position(|&b| b == b' ' || b == b'\t')
                .unwrap_or(attribute.len());
            let name = text(&attribute[..name_end])?.to_ascii_lowercase();
            let value = trim_ows(&attribute[name_end..]);
            if !seen.insert(name.clone()) {
                return Err(InvalidTcn);
            }
            self = self.read_attribute(name, value)?;
        }
    }

    fn read_attribute(mut self, name: String, value: &[u8]) -> Result<Self, InvalidTcn> {
        match name.as_str() {
            "type" => self.with_type(text(value)?),
            "charset" => self.with_charset(text(value)?),
            "language" => {
                let mut tags = Vec::new();
                for item in split_list(value).ok_or(InvalidTcn)? {
                    let item = trim_ows(item);
                    if !item.is_empty() {
                        tags.push(text(item)?);
                    }
                }
                self.with_languages(&tags)
            }
            "length" => {
                let length = text(value)?;
                if !length.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(InvalidTcn);
                }
                Ok(self.with_length(length.parse().map_err(|_| InvalidTcn)?))
            }
            "features" => Ok(self.with_features(FeatureList::parse(value)?)),
            "description" => {
                let mut cursor = Cursor::new(value);
                if cursor.peek() != Some(b'"') {
                    return Err(InvalidTcn);
                }
                let escaped = cursor.quoted().ok_or(InvalidTcn)?;
                let decoded =
                    String::from_utf8(percent_decode(&escaped)).map_err(|_| InvalidTcn)?;
                let rest = &value[cursor.position()..];
                // A language tag is set off by whitespace.
                if rest.first().is_some_and(|&b| b != b' ' && b != b'\t') {
                    return Err(InvalidTcn);
                }
                let language = trim_ows(rest);
                let language = (!language.is_empty()).then(|| text(language)).transpose()?;
                self.with_description(&decoded, language)
            }
            _ => {
                self.push_extension(name, text(value)?)?;
                Ok(self)
            }
        }
    }

    fn write(&self, out: &mut String) {
        out.push_str("{\"");
        out.push_str(&self.uri);
        out.push_str("\" ");
        write_qvalue(self.source_quality, out);
        if let Some(media_type) = &self.media_type {
            attribute(out, "type", media_type);
        }
        if let Some(charset) = &self.charset {
            attribute(out, "charset", charset);
        }
        if !self.languages.is_empty() {
            attribute(out, "language", &self.languages.join(", "));
        }
        if let Some(length) = self.length {
            attribute(out, "length", &alloc::format!("{length}"));
        }
        if let Some(features) = &self.features {
            attribute(out, "features", &alloc::format!("{features}"));
        }
        if let Some((text, language)) = &self.description {
            let mut value = String::from("\"");
            for &b in text.as_bytes() {
                if (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b'\\' | b'%') {
                    value.push(char::from(b));
                } else {
                    value.push_str(&alloc::format!("%{b:02X}"));
                }
            }
            value.push('"');
            if let Some(language) = language {
                value.push(' ');
                value.push_str(language);
            }
            attribute(out, "description", &value);
        }
        for (name, value) in &self.extensions {
            if value.is_empty() {
                out.push_str(" {");
                out.push_str(name);
                out.push('}');
            } else {
                attribute(out, name, value);
            }
        }
        out.push('}');
    }
}

/// Whether a media type has a `charset` parameter.
fn has_charset(bytes: &[u8]) -> bool {
    let mut i = 0;
    let mut start = None;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += quoted_end(&bytes[i..]).unwrap_or(bytes.len() - i);
                continue;
            }
            b';' => start = Some(i + 1),
            b'=' => {
                if let Some(start) = start.take()
                    && trim_ows(&bytes[start..i]).eq_ignore_ascii_case(b"charset")
                {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// The attribute names of §5.1.
const KNOWN: [&str; 6] = [
    "type",
    "charset",
    "language",
    "length",
    "features",
    "description",
];

fn attribute(out: &mut String, name: &str, value: &str) {
    out.push_str(" {");
    out.push_str(name);
    out.push(' ');
    out.push_str(value);
    out.push('}');
}

/// The index of the `}` that ends the attribute at the start of `bytes`
/// (quoted strings skipped).
fn attribute_end(bytes: &[u8]) -> Option<usize> {
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'}' => return Some(i),
            b'"' => i += quoted_end(&bytes[i..])?,
            _ => i += 1,
        }
    }
    None
}

/// `*( token / quoted-string / LWS / extension-specials )`: visible ASCII
/// but `}`, and `"` only to start a quoted-string; spaces and tabs. A
/// `{` outside a quoted string is refused too, although RFC 2295 allows
/// it, so that braces in a field value always balance.
fn is_extension_value(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => match quoted_end(&bytes[i..]) {
                Some(len) => i += len,
                None => return false,
            },
            b'{' | b'}' => return false,
            b' ' | b'\t' | 0x21..=0x7e => i += 1,
            _ => return false,
        }
    }
    true
}

/// A language tag (RFC 5646 through RFC 9110 §8.5.1), loosely: subtags
/// of one to eight letters and digits, separated by `-`, the first of
/// letters.
fn is_language_tag(bytes: &[u8]) -> bool {
    let mut subtags = bytes.split(|&b| b == b'-');
    let first = subtags.next().unwrap_or_default();
    let valid = |subtag: &[u8]| (1..=8).contains(&subtag.len());
    valid(first)
        && first.iter().all(u8::is_ascii_alphabetic)
        && subtags.all(|subtag| valid(subtag) && subtag.iter().all(u8::is_ascii_alphanumeric))
}

fn text(bytes: &[u8]) -> Result<&str, InvalidTcn> {
    core::str::from_utf8(bytes).map_err(|_| InvalidTcn)
}

/// The `Alternates` response field (RFC 2295 §8.3): the variant list of
/// a negotiable resource, a fallback variant, and directives for the
/// negotiation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Alternates {
    variants: Vec<VariantDescription>,
    fallback: Option<String>,
    proxy_rvsa: Option<Vec<RvsaVersion>>,
    directives: Vec<Extension>,
}

impl Alternates {
    /// A list of `variants`, in order (the first wins a tie, §8.3).
    pub fn new(variants: Vec<VariantDescription>) -> Self {
        Self {
            variants,
            ..Self::default()
        }
    }

    /// `self` with the fallback variant at `uri`, which a user agent
    /// picks when all described variants are unacceptable.
    pub fn with_fallback(mut self, uri: &str) -> Result<Self, InvalidTcn> {
        if !is_uri_reference(uri) {
            return Err(InvalidTcn);
        }
        self.fallback = Some(String::from(uri));
        Ok(self)
    }

    /// `self` with the `proxy-rvsa` directive: the remote variant
    /// selection algorithms proxies may run (none for an empty list).
    pub fn with_proxy_rvsa(mut self, versions: Vec<RvsaVersion>) -> Self {
        self.proxy_rvsa = Some(versions);
        self
    }

    /// `self` with another directive (`extension-list-directive`), which
    /// clients ignore when they do not know it.
    pub fn with_directive(mut self, directive: Extension) -> Result<Self, InvalidTcn> {
        if directive.name() == "proxy-rvsa" {
            return Err(InvalidTcn);
        }
        self.directives.push(directive);
        Ok(self)
    }

    /// Parses one field value (`1#( variant-description /
    /// fallback-variant / list-directive )`).
    pub fn parse(value: &[u8]) -> Result<Self, InvalidTcn> {
        let mut alternates = Self::default();
        if !alternates.push(value)? {
            return Err(InvalidTcn);
        }
        Ok(alternates)
    }

    /// Reads every `Alternates` line of `headers` as one list:
    /// `Ok(None)` when there is none.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidTcn> {
        let mut alternates = None;
        for value in headers.get_all(HeaderName::ALTERNATES) {
            alternates
                .get_or_insert_with(Self::default)
                .push(value.as_bytes())?;
        }
        Ok(alternates)
    }

    /// Adds the elements of one field value; whether there were any.
    fn push(&mut self, value: &[u8]) -> Result<bool, InvalidTcn> {
        let mut any = false;
        for item in split_alternates(value).ok_or(InvalidTcn)? {
            let item = trim_ows(item);
            if item.is_empty() {
                continue;
            }
            any = true;
            if item[0] == b'{' {
                self.push_braced(item)?;
                continue;
            }
            let directive = Extension::parse(item)?;
            if directive.name() != "proxy-rvsa" {
                self.directives.push(directive);
                continue;
            }
            if self.proxy_rvsa.is_some() {
                return Err(InvalidTcn);
            }
            let quoted = directive.value().ok_or(InvalidTcn)?.as_bytes();
            if quoted.first() != Some(&b'"') || quoted.contains(&b'\\') {
                return Err(InvalidTcn);
            }
            let mut versions = Vec::new();
            for version in split_list(&quoted[1..quoted.len() - 1]).ok_or(InvalidTcn)? {
                let version = trim_ows(version);
                if !version.is_empty() {
                    versions.push(RvsaVersion::parse(version)?);
                }
            }
            self.proxy_rvsa = Some(versions);
        }
        Ok(any)
    }

    /// A variant description or the fallback variant.
    fn push_braced(&mut self, item: &[u8]) -> Result<(), InvalidTcn> {
        let inner = item
            .strip_suffix(b"}")
            .map(|inner| trim_ows(&inner[1..]))
            .ok_or(InvalidTcn)?;
        if inner.first() != Some(&b'"') {
            return Err(InvalidTcn);
        }
        let end = quoted_end(inner).ok_or(InvalidTcn)?;
        let uri = text(&inner[1..end - 1])?;
        let rest = trim_ows(&inner[end..]);
        if rest.is_empty() {
            if self.fallback.is_some() {
                return Err(InvalidTcn);
            }
            if !is_uri_reference(uri) {
                return Err(InvalidTcn);
            }
            self.fallback = Some(String::from(uri));
            return Ok(());
        }
        let quality_end = rest
            .iter()
            .position(|&b| matches!(b, b' ' | b'\t' | b'{'))
            .unwrap_or(rest.len());
        let quality = qvalue(&rest[..quality_end]).ok_or(InvalidTcn)?;
        let variant =
            VariantDescription::new(uri, quality)?.read_attributes(&rest[quality_end..])?;
        self.variants.push(variant);
        Ok(())
    }

    /// The variant descriptions, in order.
    pub fn variants(&self) -> &[VariantDescription] {
        &self.variants
    }

    /// The URI of the fallback variant, as written; unchecked data from
    /// a peer, like [`VariantDescription::uri`].
    pub fn fallback(&self) -> Option<&str> {
        self.fallback.as_deref()
    }

    /// The versions of the `proxy-rvsa` directive, if present.
    pub fn proxy_rvsa(&self) -> Option<&[RvsaVersion]> {
        self.proxy_rvsa.as_deref()
    }

    /// The other directives.
    pub fn directives(&self) -> &[Extension] {
        &self.directives
    }

    /// Whether any variant has an extension attribute. Proxies run no
    /// remote variant selection algorithm on a list with one they do not
    /// know (§5.7).
    pub fn has_extension_attributes(&self) -> bool {
        self.variants
            .iter()
            .any(|variant| !variant.extensions.is_empty())
    }

    /// Whether a proxy may run the algorithm `algorithm` on this list,
    /// as far as `proxy-rvsa` restricts it; the request's `Negotiate`
    /// restricts it too (§8.3), and so do unknown extension attributes
    /// (see [`has_extension_attributes`](Self::has_extension_attributes)).
    pub fn proxy_allows(&self, algorithm: RvsaVersion) -> bool {
        self.proxy_rvsa
            .as_ref()
            .is_none_or(|versions| versions.iter().any(|v| v.allows(algorithm)))
    }

    /// The field value: variants, then the fallback, then directives.
    /// A list with none of them writes an empty value, which is not a
    /// valid `Alternates`.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut parts: Vec<String> = Vec::new();
        for variant in &self.variants {
            let mut part = String::new();
            variant.write(&mut part);
            parts.push(part);
        }
        if let Some(fallback) = &self.fallback {
            parts.push(alloc::format!("{{\"{fallback}\"}}"));
        }
        if let Some(versions) = &self.proxy_rvsa {
            let versions: Vec<String> = versions.iter().map(|v| alloc::format!("{v}")).collect();
            parts.push(alloc::format!("proxy-rvsa=\"{}\"", versions.join(", ")));
        }
        for directive in &self.directives {
            let mut part = String::new();
            directive.write(&mut part);
            parts.push(part);
        }
        header_value(parts.join(", "))
    }
}

/// Splits a list at the commas outside quoted strings and braces; `None`
/// for an unterminated quoted string or unbalanced braces.
fn split_alternates(value: &[u8]) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b',' if depth == 0 => {
                items.push(&value[start..i]);
                start = i + 1;
            }
            b'{' => depth += 1,
            b'}' => depth = depth.checked_sub(1)?,
            b'"' => {
                i += quoted_end(&value[i..])?;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    items.push(&value[start..]);
    Some(items)
}

#[cfg(test)]
mod tests;
