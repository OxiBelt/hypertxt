//! Media types (RFC 9110 §8.3.1).
//!
//! A [`MediaType`] is the value of `Content-Type` and the unit of content
//! negotiation: a type, a subtype and parameters. Types, subtypes and
//! parameter names are case-insensitive and kept in lowercase; parameter
//! values are kept as sent, since whether they are case-sensitive depends
//! on the parameter (`charset` is not).
//!
//! ```
//! use whitetext_core::media_type::MediaType;
//!
//! let media: MediaType = "Text/HTML; Charset=\"UTF-8\"".parse().unwrap();
//! assert_eq!(media.essence(), "text/html");
//! assert_eq!(media.charset(), Some("UTF-8"));
//! assert_eq!(media.to_string(), "text/html;charset=UTF-8");
//! ```

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::field::{self, Cursor, InvalidField, ParamValue, Parameters};
use crate::header::HeaderValue;

/// A media type (RFC 9110 §8.3.1): `type/subtype` and parameters.
///
/// Equality compares the type, the subtype and the parameters in order,
/// names without regard to case and values exactly.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MediaType {
    /// `type/subtype`, in lowercase.
    essence: String,
    /// The length of the type.
    slash: usize,
    params: Parameters<'static>,
}

impl MediaType {
    /// `application/json` (RFC 8259).
    pub const APPLICATION_JSON: &'static str = "application/json";
    /// `application/octet-stream` (RFC 2046).
    pub const APPLICATION_OCTET_STREAM: &'static str = "application/octet-stream";
    /// `application/x-www-form-urlencoded`.
    pub const APPLICATION_FORM_URLENCODED: &'static str = "application/x-www-form-urlencoded";
    /// `multipart/byteranges` (RFC 9110 §14.6).
    pub const MULTIPART_BYTERANGES: &'static str = "multipart/byteranges";
    /// `multipart/form-data` (RFC 7578).
    pub const MULTIPART_FORM_DATA: &'static str = "multipart/form-data";
    /// `text/html`.
    pub const TEXT_HTML: &'static str = "text/html";
    /// `text/plain` (RFC 2046).
    pub const TEXT_PLAIN: &'static str = "text/plain";

    /// A media type without parameters, if `type_` and `subtype` are
    /// tokens.
    pub fn new(type_: &str, subtype: &str) -> Result<Self, InvalidField> {
        if !field::is_token(type_.as_bytes()) || !field::is_token(subtype.as_bytes()) {
            return Err(InvalidField);
        }
        let mut essence = String::with_capacity(type_.len() + 1 + subtype.len());
        essence.push_str(type_);
        essence.push('/');
        essence.push_str(subtype);
        essence.make_ascii_lowercase();
        Ok(Self {
            essence,
            slash: type_.len(),
            params: Parameters::default(),
        })
    }

    /// Parses `type "/" subtype parameters`, with optional whitespace
    /// around the value.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(field::trim_ows(bytes));
        let media = Self::parse_prefix(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(InvalidField);
        }
        Ok(media)
    }

    /// Parses a media type at the cursor, with its parameters, leaving what
    /// follows them (such as `,` in an `Accept` list) to the caller.
    ///
    /// `*` is a token, so this also reads media ranges such as `text/*`;
    /// it neither refuses ranges that `Accept` does not allow (`*/html`)
    /// nor separates a weight (`q`) from the parameters. Content
    /// negotiation reads `Accept` with its own media range type.
    pub fn parse_prefix(cursor: &mut Cursor<'_>) -> Result<Self, InvalidField> {
        let start = cursor.clone();
        let result = (|| {
            let type_ = cursor.token().ok_or(InvalidField)?;
            if !cursor.eat(b'/') {
                return Err(InvalidField);
            }
            let subtype = cursor.token().ok_or(InvalidField)?;
            let mut media = Self::new(type_, subtype)?;
            media.params = cursor.parameters()?.into_owned();
            Ok(media)
        })();
        if result.is_err() {
            *cursor = start;
        }
        result
    }

    /// The type, in lowercase.
    pub fn type_(&self) -> &str {
        &self.essence[..self.slash]
    }

    /// The subtype, in lowercase.
    pub fn subtype(&self) -> &str {
        &self.essence[self.slash + 1..]
    }

    /// `type/subtype`, in lowercase, without parameters.
    pub fn essence(&self) -> &str {
        &self.essence
    }

    /// The parameters, names in lowercase.
    pub fn params(&self) -> &Parameters<'static> {
        &self.params
    }

    /// Keeps the first `len` parameters.
    #[cfg(feature = "negotiation")]
    pub(crate) fn truncate_params(&mut self, len: usize) {
        self.params.truncate(len);
    }

    /// The value of the first parameter named `name`.
    pub fn param(&self, name: &str) -> Option<&ParamValue<'static>> {
        self.params.get(name)
    }

    /// The `charset` parameter, if it is text.
    pub fn charset(&self) -> Option<&str> {
        self.param("charset").and_then(ParamValue::to_str)
    }

    /// This media type with a parameter added after the others.
    pub fn with_param(
        mut self,
        name: &str,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, InvalidField> {
        if !field::is_token(name.as_bytes()) {
            return Err(InvalidField);
        }
        let value = value.into();
        if !value.iter().all(|&b| field::is_quoted_pair_char(b)) {
            return Err(InvalidField);
        }
        let mut params: Vec<_> = core::mem::take(&mut self.params)
            .iter()
            .map(|(n, v)| (String::from(n), v.clone()))
            .collect();
        params.push((String::from(name), ParamValue::new(Cow::Owned(value))));
        self.params = params.into_iter().collect();
        Ok(self)
    }

    /// Whether the essence is `essence`, without regard to case and
    /// ignoring parameters.
    pub fn is(&self, essence: &str) -> bool {
        self.essence.eq_ignore_ascii_case(essence)
    }

    /// The media type as a field value.
    pub fn to_header_value(&self) -> HeaderValue {
        // Tokens, `;`, `=`, and values a quoted string can carry, none of
        // which is NUL, CR or LF.
        HeaderValue::from_vec(self.to_bytes()).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(self.essence.as_bytes());
        // Names are tokens and values were checked when they were added.
        let _ = self.params.write_to(&mut out);
        out
    }
}

impl fmt::Display for MediaType {
    /// Formats `type/subtype;name=value`, quoting values that are not
    /// tokens. Values that are not UTF-8 are written escaped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::token::write_escaped(f, &self.to_bytes(), false)
    }
}

impl fmt::Debug for MediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MediaType({self})")
    }
}

impl FromStr for MediaType {
    type Err = InvalidField;

    fn from_str(s: &str) -> Result<Self, InvalidField> {
        Self::parse(s.as_bytes())
    }
}

impl TryFrom<&HeaderValue> for MediaType {
    type Error = InvalidField;

    fn try_from(value: &HeaderValue) -> Result<Self, InvalidField> {
        Self::parse(value.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn parses_and_formats() {
        let media = MediaType::parse(b" text/html ; charset=\"utf-8\" ; level=1 ").unwrap();
        assert_eq!((media.type_(), media.subtype()), ("text", "html"));
        assert_eq!(media.charset(), Some("utf-8"));
        assert_eq!(media.param("LEVEL").unwrap().as_bytes(), b"1");
        assert_eq!(media.to_string(), "text/html;charset=utf-8;level=1");
        assert_eq!(
            media.to_header_value().as_bytes(),
            b"text/html;charset=utf-8;level=1"
        );
        assert!(media.is("TEXT/Html"));
        // RFC 9110 §8.3.1: these are equivalent.
        let same = [
            "text/html;charset=utf-8",
            "Text/HTML;Charset=\"utf-8\"",
            "text/html; charset=\"utf-8\"",
        ];
        for text in same {
            let other: MediaType = text.parse().unwrap();
            assert_eq!(other.essence(), "text/html");
            assert!(other.charset().unwrap().eq_ignore_ascii_case("utf-8"));
        }
        let quoted = MediaType::parse(br#"multipart/form-data; boundary="a b\"c""#).unwrap();
        assert_eq!(quoted.param("boundary").unwrap().as_bytes(), br#"a b"c"#);
        assert_eq!(
            quoted.to_string(),
            r#"multipart/form-data;boundary="a b\"c""#
        );
        assert_eq!(MediaType::parse(quoted.to_string().as_bytes()), Ok(quoted));
    }

    #[test]
    fn refuses_malformed() {
        for bad in [
            &b""[..],
            b"text",
            b"text/",
            b"/html",
            b"text /html",
            b"text/ html",
            b"text/html;",
            b"text/html charset=x",
            b"text/html;charset",
            b"text/html;charset=\"x",
            b"text/html,text/plain",
            b"te(x)t/html",
        ] {
            // `text/html;` is an empty parameter, which is allowed.
            if bad == b"text/html;" {
                assert!(MediaType::parse(bad).is_ok());
                continue;
            }
            assert_eq!(MediaType::parse(bad), Err(InvalidField), "{bad:?}");
        }
    }

    #[test]
    fn builds() {
        let media = MediaType::new("Application", "JSON")
            .unwrap()
            .with_param("charset", "utf-8")
            .unwrap()
            .with_param("x", "a b")
            .unwrap();
        assert_eq!(
            media.to_string(),
            "application/json;charset=utf-8;x=\"a b\""
        );
        assert!(media.is(MediaType::APPLICATION_JSON));
        assert_eq!(MediaType::new("a b", "c"), Err(InvalidField));
        assert!(media.clone().with_param("a b", "c").is_err());
        assert!(media.with_param("a", "\n").is_err());
    }

    #[test]
    fn parses_prefix_of_a_list() {
        let mut cursor = Cursor::new(b"text/*;q=0.5, */*");
        let first = MediaType::parse_prefix(&mut cursor).unwrap();
        assert_eq!(
            (first.essence(), first.param("q").unwrap().as_bytes()),
            ("text/*", &b"0.5"[..])
        );
        assert!(cursor.list_separator());
        assert_eq!(
            MediaType::parse_prefix(&mut cursor).unwrap().essence(),
            "*/*"
        );
        let mut cursor = Cursor::new(b"text/;x");
        assert!(MediaType::parse_prefix(&mut cursor).is_err());
        assert_eq!(cursor.position(), 0);
    }
}
