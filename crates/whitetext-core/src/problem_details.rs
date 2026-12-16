//! Problem Details for HTTP APIs (RFC 9457, which obsoletes RFC 7807): the
//! `application/problem+json` format, which carries machine-readable
//! details of an error in a response.
//!
//! ```
//! use whitetext_core::StatusCode;
//! use whitetext_core::problem_details::ProblemDetails;
//!
//! let body = br#"{"type": "https://example.com/probs/out-of-credit",
//!     "title": "You do not have enough credit.", "status": "403",
//!     "balance": 30}"#;
//! let problem = ProblemDetails::parse(body)?;
//! assert_eq!(problem.problem_type(), "https://example.com/probs/out-of-credit");
//! assert_eq!(problem.status(), None); // a string, so ignored (§3.1)
//! assert_eq!(problem.extension("balance").and_then(|v| v.as_u64()), Some(30));
//!
//! let not_found = ProblemDetails::for_status(StatusCode::NOT_FOUND)
//!     .with_detail("No widget 7.");
//! assert_eq!(
//!     not_found.to_json(),
//!     r#"{"status":404,"title":"Not Found","detail":"No widget 7."}"#
//! );
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! A member of the wrong type is ignored, as if it were absent (§3.1), and
//! unknown members are kept as extensions, which a consumer that does not
//! know them must ignore (§3.2). `type` and `instance` are URI references
//! that may be relative to the document's base URI; they are returned as
//! sent. Consumers should not dereference `type` automatically (§3.1.1).
//!
//! A generator must send the `status` it puts in the object as the
//! response's status code (§3.1.2), and should not expose implementation
//! details such as stack traces (§5). The XML format of Appendix B is not
//! supported.

use alloc::string::String;
use core::fmt;

use crate::StatusCode;
use crate::json::{self, Number, Object, Value};

/// The media type of the JSON format (§3, §6).
pub const MEDIA_TYPE: &str = "application/problem+json";

/// The problem type of a problem with no semantics beyond its status code,
/// and the default when `type` is absent (§4.2.1).
pub const ABOUT_BLANK: &str = "about:blank";

const MEMBERS: [&str; 5] = ["type", "status", "title", "detail", "instance"];

/// A problem details object (§3).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProblemDetails {
    problem_type: Option<String>,
    status: Option<StatusCode>,
    title: Option<String>,
    detail: Option<String>,
    instance: Option<String>,
    extensions: Object,
}

impl ProblemDetails {
    /// A problem with no members, of type `about:blank`.
    pub fn new() -> Self {
        Self::default()
    }

    /// An `about:blank` problem for `status`, titled with its reason
    /// phrase when it has a registered one (§4.2.1).
    pub fn for_status(status: StatusCode) -> Self {
        Self {
            status: Some(status),
            title: status.canonical_reason().map(String::from),
            ..Self::default()
        }
    }

    /// Parses a problem details JSON document (§3). It must be a JSON
    /// object; members of the wrong type are ignored (§3.1) and other
    /// members are kept as extensions (§3.2). The document must follow
    /// the I-JSON rules of [`json`]: a repeated member name anywhere,
    /// even inside an extension, makes the whole document unreadable.
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        match Value::parse(input).map_err(ParseError::Json)? {
            Value::Object(object) => Ok(Self::from_object(object)),
            _ => Err(ParseError::NotAnObject),
        }
    }

    /// The problem details of a JSON object, as [`parse`](Self::parse)
    /// reads them.
    pub fn from_object(mut object: Object) -> Self {
        let mut string = |name: &str| match object.remove(name) {
            Some(Value::String(s)) => Some(s),
            _ => None,
        };
        let problem_type = string("type");
        let title = string("title");
        let detail = string("detail");
        let instance = string("instance");
        let status = object.remove("status").as_ref().and_then(status_code);
        Self {
            problem_type,
            status,
            title,
            detail,
            instance,
            extensions: object,
        }
    }

    /// The problem type URI reference: `type`, or [`ABOUT_BLANK`] when it
    /// is absent (§3.1.1).
    pub fn problem_type(&self) -> &str {
        self.problem_type.as_deref().unwrap_or(ABOUT_BLANK)
    }

    /// The status code that the generator gave (§3.1.2). It is advisory:
    /// generic HTTP software uses the response's status code.
    pub fn status(&self) -> Option<StatusCode> {
        self.status
    }

    /// The short summary of the problem type (§3.1.3).
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// The explanation of this occurrence (§3.1.4), for people: consumers
    /// should not parse it.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// The URI reference of this occurrence (§3.1.5).
    pub fn instance(&self) -> Option<&str> {
        self.instance.as_deref()
    }

    /// The extension members (§3.2), in order.
    pub fn extensions(&self) -> &Object {
        &self.extensions
    }

    /// The extension member `name` (§3.2).
    pub fn extension(&self, name: &str) -> Option<&Value> {
        self.extensions.get(name)
    }

    /// Sets the problem type URI reference; an absolute URI is
    /// recommended (§3.1.1).
    pub fn with_type(mut self, uri: impl Into<String>) -> Self {
        self.problem_type = Some(uri.into());
        self
    }

    /// Sets the status code, which must also be the response's (§3.1.2).
    /// Codes above 599 are not HTTP status codes (RFC 9110 §15), so they
    /// are left out of the JSON.
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = Some(status);
        self
    }

    /// Sets the title.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets the detail.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Sets the instance URI reference.
    pub fn with_instance(mut self, uri: impl Into<String>) -> Self {
        self.instance = Some(uri.into());
        self
    }

    /// Sets the extension member `name`. The names of the members of §3.1
    /// are refused; names should start with a letter and use only letters,
    /// digits and `_`, at least three characters long (§4).
    pub fn with_extension(
        mut self,
        name: impl Into<String>,
        value: impl Into<Value>,
    ) -> Result<Self, ReservedName> {
        let name = name.into();
        if MEMBERS.contains(&name.as_str()) {
            return Err(ReservedName);
        }
        self.extensions.insert(name, value);
        Ok(self)
    }

    /// The problem as a JSON object: the members of §3.1 that are set, in
    /// their order there, then the extensions.
    pub fn to_object(&self) -> Object {
        let mut o = Object::new();
        if let Some(t) = &self.problem_type {
            o.insert("type", t.as_str());
        }
        if let Some(status) = self.status.filter(|s| s.as_u16() <= 599) {
            o.insert("status", Number::from(u32::from(status.as_u16())));
        }
        let strings = [
            ("title", &self.title),
            ("detail", &self.detail),
            ("instance", &self.instance),
        ];
        for (name, value) in strings {
            if let Some(value) = value {
                o.insert(name, value.as_str());
            }
        }
        for (name, value) in self.extensions.iter() {
            o.insert(name, value.clone());
        }
        o
    }

    /// The JSON document, for a response with the [`MEDIA_TYPE`] content
    /// type.
    pub fn to_json(&self) -> String {
        Value::Object(self.to_object()).to_json()
    }
}

/// The status code of a `status` member: a JSON number (§3.1.2) whose
/// value, however written (`404`, `404.0`, `4.04e2`), is an integer from
/// 100 to 599, the range of HTTP status codes (RFC 9110 §15).
fn status_code(value: &Value) -> Option<StatusCode> {
    let n = value.as_f64()?;
    if !(100.0..=599.0).contains(&n) {
        return None;
    }
    // In range, so the cast only drops a fraction, which the comparison
    // detects.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let code = n as u16;
    if f64::from(code) != n {
        return None;
    }
    StatusCode::from_u16(code).ok()
}

/// A problem details document that cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The document is not JSON.
    Json(json::ParseError),
    /// The document is JSON but not an object (§3).
    NotAnObject,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => e.fmt(f),
            Self::NotAnObject => f.write_str("problem details are not a JSON object"),
        }
    }
}

impl core::error::Error for ParseError {}

/// An extension name that is a member of §3.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedName;

impl fmt::Display for ReservedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("extension name is a problem details member")
    }
}

impl core::error::Error for ReservedName {}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn parses_the_rfc_examples() {
        let p = ProblemDetails::parse(
            br#"{
             "type": "https://example.com/probs/out-of-credit",
             "title": "You do not have enough credit.",
             "detail": "Your current balance is 30, but that costs 50.",
             "instance": "/account/12345/msgs/abc",
             "balance": 30,
             "accounts": ["/account/12345",
                          "/account/67890"]
            }"#,
        )
        .unwrap();
        assert_eq!(p.problem_type(), "https://example.com/probs/out-of-credit");
        assert_eq!(p.title(), Some("You do not have enough credit."));
        assert_eq!(
            p.detail(),
            Some("Your current balance is 30, but that costs 50.")
        );
        assert_eq!(p.instance(), Some("/account/12345/msgs/abc"));
        assert_eq!(p.status(), None);
        assert_eq!(p.extensions().len(), 2);
        assert_eq!(
            p.extension("accounts")
                .and_then(Value::as_array)
                .map(<[_]>::len),
            Some(2)
        );

        let v = ProblemDetails::parse(
            br##"{"type": "https://example.net/validation-error",
                 "title": "Your request is not valid.",
                 "errors": [{"detail": "must be a positive integer", "pointer": "#/age"}]}"##,
        )
        .unwrap();
        assert!(v.extension("errors").is_some());
        assert_eq!(v.detail(), None);
    }

    #[test]
    fn ignores_members_of_the_wrong_type() {
        let p = ProblemDetails::parse(
            br#"{"type": 1, "status": 404.5, "title": null, "detail": ["x"],
                 "instance": {}, "x": true}"#,
        )
        .unwrap();
        assert_eq!(p.problem_type(), ABOUT_BLANK);
        assert_eq!(
            (p.status(), p.title(), p.detail(), p.instance()),
            (None, None, None, None)
        );
        assert_eq!(p.extensions().len(), 1);
        for status in [
            "99", "600", "799", "1000", "-404", "404.5", "70000", "\"404\"",
        ] {
            let body = alloc::format!(r#"{{"status": {status}}}"#);
            assert_eq!(
                ProblemDetails::parse(body.as_bytes()).unwrap().status(),
                None
            );
        }
        for status in ["503", "503.0", "5.03e2", "50300e-2"] {
            let body = alloc::format!(r#"{{"status": {status}}}"#);
            let p = ProblemDetails::parse(body.as_bytes()).unwrap();
            assert_eq!(
                p.status(),
                Some(StatusCode::SERVICE_UNAVAILABLE),
                "{status}"
            );
        }
    }

    #[test]
    fn refuses_documents_that_are_not_objects() {
        assert_eq!(ProblemDetails::parse(b"[]"), Err(ParseError::NotAnObject));
        assert!(matches!(
            ProblemDetails::parse(b"{"),
            Err(ParseError::Json(_))
        ));
    }

    #[test]
    fn builds_and_round_trips() {
        let p = ProblemDetails::new()
            .with_type("https://example.com/probs/out-of-credit")
            .with_status(StatusCode::FORBIDDEN)
            .with_title("You do not have enough credit.")
            .with_detail("Your current balance is 30, but that costs 50.")
            .with_instance("/account/12345/msgs/abc")
            .with_extension("balance", 30u64)
            .unwrap()
            .with_extension(
                "accounts",
                vec![Value::from("/account/12345"), Value::from("/account/67890")],
            )
            .unwrap();
        let json = p.to_json();
        assert!(
            json.starts_with(r#"{"type":"https://example.com/probs/out-of-credit","status":403,"#)
        );
        assert!(json.ends_with(r#""balance":30,"accounts":["/account/12345","/account/67890"]}"#));
        assert_eq!(ProblemDetails::parse(json.as_bytes()).unwrap(), p);
        assert_eq!(
            ProblemDetails::new().with_extension("status", 1u64),
            Err(ReservedName)
        );
        assert_eq!(ProblemDetails::new().to_json(), "{}");
        let teapot = ProblemDetails::for_status(StatusCode::from_u16(799).unwrap());
        assert_eq!(teapot.to_json(), "{}");
    }
}
