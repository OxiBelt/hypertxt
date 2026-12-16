//! The `Proxy-Status` response field (RFC 9209), with the
//! `next-hop-aliases` parameter (RFC 9532).
//!
//! Each intermediary that handled a response can add a member to the
//! field, a Structured Field List: its name, a String or Token, with
//! parameters that say what happened, such as the `error` it ran into, the
//! `next-hop` it forwarded the request to and the `received-status` it
//! got back (§2.1). The first member comes from the intermediary closest
//! to the origin server, the last from the one closest to the client.
//!
//! ```
//! use whitetext_core::proxy_status::{self, ErrorType, Member, ProxyStatus};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue, StatusCode};
//!
//! let mut headers = HeaderMap::new();
//! headers.append(HeaderName::PROXY_STATUS, HeaderValue::from_static("revproxy1.example.net"));
//!
//! // A CDN that could not reach the next hop in time adds its member.
//! let member = Member::new("ExampleCDN")?
//!     .with_error(ErrorType::ConnectionTimeout)
//!     .with_next_hop("backend.example.org:8001")?;
//! proxy_status::append(&mut headers, &member)?;
//! assert_eq!(ErrorType::ConnectionTimeout.recommended_status(), Some(StatusCode::GATEWAY_TIMEOUT));
//!
//! let field = ProxyStatus::from_headers(&headers)?;
//! let last = &field.members()[1];
//! assert_eq!(last.name(), "ExampleCDN");
//! assert_eq!(last.error(), Some(ErrorType::ConnectionTimeout));
//! assert_eq!(last.next_hop(), Some("backend.example.org:8001"));
//! # Ok::<(), whitetext_core::proxy_status::InvalidProxyStatus>(())
//! ```
//!
//! Parameters of the wrong type, like unknown ones, are ignored (§2.1);
//! the typed getters then return `None`, and [`Member::param`] gives the
//! raw value of any parameter, such as the extra parameters of an error
//! type (`rcode`, `status-code`, `body-size`, …). A member that is not a
//! String or Token, or a value that is not a List, makes the field
//! invalid.
//!
//! Origin servers must not send the field (§2). An intermediary that adds
//! a member should keep the existing ones (§2), and should send the field
//! in the header section; when it can only report an error in the trailer
//! section, it must have added a member with the same name to the header
//! section, and a client can then [`promote`] the trailer field.

mod aliases;
mod error_type;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::sf::{BareItem, Item, Key, List, ListEntry, Parameters, Token};
use crate::{HeaderMap, HeaderName, HeaderValue, StatusCode};

pub use error_type::ErrorType;

/// A `Proxy-Status` field value: the members of the intermediaries that
/// handled a response, the one closest to the origin first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProxyStatus {
    members: Vec<Member>,
}

impl ProxyStatus {
    /// An empty field.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses the field from its field lines, combined as one List (RFC
    /// 9651 §4.2). No lines make an empty field.
    pub fn parse_lines<I>(lines: I) -> Result<Self, InvalidProxyStatus>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut lines = lines.into_iter().peekable();
        if lines.peek().is_none() {
            return Ok(Self::new());
        }
        let list = List::parse_lines(lines).map_err(|_| InvalidProxyStatus)?;
        let members = list
            .iter()
            .map(|entry| match entry {
                ListEntry::Item(item) => Member::from_item(item.clone()),
                ListEntry::InnerList(_) => Err(InvalidProxyStatus),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { members })
    }

    /// The `Proxy-Status` header field of `headers`, or an empty field.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, InvalidProxyStatus> {
        Self::parse_lines(
            headers
                .get_all(HeaderName::PROXY_STATUS)
                .map(HeaderValue::as_bytes),
        )
    }

    /// The members, the intermediary closest to the origin first.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// Whether the field has no member.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Adds a member at the end, as the next intermediary towards the
    /// client does.
    pub fn push(&mut self, member: Member) {
        self.members.push(member);
    }

    /// The field value, or `None` for an empty field, which is not sent.
    pub fn to_header_value(&self) -> Option<HeaderValue> {
        if self.members.is_empty() {
            return None;
        }
        let list = List(
            self.members
                .iter()
                .map(|m| ListEntry::Item(m.item.clone()))
                .collect(),
        );
        // Members hold only values that serialize.
        list.to_header_value().ok()
    }
}

/// Adds `member` to the `Proxy-Status` field of `headers` as a new field
/// line at the end, which makes it the last member of the List (§2).
pub fn append(headers: &mut HeaderMap, member: &Member) -> Result<(), InvalidProxyStatus> {
    headers.append(HeaderName::PROXY_STATUS, member.to_header_value()?);
    Ok(())
}

/// Promotes the trailer field `trailer` into the header field `header`
/// (RFC 9209 §2): each trailer member replaces, parameters included, the
/// first header member with the same name; trailer members without one
/// are dropped. Afterwards the trailer field can be removed.
pub fn promote(header: &mut ProxyStatus, trailer: &ProxyStatus) {
    for member in &trailer.members {
        if let Some(slot) = header
            .members
            .iter_mut()
            .find(|m| m.name() == member.name())
        {
            *slot = member.clone();
        }
    }
}

/// One intermediary's member of a `Proxy-Status` field: its name and
/// parameters.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Member {
    item: Item,
}

impl Member {
    /// A member for the intermediary `name`, such as a service name, a
    /// host name, an IP address or a generated string (§2): a Token when it
    /// has Token syntax, a String otherwise, which must be printable ASCII.
    pub fn new(name: &str) -> Result<Self, InvalidProxyStatus> {
        let bare = match Token::new(name) {
            Ok(token) => BareItem::Token(token),
            Err(_) => BareItem::String(String::from(name)),
        };
        let item = Item::new(bare);
        if name.is_empty() || item.bare_item.serialize().is_err() {
            return Err(InvalidProxyStatus);
        }
        Ok(Self { item })
    }

    fn from_item(item: Item) -> Result<Self, InvalidProxyStatus> {
        match &item.bare_item {
            // An intermediary's name is not empty, as in `new` (§2).
            BareItem::String(s) if s.is_empty() => Err(InvalidProxyStatus),
            BareItem::String(_) | BareItem::Token(_) => Ok(Self { item }),
            _ => Err(InvalidProxyStatus),
        }
    }

    /// The intermediary's name, compared character by character (§2).
    pub fn name(&self) -> &str {
        match &self.item.bare_item {
            BareItem::Token(token) => token.as_str(),
            BareItem::String(s) => s,
            // Members are built from Strings and Tokens only.
            _ => "",
        }
    }

    /// The member as a Structured Field Item.
    pub fn as_item(&self) -> &Item {
        &self.item
    }

    /// The parameters, in their order.
    pub fn params(&self) -> &Parameters {
        &self.item.params
    }

    /// The parameter `key`, whatever its type.
    pub fn param(&self, key: &str) -> Option<&BareItem> {
        self.item.params.get(key)
    }

    /// `error` (§2.1.1): the problem the intermediary ran into. Not a
    /// Token: ignored.
    pub fn error(&self) -> Option<ErrorType> {
        self.param("error")?.as_token().map(ErrorType::from_token)
    }

    /// `next-hop` (§2.1.2): the intermediary or origin server selected to
    /// obtain the response.
    pub fn next_hop(&self) -> Option<&str> {
        string_or_token(self.param("next-hop")?)
    }

    /// `next-protocol` (§2.1.3): the ALPN protocol identifier used towards
    /// the next hop, from a Token or a Byte Sequence.
    pub fn next_protocol(&self) -> Option<&[u8]> {
        match self.param("next-protocol")? {
            BareItem::Token(token) => Some(token.as_str().as_bytes()),
            BareItem::ByteSequence(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// `received-status` (§2.1.4): the status the next hop answered with.
    /// An Integer that is not a status code (100 to 999) is ignored.
    pub fn received_status(&self) -> Option<StatusCode> {
        let n = self.param("received-status")?.as_integer()?;
        StatusCode::from_u16(u16::try_from(n).ok()?).ok()
    }

    /// `details` (§2.1.5): more information, as a String.
    pub fn details(&self) -> Option<&str> {
        self.param("details")?.as_string()
    }

    /// `next-hop-aliases` (RFC 9532): the DNS names, in presentation
    /// format, met while resolving the next hop, in the order they came;
    /// empty when the proxy met no CNAME record. A value that does not
    /// decode is an error. This is a hint, not to be used for security
    /// decisions (RFC 9532 §4).
    pub fn next_hop_aliases(&self) -> Option<Result<Vec<String>, InvalidProxyStatus>> {
        let value = self.param("next-hop-aliases")?.as_string()?;
        Some(aliases::decode(value))
    }

    /// The member with `error`.
    pub fn with_error(self, error: ErrorType) -> Self {
        match error.token() {
            Some(token) => self.with_known("error", BareItem::Token(token)),
            None => self,
        }
    }

    /// The member with `next-hop`: a host name, IP address or alias, as a
    /// Token when it has Token syntax and a String otherwise.
    pub fn with_next_hop(self, next_hop: &str) -> Result<Self, InvalidProxyStatus> {
        let bare = match Token::new(next_hop) {
            Ok(token) => BareItem::Token(token),
            Err(_) => BareItem::String(String::from(next_hop)),
        };
        self.with_param("next-hop", bare)
    }

    /// The member with `next-protocol`: a Token when the ALPN identifier is
    /// one in ASCII, as §2.1.3 requires, and a Byte Sequence otherwise.
    pub fn with_next_protocol(self, alpn: &[u8]) -> Result<Self, InvalidProxyStatus> {
        if alpn.is_empty() {
            return Err(InvalidProxyStatus);
        }
        let bare = match core::str::from_utf8(alpn)
            .ok()
            .and_then(|s| Token::new(s).ok())
        {
            Some(token) => BareItem::Token(token),
            None => BareItem::ByteSequence(alpn.to_vec()),
        };
        self.with_param("next-protocol", bare)
    }

    /// The member with `received-status`.
    pub fn with_received_status(self, status: StatusCode) -> Self {
        self.with_known(
            "received-status",
            BareItem::Integer(i64::from(status.as_u16())),
        )
    }

    /// The member with `details`, which must be printable ASCII.
    pub fn with_details(self, details: &str) -> Result<Self, InvalidProxyStatus> {
        self.with_param("details", BareItem::String(String::from(details)))
    }

    /// The member with `next-hop-aliases` (RFC 9532): `names` are DNS names
    /// in presentation format (`\.` for a dot inside a label, `\\` for a
    /// backslash), percent-encoded outside the URI unreserved characters.
    /// No names send the empty string: no CNAME records were met.
    pub fn with_next_hop_aliases<'a>(
        self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, InvalidProxyStatus> {
        let value = aliases::encode(names)?;
        self.with_param("next-hop-aliases", BareItem::String(value))
    }

    /// The member with the parameter `key`, such as an extra parameter of
    /// the error type (`rcode`, `status-code`, …), replacing an earlier
    /// value. `key` must be a Structured Field key and `value` must
    /// serialize.
    pub fn with_param(mut self, key: &str, value: BareItem) -> Result<Self, InvalidProxyStatus> {
        let key = Key::new(key).map_err(|_| InvalidProxyStatus)?;
        value.serialize().map_err(|_| InvalidProxyStatus)?;
        self.item.params.insert(key, value);
        Ok(self)
    }

    /// Sets a parameter whose key and value are known to be valid.
    fn with_known(self, key: &str, value: BareItem) -> Self {
        let fallback = self.clone();
        self.with_param(key, value).unwrap_or(fallback)
    }

    /// The member as a field value of its own.
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidProxyStatus> {
        List(alloc::vec![ListEntry::Item(self.item.clone())])
            .to_header_value()
            .map_err(|_| InvalidProxyStatus)
    }
}

fn string_or_token(item: &BareItem) -> Option<&str> {
    match item {
        BareItem::Token(token) => Some(token.as_str()),
        BareItem::String(s) => Some(s),
        _ => None,
    }
}

/// A `Proxy-Status` value that is not a List of Strings and Tokens, or a
/// name or parameter that cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidProxyStatus;

impl fmt::Display for InvalidProxyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Proxy-Status field")
    }
}

impl core::error::Error for InvalidProxyStatus {}

#[cfg(test)]
mod tests;
