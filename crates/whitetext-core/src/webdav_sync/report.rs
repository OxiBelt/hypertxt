//! The `DAV:sync-collection` report body and its response (RFC 6578 §3,
//! §6).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::StatusCode;
use crate::webdav::body::{expect, parse_root, required, single, text_element, value_text};
use crate::webdav::xml::{Element, Limits, Name, Node};
use crate::webdav::{BodyError, Depth, MultiStatus, Outcome};

/// How deep a synchronization reaches below the collection (RFC 6578
/// §3.3, §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncLevel {
    /// `1`: the internal members of the collection.
    One,
    /// `infinite`: all members, at any depth.
    Infinite,
}

impl SyncLevel {
    /// Parses the text of a `DAV:sync-level` element, without the
    /// whitespace around it. The keywords are compared exactly.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) {
            "1" => Some(Self::One),
            "infinite" => Some(Self::Infinite),
            _ => None,
        }
    }

    /// The level that an older client means by `depth` when its request
    /// has no `DAV:sync-level` (RFC 6578 Appendix A): `Depth: 1` is level
    /// 1, `Depth: infinity` level infinite. A missing `Depth` defaults to
    /// `0` for reports (RFC 3253 §3.6), which names no level, so it and
    /// `Depth: 0` give `None`.
    pub fn from_depth(depth: Option<Depth>) -> Option<Self> {
        match depth {
            Some(Depth::One) => Some(Self::One),
            Some(Depth::Infinity) => Some(Self::Infinite),
            Some(Depth::Zero) | None => None,
        }
    }

    /// The value as it is written.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::One => "1",
            Self::Infinite => "infinite",
        }
    }
}

impl fmt::Display for SyncLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `DAV:sync-collection` report request (RFC 6578 §3.2, §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncCollection {
    /// The token of the last synchronization, `None` for an empty
    /// `DAV:sync-token`, which asks for an initial synchronization (§3.4).
    /// The server checks it ([`SyncLog::since`](super::SyncLog::since)).
    pub sync_token: Option<String>,
    /// The `DAV:sync-level`. RFC 6578 requires it, but drafts before it
    /// had clients send the level in the `Depth` field instead; `None`
    /// when the element is missing, for the server to fall back on
    /// [`SyncLevel::from_depth`] as Appendix A suggests.
    pub level: Option<SyncLevel>,
    /// `DAV:limit` (RFC 5323 §5.17): the most changes the client wants
    /// in the response, from `DAV:nresults`; at least 1.
    pub limit: Option<u32>,
    /// The properties to report for each changed member (`DAV:prop`).
    pub properties: Vec<Name>,
}

impl SyncCollection {
    /// Parses a report request body whose root is `DAV:sync-collection`.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "sync-collection")?)
    }

    /// Reads a `DAV:sync-collection` element. Elements that RFC 6578 does
    /// not define are ignored (RFC 4918 §17); `DAV:sync-token` and
    /// `DAV:prop` must be there once, `DAV:sync-level` and `DAV:limit` at
    /// most once.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "sync-collection")?;
        let token = value_text(required(element, "sync-token")?);
        let level = match single(element, "sync-level")? {
            Some(level) => {
                Some(SyncLevel::parse(&level.text()).ok_or(BodyError::Invalid("sync-level"))?)
            }
            None => None,
        };
        let limit = match single(element, "limit")? {
            Some(limit) => Some(parse_limit(limit)?),
            None => None,
        };
        let properties = required(element, "prop")?
            .elements()
            .map(|e| e.name.clone())
            .collect();
        Ok(Self {
            sync_token: (!token.is_empty()).then_some(token),
            level,
            limit,
            properties,
        })
    }

    /// The `DAV:sync-collection` element. A missing level is left out.
    pub fn to_element(&self) -> Element {
        let mut root = Element::new(Name::dav("sync-collection")).with_child(text_element(
            "sync-token",
            self.sync_token.clone().unwrap_or_default(),
        ));
        if let Some(level) = self.level {
            root = root.with_child(text_element("sync-level", level.as_str()));
        }
        if let Some(limit) = self.limit {
            root = root.with_child(
                Element::new(Name::dav("limit"))
                    .with_child(text_element("nresults", alloc::format!("{limit}"))),
            );
        }
        let mut prop = Element::new(Name::dav("prop"));
        for name in &self.properties {
            prop.children
                .push(Node::Element(Element::new(name.clone())));
        }
        root.with_child(prop)
    }
}

/// The number in `DAV:limit`/`DAV:nresults`: a positive integer.
fn parse_limit(limit: &Element) -> Result<u32, BodyError> {
    let text = value_text(required(limit, "nresults")?);
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BodyError::Invalid("nresults"));
    }
    match text.parse::<u32>() {
        Ok(0) => Err(BodyError::Invalid("nresults")),
        Ok(n) => Ok(n),
        // More than fits is no limit a server could reach.
        Err(_) => Ok(u32::MAX),
    }
}

/// The response to a `DAV:sync-collection` report: a `DAV:multistatus`
/// with a `DAV:sync-token` after its responses (RFC 6578 §6.4).
///
/// Members that changed have a response with properties, members that
/// were removed one with 404 (Not Found); a truncated result has a 507
/// (Insufficient Storage) response for the request URI (§3.6), which
/// [`truncated`](Self::truncated) finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncResponse {
    /// The responses, one per member.
    pub multistatus: MultiStatus,
    /// The token of the state the response brings the client to.
    pub sync_token: String,
}

impl SyncResponse {
    /// Parses a 207 response body to a `DAV:sync-collection` report.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "multistatus")?)
    }

    /// Reads a `DAV:multistatus` element that has a `DAV:sync-token`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        let sync_token = value_text(required(element, "sync-token")?);
        if sync_token.is_empty() {
            return Err(BodyError::Invalid("sync-token"));
        }
        Ok(Self {
            multistatus: MultiStatus::from_element(element)?,
            sync_token,
        })
    }

    /// The `DAV:multistatus` element with the `DAV:sync-token` last.
    /// Fails when a response breaks the grammar
    /// ([`Response::to_element`](crate::webdav::Response::to_element)).
    pub fn to_element(&self) -> Result<Element, BodyError> {
        Ok(self
            .multistatus
            .to_element()?
            .with_child(text_element("sync-token", self.sync_token.as_str())))
    }

    /// Whether the server truncated the result (RFC 6578 §3.6): a
    /// response has status 507, which only the response for the request
    /// URI may have. The client then repeats the report with
    /// [`sync_token`](Self::sync_token) for the rest.
    pub fn truncated(&self) -> bool {
        self.multistatus.responses.iter().any(|response| {
            matches!(response.outcome, Outcome::Status(status) if status == StatusCode::INSUFFICIENT_STORAGE)
        })
    }
}
