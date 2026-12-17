//! Request bodies and reports of the basic versioning packages.
//!
//! The DeltaV bodies are `ANY` elements: elements this module does not
//! know are ignored, so that later extensions can add their own (RFC
//! 3253 §1.5).

use alloc::string::String;
use alloc::vec::Vec;

use crate::webdav::body::{BodyError, expect, hrefs, parse_root, required, single, value_text};
use crate::webdav::xml::{Element, Limits, Name, Node};

/// Reads `body` as `DAV:<root>`, or `None` for an empty body, which every
/// method with an optional body allows.
pub(super) fn optional_root(
    body: &[u8],
    limits: &Limits,
    root: &'static str,
) -> Result<Option<Element>, BodyError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    parse_root(body, limits, root).map(Some)
}

/// Whether `element` has a `DAV:<local>` flag child, at most once.
fn flag(element: &Element, local: &'static str) -> Result<bool, BodyError> {
    Ok(single(element, local)?.is_some())
}

/// A `DAV:href` element.
fn href(uri: &str) -> Element {
    crate::webdav::body::href(uri)
}

/// A `DAV:<local>` element holding one `DAV:href`.
fn wrapped_href(local: &'static str, uri: &str) -> Element {
    Element::new(Name::dav(local)).with_child(href(uri))
}

/// The one non-empty `DAV:href` inside `element`.
fn one_href(element: &Element, what: &'static str) -> Result<String, BodyError> {
    let uri = value_text(required(element, "href")?);
    if uri.is_empty() {
        return Err(BodyError::Invalid(what));
    }
    Ok(uri)
}

/// The names in a `DAV:prop` element.
fn prop_names(prop: &Element) -> Vec<Name> {
    prop.elements().map(|e| e.name.clone()).collect()
}

/// A `DAV:prop` element with an empty element for each name.
fn prop(names: &[Name]) -> Element {
    let mut prop = Element::new(Name::dav("prop"));
    for name in names {
        prop.children
            .push(Node::Element(Element::new(name.clone())));
    }
    prop
}

/// The body of `CHECKOUT` (RFC 3253 §4.3, §9.3, §13.10).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checkout {
    /// `DAV:fork-ok`: check out even where the fork policy discourages
    /// it.
    pub fork_ok: bool,
    /// `DAV:apply-to-version`: check out the checked-in version of a
    /// version-controlled resource into a new working resource (§9.3).
    pub apply_to_version: bool,
    /// `DAV:unreserved` (§13.10).
    pub unreserved: bool,
    /// `DAV:activity-set` (§13.10), if given.
    pub activity_set: Option<ActivitySet>,
}

/// The `DAV:activity-set` of a `CHECKOUT` request (RFC 3253 §13.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivitySet {
    /// One or more activities.
    Activities(Vec<String>),
    /// `DAV:new`: an activity the server creates.
    New,
}

impl ActivitySet {
    fn from_element(element: &Element) -> Result<Self, BodyError> {
        let activities = hrefs(element);
        if flag(element, "new")? {
            // `(href+ | new)`: not both (§13.10).
            if !activities.is_empty() {
                return Err(BodyError::Invalid("activity-set"));
            }
            return Ok(Self::New);
        }
        if activities.is_empty() || activities.iter().any(String::is_empty) {
            return Err(BodyError::Invalid("activity-set"));
        }
        Ok(Self::Activities(activities))
    }

    fn to_element(&self) -> Element {
        let mut set = Element::new(Name::dav("activity-set"));
        match self {
            Self::Activities(activities) => {
                for uri in activities {
                    set.children.push(Node::Element(href(uri)));
                }
            }
            Self::New => set = set.with_child(Element::new(Name::dav("new"))),
        }
        set
    }
}

impl Checkout {
    /// Parses a request body; an empty body is the default.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        match optional_root(body, limits, "checkout")? {
            Some(element) => Self::from_element(&element),
            None => Ok(Self::default()),
        }
    }

    /// Reads a `DAV:checkout` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "checkout")?;
        Self::from_children(element)
    }

    /// Reads the checkout elements among the children of `element`, such
    /// as a `DAV:merge` that holds them too (RFC 3253 §11.2).
    pub(super) fn from_children(element: &Element) -> Result<Self, BodyError> {
        Ok(Self {
            fork_ok: flag(element, "fork-ok")?,
            apply_to_version: flag(element, "apply-to-version")?,
            unreserved: flag(element, "unreserved")?,
            activity_set: match single(element, "activity-set")? {
                Some(set) => Some(ActivitySet::from_element(set)?),
                None => None,
            },
        })
    }

    /// The `DAV:checkout` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("checkout"));
        for (set, local) in [
            (self.fork_ok, "fork-ok"),
            (self.apply_to_version, "apply-to-version"),
            (self.unreserved, "unreserved"),
        ] {
            if set {
                element = element.with_child(Element::new(Name::dav(local)));
            }
        }
        if let Some(set) = &self.activity_set {
            element = element.with_child(set.to_element());
        }
        element
    }
}

/// The body of `CHECKIN` (RFC 3253 §4.4, §9.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checkin {
    /// `DAV:keep-checked-out`: the resource stays checked out, from the
    /// new version.
    pub keep_checked_out: bool,
    /// `DAV:fork-ok`.
    pub fork_ok: bool,
}

impl Checkin {
    /// Parses a request body; an empty body is the default.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        match optional_root(body, limits, "checkin")? {
            Some(element) => Self::from_element(&element),
            None => Ok(Self::default()),
        }
    }

    /// Reads a `DAV:checkin` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "checkin")?;
        Ok(Self {
            keep_checked_out: flag(element, "keep-checked-out")?,
            fork_ok: flag(element, "fork-ok")?,
        })
    }

    /// The `DAV:checkin` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("checkin"));
        if self.keep_checked_out {
            element = element.with_child(Element::new(Name::dav("keep-checked-out")));
        }
        if self.fork_ok {
            element = element.with_child(Element::new(Name::dav("fork-ok")));
        }
        element
    }
}

/// The body of `VERSION-CONTROL` (RFC 3253 §3.5, §6.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionControl {
    /// `DAV:version`: an existing version to create the version-controlled
    /// resource from, in a workspace (§6.7).
    pub version: Option<String>,
}

impl VersionControl {
    /// Parses a request body; an empty body is the default.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        match optional_root(body, limits, "version-control")? {
            Some(element) => Self::from_element(&element),
            None => Ok(Self::default()),
        }
    }

    /// Reads a `DAV:version-control` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "version-control")?;
        Ok(Self {
            version: match single(element, "version")? {
                Some(version) => Some(one_href(version, "version")?),
                None => None,
            },
        })
    }

    /// The `DAV:version-control` element.
    pub fn to_element(&self) -> Element {
        let element = Element::new(Name::dav("version-control"));
        match &self.version {
            Some(uri) => element.with_child(wrapped_href("version", uri)),
            None => element,
        }
    }
}

/// What an `UPDATE` sets a version-controlled resource to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateSource {
    /// `DAV:version` (§7.1).
    Version(String),
    /// `DAV:label-name`: the version the label selects (§8.9).
    Label(String),
}

/// The body of `UPDATE` (RFC 3253 §7.1, §8.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    /// The version to update to. Extensions such as baselines (§12.13)
    /// may give it otherwise.
    pub source: Option<UpdateSource>,
    /// `DAV:prop`: the properties to report for each updated resource.
    pub properties: Option<Vec<Name>>,
}

impl Update {
    /// Parses a request body: a `DAV:update` element.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "update")?)
    }

    /// Reads a `DAV:update` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "update")?;
        let source = match (single(element, "version")?, single(element, "label-name")?) {
            (Some(version), None) => Some(UpdateSource::Version(one_href(version, "version")?)),
            (None, Some(label)) => Some(UpdateSource::Label(label_name(label)?)),
            (None, None) => None,
            (Some(_), Some(_)) => return Err(BodyError::Invalid("update")),
        };
        Ok(Self {
            source,
            properties: single(element, "prop")?.map(prop_names),
        })
    }

    /// The `DAV:update` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("update"));
        match &self.source {
            Some(UpdateSource::Version(uri)) => {
                element = element.with_child(wrapped_href("version", uri))
            }
            Some(UpdateSource::Label(label)) => {
                element = element
                    .with_child(Element::new(Name::dav("label-name")).with_text(label.as_str()));
            }
            None => {}
        }
        if let Some(properties) = &self.properties {
            element = element.with_child(prop(properties));
        }
        element
    }
}

/// What a `LABEL` request does (RFC 3253 §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LabelOp {
    /// `DAV:add`: a label no version of the history has.
    Add,
    /// `DAV:set`: moved from another version if needed.
    Set,
    /// `DAV:remove`.
    Remove,
}

/// The body of `LABEL` (RFC 3253 §8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelRequest {
    /// The operation.
    pub op: LabelOp,
    /// `DAV:label-name`, case preserved, without surrounding whitespace.
    pub label: String,
}

impl LabelRequest {
    /// Parses a request body: a `DAV:label` element.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "label")?)
    }

    /// Reads a `DAV:label` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "label")?;
        let mut found = None;
        for (op, local) in [
            (LabelOp::Add, "add"),
            (LabelOp::Set, "set"),
            (LabelOp::Remove, "remove"),
        ] {
            if let Some(child) = single(element, local)? {
                if found.is_some() {
                    return Err(BodyError::Invalid("label"));
                }
                found = Some((op, label_name(required(child, "label-name")?)?));
            }
        }
        let (op, label) = found.ok_or(BodyError::Invalid("label"))?;
        Ok(Self { op, label })
    }

    /// The `DAV:label` element.
    pub fn to_element(&self) -> Element {
        let local = match self.op {
            LabelOp::Add => "add",
            LabelOp::Set => "set",
            LabelOp::Remove => "remove",
        };
        Element::new(Name::dav("label")).with_child(
            Element::new(Name::dav(local))
                .with_child(Element::new(Name::dav("label-name")).with_text(self.label.as_str())),
        )
    }
}

/// The `OPTIONS` request body of the versioning features (RFC 3253 §5.5,
/// §6.4, §13.7): which collection sets the client asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OptionsRequest {
    /// `DAV:version-history-collection-set`.
    pub version_history_collection_set: bool,
    /// `DAV:workspace-collection-set`.
    pub workspace_collection_set: bool,
    /// `DAV:activity-collection-set`.
    pub activity_collection_set: bool,
}

const COLLECTION_SETS: [&str; 3] = [
    "version-history-collection-set",
    "workspace-collection-set",
    "activity-collection-set",
];

impl OptionsRequest {
    /// Parses a request body; an empty body asks for nothing.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let Some(element) = optional_root(body, limits, "options")? else {
            return Ok(Self::default());
        };
        Ok(Self {
            version_history_collection_set: flag(&element, COLLECTION_SETS[0])?,
            workspace_collection_set: flag(&element, COLLECTION_SETS[1])?,
            activity_collection_set: flag(&element, COLLECTION_SETS[2])?,
        })
    }

    /// The `DAV:options` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("options"));
        for (set, local) in [
            self.version_history_collection_set,
            self.workspace_collection_set,
            self.activity_collection_set,
        ]
        .into_iter()
        .zip(COLLECTION_SETS)
        {
            if set {
                element = element.with_child(Element::new(Name::dav(local)));
            }
        }
        element
    }
}

/// The `DAV:options-response` body (RFC 3253 §5.5, §6.4, §13.7): the
/// collection sets asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptionsResponse {
    /// `DAV:version-history-collection-set`.
    pub version_history_collection_set: Option<Vec<String>>,
    /// `DAV:workspace-collection-set`.
    pub workspace_collection_set: Option<Vec<String>>,
    /// `DAV:activity-collection-set`.
    pub activity_collection_set: Option<Vec<String>>,
}

impl OptionsResponse {
    /// Parses a response body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let element = parse_root(body, limits, "options-response")?;
        let set = |local| -> Result<Option<Vec<String>>, BodyError> {
            Ok(single(&element, local)?.map(hrefs))
        };
        Ok(Self {
            version_history_collection_set: set(COLLECTION_SETS[0])?,
            workspace_collection_set: set(COLLECTION_SETS[1])?,
            activity_collection_set: set(COLLECTION_SETS[2])?,
        })
    }

    /// The `DAV:options-response` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("options-response"));
        for (set, local) in [
            &self.version_history_collection_set,
            &self.workspace_collection_set,
            &self.activity_collection_set,
        ]
        .into_iter()
        .zip(COLLECTION_SETS)
        {
            if let Some(uris) = set {
                let mut child = Element::new(Name::dav(local));
                for uri in uris {
                    child.children.push(Node::Element(href(uri)));
                }
                element = element.with_child(child);
            }
        }
        element
    }
}

/// The `DAV:version-tree` report (RFC 3253 §3.7): properties of every
/// version in the history of the request URI's version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionTree {
    /// `DAV:prop`: the properties to report.
    pub properties: Vec<Name>,
}

impl VersionTree {
    /// Reads a `DAV:version-tree` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "version-tree")?;
        Ok(Self {
            properties: single(element, "prop")?.map(prop_names).unwrap_or_default(),
        })
    }

    /// The `DAV:version-tree` element.
    pub fn to_element(&self) -> Element {
        Element::new(super::VERSION_TREE).with_child(prop(&self.properties))
    }
}

/// The `DAV:locate-by-history` report (RFC 3253 §5.4): the members of a
/// collection that are version-controlled resources of some version
/// histories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocateByHistory {
    /// `DAV:version-history-set`: one or more version histories.
    pub version_histories: Vec<String>,
    /// `DAV:prop`: the properties to report.
    pub properties: Vec<Name>,
}

impl LocateByHistory {
    /// Reads a `DAV:locate-by-history` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "locate-by-history")?;
        let version_histories = hrefs(required(element, "version-history-set")?);
        if version_histories.is_empty() || version_histories.iter().any(String::is_empty) {
            return Err(BodyError::Invalid("version-history-set"));
        }
        Ok(Self {
            version_histories,
            properties: prop_names(required(element, "prop")?),
        })
    }

    /// The `DAV:locate-by-history` element.
    pub fn to_element(&self) -> Element {
        let mut set = Element::new(Name::dav("version-history-set"));
        for uri in &self.version_histories {
            set.children.push(Node::Element(href(uri)));
        }
        Element::new(super::LOCATE_BY_HISTORY)
            .with_child(set)
            .with_child(prop(&self.properties))
    }
}

/// The text of a `DAV:label-name`: without surrounding XML whitespace, as
/// the `Label` field reads it ([`parse_label`](super::parse_label)), and
/// neither empty nor holding control characters.
fn label_name(element: &Element) -> Result<String, BodyError> {
    let text = element.text();
    let label = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    if label.is_empty() || label.chars().any(char::is_control) {
        return Err(BodyError::Invalid("label-name"));
    }
    Ok(String::from(label))
}
