//! The advanced versioning packages (RFC 3253 §10–§14): workspaces,
//! merges, baselines, activities and version-controlled collections.

use alloc::string::String;
use alloc::vec::Vec;

use super::bodies::{Checkout, optional_root};
use crate::webdav::body::{BodyError, expect, hrefs, parse_root, required, single, value_text};
use crate::webdav::xml::{Element, Limits, Name, Node};

/// `DAV:workspace-checkout-set` (§6.1.1), computed.
pub const WORKSPACE_CHECKOUT_SET: Name = Name::dav("workspace-checkout-set");
/// `DAV:workspace` (§6.2.1), protected: the workspace of a resource.
pub const WORKSPACE: Name = Name::dav("workspace");
/// `DAV:merge-set` (§11.1.1).
pub const MERGE_SET: Name = Name::dav("merge-set");
/// `DAV:auto-merge-set` (§11.1.2).
pub const AUTO_MERGE_SET: Name = Name::dav("auto-merge-set");
/// `DAV:baseline-controlled-collection` (§12.1.1), protected.
pub const BASELINE_CONTROLLED_COLLECTION: Name = Name::dav("baseline-controlled-collection");
/// `DAV:subbaseline-set` (§12.2.1, §12.3.2).
pub const SUBBASELINE_SET: Name = Name::dav("subbaseline-set");
/// `DAV:baseline`, the resource type of baselines (§12.3).
pub const BASELINE: Name = Name::dav("baseline");
/// `DAV:baseline-collection` (§12.3.1), protected.
pub const BASELINE_COLLECTION: Name = Name::dav("baseline-collection");
/// `DAV:version-controlled-configuration` (§12.4.1), computed.
pub const VERSION_CONTROLLED_CONFIGURATION: Name = Name::dav("version-controlled-configuration");
/// `DAV:baseline-controlled-collection-set` (§12.5.1), computed.
pub const BASELINE_CONTROLLED_COLLECTION_SET: Name =
    Name::dav("baseline-controlled-collection-set");
/// `DAV:activity`, the resource type of activities (§13.1).
pub const ACTIVITY: Name = Name::dav("activity");
/// `DAV:activity-version-set` (§13.1.1), computed.
pub const ACTIVITY_VERSION_SET: Name = Name::dav("activity-version-set");
/// `DAV:activity-checkout-set` (§13.1.2), computed.
pub const ACTIVITY_CHECKOUT_SET: Name = Name::dav("activity-checkout-set");
/// `DAV:subactivity-set` (§13.1.3).
pub const SUBACTIVITY_SET: Name = Name::dav("subactivity-set");
/// `DAV:current-workspace-set` (§13.1.4), computed.
pub const CURRENT_WORKSPACE_SET: Name = Name::dav("current-workspace-set");
/// `DAV:activity-set` (§13.2.1, §13.3.2).
pub const ACTIVITY_SET: Name = Name::dav("activity-set");
/// `DAV:unreserved` (§13.3.1): a boolean ([`boolean_property`]).
pub const UNRESERVED: Name = Name::dav("unreserved");
/// `DAV:current-activity-set` (§13.4.1).
pub const CURRENT_ACTIVITY_SET: Name = Name::dav("current-activity-set");
/// `DAV:eclipsed-set` (§14.1.1), computed.
pub const ECLIPSED_SET: Name = Name::dav("eclipsed-set");
/// `DAV:version-controlled-binding-set` (§14.2.1), protected.
pub const VERSION_CONTROLLED_BINDING_SET: Name = Name::dav("version-controlled-binding-set");

/// `DAV:merge-preview` report (§11.3).
pub const MERGE_PREVIEW: Name = Name::dav("merge-preview");
/// `DAV:compare-baseline` report (§12.7).
pub const COMPARE_BASELINE: Name = Name::dav("compare-baseline");
/// `DAV:latest-activity-version` report (§13.6).
pub const LATEST_ACTIVITY_VERSION: Name = Name::dav("latest-activity-version");

/// Reads the body of `MKWORKSPACE` (§6.3) or `MKACTIVITY` (§13.5): empty,
/// or a `DAV:<root>` element (`mkworkspace` or `mkactivity`) whose
/// content RFC 3253 leaves to extensions.
pub fn parse_creation_body(
    body: &[u8],
    limits: &Limits,
    root: &'static str,
) -> Result<Option<Element>, BodyError> {
    optional_root(body, limits, root)
}

/// A boolean property value such as `DAV:unreserved` (§1.4.4).
pub fn boolean_property(name: Name, value: bool) -> Element {
    Element::new(name).with_text(if value { "true" } else { "false" })
}

/// Reads a boolean property value: `true` or `false`.
pub fn parse_boolean_property(element: &Element) -> Result<bool, BodyError> {
    match value_text(element).as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(BodyError::Invalid("boolean")),
    }
}

/// The body of `MERGE` (RFC 3253 §11.2, §13.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merge {
    /// `DAV:source`: versions, version-controlled resources, collections
    /// or activities; one or more.
    pub sources: Vec<String>,
    /// `DAV:no-auto-merge`: the server must not merge content itself.
    pub no_auto_merge: bool,
    /// `DAV:no-checkout`: the merge must not check out any target.
    pub no_checkout: bool,
    /// `DAV:checkin-activity` (§13.12): check in the source activity
    /// first.
    pub checkin_activity: bool,
    /// The elements a `DAV:checkout` body may hold, used for the
    /// checkouts the merge makes.
    pub checkout: Checkout,
    /// `DAV:prop`: the properties to report for each modified resource.
    pub properties: Option<Vec<Name>>,
}

impl Merge {
    /// Parses a request body: a `DAV:merge` element.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "merge")?)
    }

    /// Reads a `DAV:merge` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "merge")?;
        let sources = hrefs(required(element, "source")?);
        if sources.is_empty() || sources.iter().any(String::is_empty) {
            return Err(BodyError::Invalid("source"));
        }
        Ok(Self {
            sources,
            no_auto_merge: single(element, "no-auto-merge")?.is_some(),
            no_checkout: single(element, "no-checkout")?.is_some(),
            checkin_activity: single(element, "checkin-activity")?.is_some(),
            checkout: Checkout::from_children(element)?,
            properties: single(element, "prop")?
                .map(|prop| prop.elements().map(|e| e.name.clone()).collect()),
        })
    }

    /// The `DAV:merge` element.
    pub fn to_element(&self) -> Element {
        let mut source = Element::new(Name::dav("source"));
        for uri in &self.sources {
            source
                .children
                .push(Node::Element(crate::webdav::body::href(uri.as_str())));
        }
        let mut element = Element::new(Name::dav("merge")).with_child(source);
        for (set, local) in [
            (self.no_auto_merge, "no-auto-merge"),
            (self.no_checkout, "no-checkout"),
            (self.checkin_activity, "checkin-activity"),
        ] {
            if set {
                element = element.with_child(Element::new(Name::dav(local)));
            }
        }
        element
            .children
            .append(&mut self.checkout.to_element().children);
        if let Some(properties) = &self.properties {
            let mut prop = Element::new(Name::dav("prop"));
            for name in properties {
                prop.children
                    .push(Node::Element(Element::new(name.clone())));
            }
            element = element.with_child(prop);
        }
        element
    }
}

/// The body of `BASELINE-CONTROL` (RFC 3253 §12.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineControl {
    /// `DAV:baseline`: an existing baseline to start from.
    pub baseline: Option<String>,
}

impl BaselineControl {
    /// Parses a request body; an empty body is the default.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let Some(element) = optional_root(body, limits, "baseline-control")? else {
            return Ok(Self::default());
        };
        Ok(Self {
            baseline: match single(&element, "baseline")? {
                Some(baseline) => Some(one_href(baseline, "baseline")?),
                None => None,
            },
        })
    }

    /// The `DAV:baseline-control` element.
    pub fn to_element(&self) -> Element {
        let element = Element::new(Name::dav("baseline-control"));
        match &self.baseline {
            Some(uri) => element.with_child(wrapped_href("baseline", uri)),
            None => element,
        }
    }
}

/// The request of a report whose body is one `DAV:href`:
/// `DAV:merge-preview` (inside `DAV:source`), `DAV:compare-baseline` and
/// `DAV:latest-activity-version`.
fn report_href(element: &Element, local: &'static str) -> Result<String, BodyError> {
    expect(element, local)?;
    if local == "merge-preview" {
        return one_href(required(element, "source")?, local);
    }
    one_href(element, local)
}

/// The `DAV:merge-preview` report request (RFC 3253 §11.3): the source
/// to preview a merge of.
pub fn parse_merge_preview(element: &Element) -> Result<String, BodyError> {
    report_href(element, "merge-preview")
}

/// The `DAV:merge-preview` element for `source`.
pub fn merge_preview(source: &str) -> Element {
    Element::new(MERGE_PREVIEW).with_child(wrapped_href("source", source))
}

/// The `DAV:compare-baseline` report request (RFC 3253 §12.7): the
/// baseline to compare with.
pub fn parse_compare_baseline(element: &Element) -> Result<String, BodyError> {
    report_href(element, "compare-baseline")
}

/// The `DAV:compare-baseline` element for `baseline`.
pub fn compare_baseline(baseline: &str) -> Element {
    Element::new(COMPARE_BASELINE).with_child(crate::webdav::body::href(baseline))
}

/// The `DAV:latest-activity-version` report request (RFC 3253 §13.6):
/// the activity.
pub fn parse_latest_activity_version(element: &Element) -> Result<String, BodyError> {
    report_href(element, "latest-activity-version")
}

/// The `DAV:latest-activity-version` element for `activity`.
pub fn latest_activity_version(activity: &str) -> Element {
    Element::new(LATEST_ACTIVITY_VERSION).with_child(crate::webdav::body::href(activity))
}

/// The `DAV:latest-activity-version-report` answer: the version.
pub fn latest_activity_version_report(version: &str) -> Element {
    Element::new(Name::dav("latest-activity-version-report"))
        .with_child(crate::webdav::body::href(version))
}

/// Reads a `DAV:latest-activity-version-report` answer.
pub fn parse_latest_activity_version_report(
    body: &[u8],
    limits: &Limits,
) -> Result<String, BodyError> {
    one_href(
        &parse_root(body, limits, "latest-activity-version-report")?,
        "href",
    )
}

/// An entry of a `DAV:merge-preview-report` (RFC 3253 §11.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergePreviewEntry {
    /// `DAV:update-preview`: the target's checked-in version would become
    /// `version`.
    Update {
        /// The merge target.
        target: String,
        /// The merge source.
        version: String,
    },
    /// `DAV:conflict-preview`: the target needs a merge.
    Conflict {
        /// The merge target.
        target: String,
        /// A common ancestor of the source and the target's version.
        common_ancestor: String,
        /// The merge source.
        version: String,
    },
    /// `DAV:ignore-preview`: a source without a target.
    Ignore {
        /// The merge source.
        version: String,
    },
}

/// The `DAV:merge-preview-report` answer (RFC 3253 §11.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergePreviewReport(pub Vec<MergePreviewEntry>);

impl MergePreviewReport {
    /// Parses a report body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let root = parse_root(body, limits, "merge-preview-report")?;
        let wrapped = |entry: &Element, local| one_href(required(entry, local)?, local);
        let mut entries = Vec::new();
        for entry in root.elements() {
            entries.push(if entry.name.is_dav("update-preview") {
                MergePreviewEntry::Update {
                    target: wrapped(entry, "target")?,
                    version: wrapped(entry, "version")?,
                }
            } else if entry.name.is_dav("conflict-preview") {
                MergePreviewEntry::Conflict {
                    target: wrapped(entry, "target")?,
                    common_ancestor: wrapped(entry, "common-ancestor")?,
                    version: wrapped(entry, "version")?,
                }
            } else if entry.name.is_dav("ignore-preview") {
                MergePreviewEntry::Ignore {
                    version: wrapped(entry, "version")?,
                }
            } else {
                continue;
            });
        }
        Ok(Self(entries))
    }

    /// The `DAV:merge-preview-report` element.
    pub fn to_element(&self) -> Element {
        let mut report = Element::new(Name::dav("merge-preview-report"));
        for entry in &self.0 {
            let element = match entry {
                MergePreviewEntry::Update { target, version } => {
                    Element::new(Name::dav("update-preview"))
                        .with_child(wrapped_href("target", target))
                        .with_child(wrapped_href("version", version))
                }
                MergePreviewEntry::Conflict {
                    target,
                    common_ancestor,
                    version,
                } => Element::new(Name::dav("conflict-preview"))
                    .with_child(wrapped_href("target", target))
                    .with_child(wrapped_href("common-ancestor", common_ancestor))
                    .with_child(wrapped_href("version", version)),
                MergePreviewEntry::Ignore { version } => Element::new(Name::dav("ignore-preview"))
                    .with_child(wrapped_href("version", version)),
            };
            report.children.push(Node::Element(element));
        }
        report
    }
}

/// An entry of a `DAV:compare-baseline-report` (RFC 3253 §12.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaselineChange {
    /// `DAV:added-version`: only in the compare baseline.
    Added(String),
    /// `DAV:deleted-version`: only in the request baseline.
    Deleted(String),
    /// `DAV:changed-version`: the versions of one history in the request
    /// baseline and the compare baseline.
    Changed(String, String),
}

/// The `DAV:compare-baseline-report` answer (RFC 3253 §12.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompareBaselineReport(pub Vec<BaselineChange>);

impl CompareBaselineReport {
    /// Parses a report body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        let root = parse_root(body, limits, "compare-baseline-report")?;
        let mut changes = Vec::new();
        for entry in root.elements() {
            if entry.name.namespace.as_deref() != Some(crate::webdav::xml::DAV_NAMESPACE) {
                continue;
            }
            let uris = hrefs(entry);
            if uris.iter().any(String::is_empty) {
                return Err(BodyError::Invalid("compare-baseline-report"));
            }
            changes.push(match (&*entry.name.local, uris.as_slice()) {
                ("added-version", [uri]) => BaselineChange::Added(uri.clone()),
                ("deleted-version", [uri]) => BaselineChange::Deleted(uri.clone()),
                ("changed-version", [from, to]) => {
                    BaselineChange::Changed(from.clone(), to.clone())
                }
                ("added-version" | "deleted-version" | "changed-version", _) => {
                    return Err(BodyError::Invalid("compare-baseline-report"));
                }
                _ => continue,
            });
        }
        Ok(Self(changes))
    }

    /// The `DAV:compare-baseline-report` element.
    pub fn to_element(&self) -> Element {
        let mut report = Element::new(Name::dav("compare-baseline-report"));
        for change in &self.0 {
            let element = match change {
                BaselineChange::Added(uri) => wrapped_href("added-version", uri),
                BaselineChange::Deleted(uri) => wrapped_href("deleted-version", uri),
                BaselineChange::Changed(from, to) => wrapped_href("changed-version", from)
                    .with_child(crate::webdav::body::href(to.as_str())),
            };
            report.children.push(Node::Element(element));
        }
        report
    }
}

/// A `DAV:version-controlled-binding` (RFC 3253 §14.2.1): a
/// version-controlled member of a collection version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionControlledBinding {
    /// `DAV:binding-name`, a path segment.
    pub name: String,
    /// `DAV:version-history` of the member.
    pub version_history: String,
}

/// Reads `DAV:version-controlled-binding-set`.
pub fn parse_version_controlled_bindings(
    element: &Element,
) -> Result<Vec<VersionControlledBinding>, BodyError> {
    expect(element, "version-controlled-binding-set")?;
    element
        .elements()
        .filter(|e| e.name.is_dav("version-controlled-binding"))
        .map(|binding| {
            Ok(VersionControlledBinding {
                name: binding_name(required(binding, "binding-name")?)?,
                version_history: one_href(
                    required(binding, "version-history")?,
                    "version-history",
                )?,
            })
        })
        .collect()
}

/// The `DAV:version-controlled-binding-set` element.
pub fn version_controlled_bindings(bindings: &[VersionControlledBinding]) -> Element {
    let mut set = Element::new(VERSION_CONTROLLED_BINDING_SET);
    for binding in bindings {
        set.children.push(Node::Element(
            Element::new(Name::dav("version-controlled-binding"))
                .with_child(
                    Element::new(Name::dav("binding-name")).with_text(binding.name.as_str()),
                )
                .with_child(wrapped_href("version-history", &binding.version_history)),
        ));
    }
    set
}

/// The `DAV:eclipsed-set` element (RFC 3253 §14.1.1): binding names.
pub fn eclipsed_set(names: &[&str]) -> Element {
    let mut set = Element::new(ECLIPSED_SET);
    for name in names {
        set.children.push(Node::Element(
            Element::new(Name::dav("binding-name")).with_text(*name),
        ));
    }
    set
}

/// Reads `DAV:eclipsed-set`.
pub fn parse_eclipsed_set(element: &Element) -> Result<Vec<String>, BodyError> {
    expect(element, "eclipsed-set")?;
    element
        .elements()
        .filter(|e| e.name.is_dav("binding-name"))
        .map(binding_name)
        .collect()
}

/// A `DAV:binding-name`: a URL segment (RFC 3253 §14.1.1), checked with
/// [`is_segment`](crate::webdav::is_segment).
fn binding_name(element: &Element) -> Result<String, BodyError> {
    let name = value_text(element);
    if !crate::webdav::is_segment(&name) {
        return Err(BodyError::Invalid("binding-name"));
    }
    Ok(name)
}

fn wrapped_href(local: &'static str, uri: &str) -> Element {
    Element::new(Name::dav(local)).with_child(crate::webdav::body::href(uri))
}

fn one_href(element: &Element, what: &'static str) -> Result<String, BodyError> {
    let uri = value_text(required(element, "href")?);
    if uri.is_empty() {
        return Err(BodyError::Invalid(what));
    }
    Ok(uri)
}

#[cfg(test)]
mod tests;
