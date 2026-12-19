//! WebDAV versioning (RFC 3253, DeltaV), without I/O.
//!
//! A versionable resource put under version control (`VERSION-CONTROL`)
//! gets a version history with a first version; the version-controlled
//! resource is then checked in (`DAV:checked-in`) or checked out
//! (`DAV:checked-out`, `CHECKOUT`), and each `CHECKIN` adds a version
//! whose predecessors are those of the checked-out resource (§2.2).
//! [`VersionHistory`] keeps the versions, their predecessors, labels,
//! fork policies and checkouts, and enforces the preconditions of
//! `CHECKOUT`, `CHECKIN`, `LABEL`, `UPDATE` and version deletion;
//! [`CheckState`] is the state of a version-controlled resource.
//! [`AutoVersion`] says how `PUT` and `PROPPATCH` check a resource out and
//! in by themselves (§3.2.2).
//!
//! The request bodies ([`Checkout`], [`Checkin`], [`VersionControl`],
//! [`Update`], [`LabelRequest`], [`OptionsRequest`]), the `Label` field
//! ([`parse_label`], [`label_value`]), the properties of §3–§9 and the
//! `DAV:version-tree` and `DAV:locate-by-history` reports are here too.
//! The features are advertised with compliance classes in
//! [`class`] (§3.9). Responses to `CHECKOUT`, `CHECKIN`,
//! `UNCHECKOUT`, `UPDATE` and `LABEL` carry `Cache-Control: no-cache`, and
//! a response to a cacheable request with a `Label` field carries
//! `Vary: Label` (§8.3).
//!
//! The advanced packages (§10–§14) add the `MERGE` body ([`Merge`]) and
//! [`VersionHistory::merge_kind`], which says what a merge does to each
//! target; `BASELINE-CONTROL` ([`BaselineControl`]); the bodies of
//! `MKWORKSPACE` and `MKACTIVITY`; the `DAV:merge-preview`,
//! `DAV:compare-baseline` and `DAV:latest-activity-version` reports
//! ([`VersionHistory::latest_in`] finds the latest versions an activity
//! selects); and the properties of workspaces, baselines, activities and
//! version-controlled collections.

use alloc::string::String;

use crate::uri::percent;
use crate::webdav::InvalidValue;
use crate::webdav::xml::Name;

mod advanced;
mod bodies;
mod history;
mod props;

pub use advanced::*;
pub use bodies::{
    ActivitySet, Checkin, Checkout, LabelOp, LabelRequest, LocateByHistory, OptionsRequest,
    OptionsResponse, Update, UpdateSource, VersionControl, VersionTree,
};
pub use history::{CheckState, Forks, MergeKind, VersionEntry, VersionHistory};
pub use props::{
    AutoPlan, AutoVersion, Fork, SupportedLivePropertySet, SupportedMethodSet, href_property,
    href_set_property, parse_href_property,
};

/// The compliance classes of the versioning features, for the `DAV`
/// field of `OPTIONS` answers (§3.9 and the other "Additional OPTIONS
/// Semantics" sections).
pub mod class {
    use alloc::borrow::Cow;

    use crate::webdav::ComplianceClass;

    const fn class(token: &'static str) -> ComplianceClass {
        ComplianceClass::Token(Cow::Borrowed(token))
    }

    /// The `version-control` compliance class (§3.9).
    pub const VERSION_CONTROL: ComplianceClass = class("version-control");
    /// The `checkout-in-place` compliance class (§4.6).
    pub const CHECKOUT_IN_PLACE: ComplianceClass = class("checkout-in-place");
    /// The `version-history` compliance class (§5.5).
    pub const VERSION_HISTORY: ComplianceClass = class("version-history");
    /// The `workspace` compliance class (§6.4).
    pub const WORKSPACE: ComplianceClass = class("workspace");
    /// The `update` compliance class (§7.2).
    pub const UPDATE: ComplianceClass = class("update");
    /// The `label` compliance class (§8.4).
    pub const LABEL: ComplianceClass = class("label");
    /// The `working-resource` compliance class (§9.5).
    pub const WORKING_RESOURCE: ComplianceClass = class("working-resource");
    /// The `merge` compliance class (§11.4).
    pub const MERGE: ComplianceClass = class("merge");
    /// The `baseline` compliance class (§12.8).
    pub const BASELINE: ComplianceClass = class("baseline");
    /// The `activity` compliance class (§13.7).
    pub const ACTIVITY: ComplianceClass = class("activity");
    /// The `version-controlled-collection` compliance class (§14.3).
    pub const VERSION_CONTROLLED_COLLECTION: ComplianceClass =
        class("version-controlled-collection");
}

/// `DAV:version-history`, the resource type of version histories (§5.1)
/// and the property naming the history of a version or
/// version-controlled resource (§5.2.1, §5.3.1).
pub const VERSION_HISTORY: Name = Name::dav("version-history");
/// `DAV:comment` (§3.1.1).
pub const COMMENT: Name = Name::dav("comment");
/// `DAV:creator-displayname` (§3.1.2).
pub const CREATOR_DISPLAYNAME: Name = Name::dav("creator-displayname");
/// `DAV:supported-method-set` (§3.1.3), protected.
pub const SUPPORTED_METHOD_SET: Name = Name::dav("supported-method-set");
/// `DAV:supported-live-property-set` (§3.1.4), protected.
pub const SUPPORTED_LIVE_PROPERTY_SET: Name = Name::dav("supported-live-property-set");
/// `DAV:checked-in` (§3.2.1), protected.
pub const CHECKED_IN: Name = Name::dav("checked-in");
/// `DAV:auto-version` (§3.2.2).
pub const AUTO_VERSION: Name = Name::dav("auto-version");
/// `DAV:checked-out` (§3.3.1), protected.
pub const CHECKED_OUT: Name = Name::dav("checked-out");
/// `DAV:predecessor-set` (§3.3.2, §3.4.1).
pub const PREDECESSOR_SET: Name = Name::dav("predecessor-set");
/// `DAV:successor-set` (§3.4.2), computed.
pub const SUCCESSOR_SET: Name = Name::dav("successor-set");
/// `DAV:checkout-set` (§3.4.3), computed.
pub const CHECKOUT_SET: Name = Name::dav("checkout-set");
/// `DAV:version-name` (§3.4.4), protected.
pub const VERSION_NAME: Name = Name::dav("version-name");
/// `DAV:checkout-fork` (§4.1.1, §4.2.1).
pub const CHECKOUT_FORK: Name = Name::dav("checkout-fork");
/// `DAV:checkin-fork` (§4.1.2, §4.2.2).
pub const CHECKIN_FORK: Name = Name::dav("checkin-fork");
/// `DAV:version-set` (§5.1.1), protected.
pub const VERSION_SET: Name = Name::dav("version-set");
/// `DAV:root-version` (§5.1.2), computed.
pub const ROOT_VERSION: Name = Name::dav("root-version");
/// `DAV:label-name-set` (§8.1.1), protected.
pub const LABEL_NAME_SET: Name = Name::dav("label-name-set");
/// `DAV:auto-update` (§9.2.1), protected.
pub const AUTO_UPDATE: Name = Name::dav("auto-update");

/// `DAV:version-tree` report (§3.7).
pub const VERSION_TREE: Name = Name::dav("version-tree");
/// `DAV:locate-by-history` report (§5.4).
pub const LOCATE_BY_HISTORY: Name = Name::dav("locate-by-history");

/// Preconditions and postconditions of RFC 3253 (§1.6), for `DAV:error`
/// bodies.
pub mod condition {
    use crate::webdav::xml::Name;

    /// `DAV:put-under-version-control` (§3.5).
    pub const PUT_UNDER_VERSION_CONTROL: Name = Name::dav("put-under-version-control");
    /// `DAV:must-not-change-existing-checked-in-out` (§3.5).
    pub const MUST_NOT_CHANGE_EXISTING_CHECKED_IN_OUT: Name =
        Name::dav("must-not-change-existing-checked-in-out");
    /// `DAV:cannot-modify-version-controlled-content` (§3.10).
    pub const CANNOT_MODIFY_VERSION_CONTROLLED_CONTENT: Name =
        Name::dav("cannot-modify-version-controlled-content");
    /// `DAV:cannot-modify-version` (§3.10).
    pub const CANNOT_MODIFY_VERSION: Name = Name::dav("cannot-modify-version");
    /// `DAV:auto-checkout` (§3.10).
    pub const AUTO_CHECKOUT: Name = Name::dav("auto-checkout");
    /// `DAV:auto-checkout-checkin` (§3.10).
    pub const AUTO_CHECKOUT_CHECKIN: Name = Name::dav("auto-checkout-checkin");
    /// `DAV:supported-live-property` (§3.11).
    pub const SUPPORTED_LIVE_PROPERTY: Name = Name::dav("supported-live-property");
    /// `DAV:cannot-modify-version-controlled-property` (§3.12).
    pub const CANNOT_MODIFY_VERSION_CONTROLLED_PROPERTY: Name =
        Name::dav("cannot-modify-version-controlled-property");
    /// `DAV:no-version-delete` (§3.13).
    pub const NO_VERSION_DELETE: Name = Name::dav("no-version-delete");
    /// `DAV:update-predecessor-set` (§3.13).
    pub const UPDATE_PREDECESSOR_SET: Name = Name::dav("update-predecessor-set");
    /// `DAV:must-not-copy-versioning-property` (§3.14).
    pub const MUST_NOT_COPY_VERSIONING_PROPERTY: Name =
        Name::dav("must-not-copy-versioning-property");
    /// `DAV:copy-creates-new-resource` (§3.14).
    pub const COPY_CREATES_NEW_RESOURCE: Name = Name::dav("copy-creates-new-resource");
    /// `DAV:cannot-rename-version` (§3.15).
    pub const CANNOT_RENAME_VERSION: Name = Name::dav("cannot-rename-version");
    /// `DAV:preserve-versioning-properties` (§3.15).
    pub const PRESERVE_VERSIONING_PROPERTIES: Name = Name::dav("preserve-versioning-properties");
    /// `DAV:version-history-is-tree` (§3.16, §4.4).
    pub const VERSION_HISTORY_IS_TREE: Name = Name::dav("version-history-is-tree");
    /// `DAV:auto-checkin` (§3.16).
    pub const AUTO_CHECKIN: Name = Name::dav("auto-checkin");
    /// `DAV:must-be-checked-in` (§4.3, §8.2).
    pub const MUST_BE_CHECKED_IN: Name = Name::dav("must-be-checked-in");
    /// `DAV:checkout-of-version-with-descendant-is-forbidden` (§4.3).
    pub const CHECKOUT_OF_VERSION_WITH_DESCENDANT_IS_FORBIDDEN: Name =
        Name::dav("checkout-of-version-with-descendant-is-forbidden");
    /// `DAV:checkout-of-version-with-descendant-is-discouraged` (§4.3).
    pub const CHECKOUT_OF_VERSION_WITH_DESCENDANT_IS_DISCOURAGED: Name =
        Name::dav("checkout-of-version-with-descendant-is-discouraged");
    /// `DAV:checkout-of-checked-out-version-is-forbidden` (§4.3).
    pub const CHECKOUT_OF_CHECKED_OUT_VERSION_IS_FORBIDDEN: Name =
        Name::dav("checkout-of-checked-out-version-is-forbidden");
    /// `DAV:checkout-of-checked-out-version-is-discouraged` (§4.3).
    pub const CHECKOUT_OF_CHECKED_OUT_VERSION_IS_DISCOURAGED: Name =
        Name::dav("checkout-of-checked-out-version-is-discouraged");
    /// `DAV:is-checked-out` (§4.3).
    pub const IS_CHECKED_OUT: Name = Name::dav("is-checked-out");
    /// `DAV:initialize-predecessor-set` (§4.3).
    pub const INITIALIZE_PREDECESSOR_SET: Name = Name::dav("initialize-predecessor-set");
    /// `DAV:must-be-checked-out` (§4.4).
    pub const MUST_BE_CHECKED_OUT: Name = Name::dav("must-be-checked-out");
    /// `DAV:checkin-fork-forbidden` (§4.4).
    pub const CHECKIN_FORK_FORBIDDEN: Name = Name::dav("checkin-fork-forbidden");
    /// `DAV:checkin-fork-discouraged` (§4.4).
    pub const CHECKIN_FORK_DISCOURAGED: Name = Name::dav("checkin-fork-discouraged");
    /// `DAV:create-version` (§4.4).
    pub const CREATE_VERSION: Name = Name::dav("create-version");
    /// `DAV:initialize-version-content-and-properties` (§4.4).
    pub const INITIALIZE_VERSION_CONTENT_AND_PROPERTIES: Name =
        Name::dav("initialize-version-content-and-properties");
    /// `DAV:checked-in` (§4.4), the postcondition.
    pub const CHECKED_IN: Name = Name::dav("checked-in");
    /// `DAV:keep-checked-out` (§4.4).
    pub const KEEP_CHECKED_OUT: Name = Name::dav("keep-checked-out");
    /// `DAV:must-be-checked-out-version-controlled-resource` (§4.5).
    pub const MUST_BE_CHECKED_OUT_VERSION_CONTROLLED_RESOURCE: Name =
        Name::dav("must-be-checked-out-version-controlled-resource");
    /// `DAV:cancel-checked-out` (§4.5).
    pub const CANCEL_CHECKED_OUT: Name = Name::dav("cancel-checked-out");
    /// `DAV:restore-content-and-dead-properties` (§4.5).
    pub const RESTORE_CONTENT_AND_DEAD_PROPERTIES: Name =
        Name::dav("restore-content-and-dead-properties");
    /// `DAV:must-be-version-history` (§5.4).
    pub const MUST_BE_VERSION_HISTORY: Name = Name::dav("must-be-version-history");
    /// `DAV:delete-version-set` (§5.6).
    pub const DELETE_VERSION_SET: Name = Name::dav("delete-version-set");
    /// `DAV:version-history-has-root` (§5.6).
    pub const VERSION_HISTORY_HAS_ROOT: Name = Name::dav("version-history-has-root");
    /// `DAV:cannot-copy-history` (§5.7).
    pub const CANNOT_COPY_HISTORY: Name = Name::dav("cannot-copy-history");
    /// `DAV:cannot-rename-history` (§5.8).
    pub const CANNOT_RENAME_HISTORY: Name = Name::dav("cannot-rename-history");
    /// `DAV:update-content-and-properties` (§7.1).
    pub const UPDATE_CONTENT_AND_PROPERTIES: Name = Name::dav("update-content-and-properties");
    /// `DAV:report-properties` (§7.1).
    pub const REPORT_PROPERTIES: Name = Name::dav("report-properties");
    /// `DAV:must-select-version-in-history` (§8.2, §8.5).
    pub const MUST_SELECT_VERSION_IN_HISTORY: Name = Name::dav("must-select-version-in-history");
    /// `DAV:add-must-be-new-label` (§8.2).
    pub const ADD_MUST_BE_NEW_LABEL: Name = Name::dav("add-must-be-new-label");
    /// `DAV:label-must-exist` (§8.2).
    pub const LABEL_MUST_EXIST: Name = Name::dav("label-must-exist");
    /// `DAV:add-or-set-label` (§8.2).
    pub const ADD_OR_SET_LABEL: Name = Name::dav("add-or-set-label");
    /// `DAV:remove-label` (§8.2).
    pub const REMOVE_LABEL: Name = Name::dav("remove-label");
    /// `DAV:apply-request-to-labeled-version` (§8.5).
    pub const APPLY_REQUEST_TO_LABELED_VERSION: Name =
        Name::dav("apply-request-to-labeled-version");
    /// `DAV:must-not-have-label-and-apply-to-version` (§8.8).
    pub const MUST_NOT_HAVE_LABEL_AND_APPLY_TO_VERSION: Name =
        Name::dav("must-not-have-label-and-apply-to-version");
    /// `DAV:depth-update` (§8.9).
    pub const DEPTH_UPDATE: Name = Name::dav("depth-update");
    /// `DAV:create-working-resource` (§9.3).
    pub const CREATE_WORKING_RESOURCE: Name = Name::dav("create-working-resource");
    /// `DAV:create-working-resource-from-checked-in-version` (§9.3).
    pub const CREATE_WORKING_RESOURCE_FROM_CHECKED_IN_VERSION: Name =
        Name::dav("create-working-resource-from-checked-in-version");
    /// `DAV:no-overwrite-by-auto-update` (§9.4).
    pub const NO_OVERWRITE_BY_AUTO_UPDATE: Name = Name::dav("no-overwrite-by-auto-update");
    /// `DAV:auto-update` (§9.4), the postcondition.
    pub const AUTO_UPDATE: Name = Name::dav("auto-update");
    /// `DAV:delete-working-resource` (§9.4).
    pub const DELETE_WORKING_RESOURCE: Name = Name::dav("delete-working-resource");
    /// `DAV:cannot-rename-working-resource` (§9.7).
    pub const CANNOT_RENAME_WORKING_RESOURCE: Name = Name::dav("cannot-rename-working-resource");
    /// `DAV:update-auto-update` (§9.7).
    pub const UPDATE_AUTO_UPDATE: Name = Name::dav("update-auto-update");
    /// `DAV:resource-must-be-null` (§6.3, §13.5).
    pub const RESOURCE_MUST_BE_NULL: Name = Name::dav("resource-must-be-null");
    /// `DAV:workspace-location-ok` (§6.3).
    pub const WORKSPACE_LOCATION_OK: Name = Name::dav("workspace-location-ok");
    /// `DAV:initialize-workspace` (§6.3).
    pub const INITIALIZE_WORKSPACE: Name = Name::dav("initialize-workspace");
    /// `DAV:delete-workspace-members` (§6.5).
    pub const DELETE_WORKSPACE_MEMBERS: Name = Name::dav("delete-workspace-members");
    /// `DAV:workspace-member-moved` (§6.6).
    pub const WORKSPACE_MEMBER_MOVED: Name = Name::dav("workspace-member-moved");
    /// `DAV:workspace-moved` (§6.6).
    pub const WORKSPACE_MOVED: Name = Name::dav("workspace-moved");
    /// `DAV:cannot-add-to-existing-history` (§6.7).
    pub const CANNOT_ADD_TO_EXISTING_HISTORY: Name = Name::dav("cannot-add-to-existing-history");
    /// `DAV:must-be-version` (§6.7).
    pub const MUST_BE_VERSION: Name = Name::dav("must-be-version");
    /// `DAV:one-version-controlled-resource-per-history-per-workspace` (§6.7).
    pub const ONE_VERSION_CONTROLLED_RESOURCE_PER_HISTORY_PER_WORKSPACE: Name =
        Name::dav("one-version-controlled-resource-per-history-per-workspace");
    /// `DAV:new-version-controlled-resource` (§6.7).
    pub const NEW_VERSION_CONTROLLED_RESOURCE: Name = Name::dav("new-version-controlled-resource");
    /// `DAV:cannot-merge-checked-out-resource` (§11.2).
    pub const CANNOT_MERGE_CHECKED_OUT_RESOURCE: Name =
        Name::dav("cannot-merge-checked-out-resource");
    /// `DAV:checkout-not-allowed` (§11.2).
    pub const CHECKOUT_NOT_ALLOWED: Name = Name::dav("checkout-not-allowed");
    /// `DAV:ancestor-version` (§11.2).
    pub const ANCESTOR_VERSION: Name = Name::dav("ancestor-version");
    /// `DAV:descendant-version` (§11.2).
    pub const DESCENDANT_VERSION: Name = Name::dav("descendant-version");
    /// `DAV:checked-out-for-merge` (§11.2).
    pub const CHECKED_OUT_FOR_MERGE: Name = Name::dav("checked-out-for-merge");
    /// `DAV:update-merge-set` (§11.2).
    pub const UPDATE_MERGE_SET: Name = Name::dav("update-merge-set");
    /// `DAV:delete-version-reference` (§11.5).
    pub const DELETE_VERSION_REFERENCE: Name = Name::dav("delete-version-reference");
    /// `DAV:merge-must-be-complete` (§11.6).
    pub const MERGE_MUST_BE_COMPLETE: Name = Name::dav("merge-must-be-complete");
    /// `DAV:version-controlled-configuration-must-not-exist` (§12.6).
    pub const VERSION_CONTROLLED_CONFIGURATION_MUST_NOT_EXIST: Name =
        Name::dav("version-controlled-configuration-must-not-exist");
    /// `DAV:must-be-baseline` (§12.6, §12.7).
    pub const MUST_BE_BASELINE: Name = Name::dav("must-be-baseline");
    /// `DAV:must-have-no-version-controlled-members` (§12.6).
    pub const MUST_HAVE_NO_VERSION_CONTROLLED_MEMBERS: Name =
        Name::dav("must-have-no-version-controlled-members");
    /// `DAV:create-version-controlled-configuration` (§12.6).
    pub const CREATE_VERSION_CONTROLLED_CONFIGURATION: Name =
        Name::dav("create-version-controlled-configuration");
    /// `DAV:reference-version-controlled-configuration` (§12.6).
    pub const REFERENCE_VERSION_CONTROLLED_CONFIGURATION: Name =
        Name::dav("reference-version-controlled-configuration");
    /// `DAV:select-existing-baseline` (§12.6).
    pub const SELECT_EXISTING_BASELINE: Name = Name::dav("select-existing-baseline");
    /// `DAV:create-new-baseline` (§12.6).
    pub const CREATE_NEW_BASELINE: Name = Name::dav("create-new-baseline");
    /// `DAV:baselines-from-same-history` (§12.7).
    pub const BASELINES_FROM_SAME_HISTORY: Name = Name::dav("baselines-from-same-history");
    /// `DAV:must-not-update-baseline-collection` (§12.11).
    pub const MUST_NOT_UPDATE_BASELINE_COLLECTION: Name =
        Name::dav("must-not-update-baseline-collection");
    /// `DAV:no-checked-out-baseline-controlled-collection-members` (§12.12).
    pub const NO_CHECKED_OUT_BASELINE_CONTROLLED_COLLECTION_MEMBERS: Name =
        Name::dav("no-checked-out-baseline-controlled-collection-members");
    /// `DAV:one-version-per-history-per-baseline` (§12.12).
    pub const ONE_VERSION_PER_HISTORY_PER_BASELINE: Name =
        Name::dav("one-version-per-history-per-baseline");
    /// `DAV:cannot-modify-version-controlled-configuration` (§12.12).
    pub const CANNOT_MODIFY_VERSION_CONTROLLED_CONFIGURATION: Name =
        Name::dav("cannot-modify-version-controlled-configuration");
    /// `DAV:create-baseline-collection` (§12.12).
    pub const CREATE_BASELINE_COLLECTION: Name = Name::dav("create-baseline-collection");
    /// `DAV:modify-configuration` (§12.12).
    pub const MODIFY_CONFIGURATION: Name = Name::dav("modify-configuration");
    /// `DAV:baseline-controlled-members-must-be-checked-in` (§12.13).
    pub const BASELINE_CONTROLLED_MEMBERS_MUST_BE_CHECKED_IN: Name =
        Name::dav("baseline-controlled-members-must-be-checked-in");
    /// `DAV:set-baseline-controlled-collection-members` (§12.13).
    pub const SET_BASELINE_CONTROLLED_COLLECTION_MEMBERS: Name =
        Name::dav("set-baseline-controlled-collection-members");
    /// `DAV:update-subbaselines` (§12.13).
    pub const UPDATE_SUBBASELINES: Name = Name::dav("update-subbaselines");
    /// `DAV:merge-baseline` (§12.14).
    pub const MERGE_BASELINE: Name = Name::dav("merge-baseline");
    /// `DAV:merge-subbaselines` (§12.14).
    pub const MERGE_SUBBASELINES: Name = Name::dav("merge-subbaselines");
    /// `DAV:activity-location-ok` (§13.5).
    pub const ACTIVITY_LOCATION_OK: Name = Name::dav("activity-location-ok");
    /// `DAV:initialize-activity` (§13.5).
    pub const INITIALIZE_ACTIVITY: Name = Name::dav("initialize-activity");
    /// `DAV:must-be-activity` (§13.6).
    pub const MUST_BE_ACTIVITY: Name = Name::dav("must-be-activity");
    /// `DAV:delete-activity-reference` (§13.8).
    pub const DELETE_ACTIVITY_REFERENCE: Name = Name::dav("delete-activity-reference");
    /// `DAV:update-checked-out-reference` (§13.9).
    pub const UPDATE_CHECKED_OUT_REFERENCE: Name = Name::dav("update-checked-out-reference");
    /// `DAV:update-activity-reference` (§13.9).
    pub const UPDATE_ACTIVITY_REFERENCE: Name = Name::dav("update-activity-reference");
    /// `DAV:update-workspace-reference` (§13.9).
    pub const UPDATE_WORKSPACE_REFERENCE: Name = Name::dav("update-workspace-reference");
    /// `DAV:one-checkout-per-activity-per-history` (§13.10).
    pub const ONE_CHECKOUT_PER_ACTIVITY_PER_HISTORY: Name =
        Name::dav("one-checkout-per-activity-per-history");
    /// `DAV:linear-activity` (§13.10).
    pub const LINEAR_ACTIVITY: Name = Name::dav("linear-activity");
    /// `DAV:initialize-activity-set` (§13.10).
    pub const INITIALIZE_ACTIVITY_SET: Name = Name::dav("initialize-activity-set");
    /// `DAV:initialize-unreserved` (§13.10).
    pub const INITIALIZE_UNRESERVED: Name = Name::dav("initialize-unreserved");
    /// `DAV:atomic-activity-checkin` (§13.11).
    pub const ATOMIC_ACTIVITY_CHECKIN: Name = Name::dav("atomic-activity-checkin");
    /// `DAV:activity-checkin` (§13.11).
    pub const ACTIVITY_CHECKIN: Name = Name::dav("activity-checkin");
    /// `DAV:checkin-activity` (§13.12).
    pub const CHECKIN_ACTIVITY: Name = Name::dav("checkin-activity");
    /// `DAV:cannot-modify-checked-in-parent` (§14.4).
    pub const CANNOT_MODIFY_CHECKED_IN_PARENT: Name = Name::dav("cannot-modify-checked-in-parent");
    /// `DAV:cannot-copy-collection-version` (§14.6).
    pub const CANNOT_COPY_COLLECTION_VERSION: Name = Name::dav("cannot-copy-collection-version");
    /// `DAV:cannot-modify-destination-checked-in-parent` (§14.7).
    pub const CANNOT_MODIFY_DESTINATION_CHECKED_IN_PARENT: Name =
        Name::dav("cannot-modify-destination-checked-in-parent");
    /// `DAV:new-version-controlled-collection` (§14.8).
    pub const NEW_VERSION_CONTROLLED_COLLECTION: Name =
        Name::dav("new-version-controlled-collection");
    /// `DAV:initialize-version-history-bindings` (§14.9).
    pub const INITIALIZE_VERSION_HISTORY_BINDINGS: Name =
        Name::dav("initialize-version-history-bindings");
    /// `DAV:initialize-version-controlled-bindings` (§14.10).
    pub const INITIALIZE_VERSION_CONTROLLED_BINDINGS: Name =
        Name::dav("initialize-version-controlled-bindings");
    /// `DAV:version-control-working-collection-members` (§14.10).
    pub const VERSION_CONTROL_WORKING_COLLECTION_MEMBERS: Name =
        Name::dav("version-control-working-collection-members");
    /// `DAV:update-version-controlled-collection-members` (§14.11).
    pub const UPDATE_VERSION_CONTROLLED_COLLECTION_MEMBERS: Name =
        Name::dav("update-version-controlled-collection-members");
}

/// Parses a `Label` field value (§8.3): a label name in URL-escaped
/// UTF-8, such as `release%20B.3`. Whitespace around the decoded name is
/// dropped, and a label that decodes to control characters, or only to
/// whitespace, is refused, as in a `DAV:label-name`.
pub fn parse_label(value: &[u8]) -> Result<String, InvalidValue> {
    let value = value.trim_ascii();
    if value.is_empty() || value.iter().any(|b| b.is_ascii_control()) {
        return Err(InvalidValue);
    }
    let bytes = percent::decode(value).map_err(|_| InvalidValue)?;
    let label = String::from_utf8(bytes).map_err(|_| InvalidValue)?;
    // Encoded whitespace around the name is dropped, as around a
    // `DAV:label-name`.
    let label = label.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    if label.is_empty() || label.chars().any(char::is_control) {
        return Err(InvalidValue);
    }
    Ok(String::from(label))
}

/// The `Label` field value for `label`: its UTF-8 bytes, URL-escaped
/// except for unreserved characters.
pub fn label_value(label: &str) -> String {
    percent::encode(label.as_bytes(), &percent::NON_UNRESERVED)
}

#[cfg(test)]
mod tests;
