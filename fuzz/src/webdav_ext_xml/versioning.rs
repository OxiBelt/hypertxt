//! Versioning (RFC 3253): the request bodies, reports and properties of
//! the basic and advanced packages.

use whitetext_core::webdav::xml::{Element, Limits};
use whitetext_core::webdav_versioning::{
    AutoVersion, BaselineControl, Checkin, Checkout, CompareBaselineReport, Fork, LabelRequest,
    LocateByHistory, Merge, MergePreviewReport, OptionsRequest, OptionsResponse,
    SupportedLivePropertySet, SupportedMethodSet, Update, VersionControl, VersionTree,
    boolean_property, compare_baseline, eclipsed_set, href_set_property, latest_activity_version,
    latest_activity_version_report, merge_preview, parse_boolean_property, parse_compare_baseline,
    parse_eclipsed_set, parse_href_property, parse_latest_activity_version,
    parse_latest_activity_version_report, parse_merge_preview, parse_version_controlled_bindings,
    version_controlled_bindings,
};

use super::{back, rooted};
use crate::webdav_xml::reread;

/// The bodies that may be empty: a document of whitespace reads as the
/// default request.
pub(super) fn empty_bodies(document: &[u8], limits: &Limits) {
    if !document.iter().all(u8::is_ascii_whitespace) {
        return;
    }
    assert_eq!(Checkout::parse(document, limits), Ok(Checkout::default()));
    assert_eq!(Checkin::parse(document, limits), Ok(Checkin::default()));
    assert_eq!(
        VersionControl::parse(document, limits),
        Ok(VersionControl::default())
    );
    assert_eq!(
        OptionsRequest::parse(document, limits),
        Ok(OptionsRequest::default())
    );
    assert_eq!(
        BaselineControl::parse(document, limits),
        Ok(BaselineControl::default())
    );
}

/// The element readers.
pub(super) fn elements(element: &Element) {
    requests(element);
    reports(element);
    properties(element);
}

fn requests(element: &Element) {
    if let Ok(body) = Checkout::from_element(element) {
        back(&body, &body.to_element(), Checkout::from_element);
    }
    if let Ok(body) = Checkin::from_element(element) {
        back(&body, &body.to_element(), Checkin::from_element);
    }
    if let Ok(body) = VersionControl::from_element(element) {
        back(&body, &body.to_element(), VersionControl::from_element);
    }
    if let Ok(body) = Update::from_element(element) {
        back(&body, &body.to_element(), Update::from_element);
    }
    if let Ok(body) = LabelRequest::from_element(element) {
        back(&body, &body.to_element(), LabelRequest::from_element);
    }
    if let Ok(body) = Merge::from_element(element) {
        assert!(!body.sources.is_empty());
        back(&body, &body.to_element(), Merge::from_element);
    }
}

fn reports(element: &Element) {
    if let Ok(report) = VersionTree::from_element(element) {
        back(&report, &report.to_element(), VersionTree::from_element);
    }
    if let Ok(report) = LocateByHistory::from_element(element) {
        back(&report, &report.to_element(), LocateByHistory::from_element);
    }
    if let Ok(source) = parse_merge_preview(element) {
        back(&source, &merge_preview(&source), parse_merge_preview);
    }
    if let Ok(baseline) = parse_compare_baseline(element) {
        back(
            &baseline,
            &compare_baseline(&baseline),
            parse_compare_baseline,
        );
    }
    if let Ok(activity) = parse_latest_activity_version(element) {
        let written = latest_activity_version(&activity);
        back(&activity, &written, parse_latest_activity_version);
    }
}

fn properties(element: &Element) {
    if let Ok(auto) = AutoVersion::from_element(element) {
        back(
            &auto,
            &AutoVersion::to_element(auto),
            AutoVersion::from_element,
        );
    }
    if let Ok(fork) = Fork::from_element(element) {
        back(
            &fork,
            &fork.to_element(element.name.clone()),
            Fork::from_element,
        );
    }
    if let Ok(set) = SupportedMethodSet::from_element(element) {
        back(&set, &set.to_element(), SupportedMethodSet::from_element);
    }
    if let Ok(set) = SupportedLivePropertySet::from_element(element) {
        back(
            &set,
            &set.to_element(),
            SupportedLivePropertySet::from_element,
        );
    }
    let uris = parse_href_property(element);
    let refs: Vec<&str> = uris.iter().map(String::as_str).collect();
    let written = href_set_property(element.name.clone(), &refs);
    assert_eq!(parse_href_property(&written), uris);
    if let Ok(value) = parse_boolean_property(element) {
        let written = boolean_property(element.name.clone(), value);
        back(&value, &written, parse_boolean_property);
    }
    if let Ok(bindings) = parse_version_controlled_bindings(element) {
        let written = version_controlled_bindings(&bindings);
        back(&bindings, &written, parse_version_controlled_bindings);
    }
    if let Ok(names) = parse_eclipsed_set(element) {
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        back(&names, &eclipsed_set(&refs), parse_eclipsed_set);
    }
}

/// The readers of documents.
pub(super) fn documents(tree: &Element, document: &[u8], limits: &Limits) {
    if rooted(tree, "options")
        && let Ok(body) = OptionsRequest::parse(document, limits)
    {
        let read = |doc: &[u8]| OptionsRequest::parse(doc, limits);
        reread(&body.to_element(), read, &body);
    }
    if rooted(tree, "options-response")
        && let Ok(body) = OptionsResponse::parse(document, limits)
    {
        let read = |doc: &[u8]| OptionsResponse::parse(doc, limits);
        reread(&body.to_element(), read, &body);
    }
    if rooted(tree, "baseline-control")
        && let Ok(body) = BaselineControl::parse(document, limits)
    {
        let read = |doc: &[u8]| BaselineControl::parse(doc, limits);
        reread(&body.to_element(), read, &body);
    }
    if rooted(tree, "merge-preview-report")
        && let Ok(report) = MergePreviewReport::parse(document, limits)
    {
        let read = |doc: &[u8]| MergePreviewReport::parse(doc, limits);
        reread(&report.to_element(), read, &report);
    }
    if rooted(tree, "compare-baseline-report")
        && let Ok(report) = CompareBaselineReport::parse(document, limits)
    {
        let read = |doc: &[u8]| CompareBaselineReport::parse(doc, limits);
        reread(&report.to_element(), read, &report);
    }
    if rooted(tree, "latest-activity-version-report")
        && let Ok(version) = parse_latest_activity_version_report(document, limits)
    {
        let read = |doc: &[u8]| parse_latest_activity_version_report(doc, limits);
        reread(&latest_activity_version_report(&version), read, &version);
    }
    // The requests that may be empty, read from their document.
    if rooted(tree, "checkout") {
        let parsed = Checkout::parse(document, limits);
        assert_eq!(parsed, Checkout::from_element(tree));
    }
    if rooted(tree, "merge") {
        assert_eq!(Merge::parse(document, limits), Merge::from_element(tree));
    }
}
