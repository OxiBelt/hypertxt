use alloc::string::String;

use super::super::condition as c;
use super::super::{ActivitySet, CheckState, Checkin, Forks, MergeKind, VersionHistory};
use super::*;
use crate::webdav::xml;

const LIMITS: Limits = Limits::DEFAULT;

fn element(text: &str) -> Element {
    xml::parse(text.as_bytes(), &LIMITS).unwrap()
}

fn s(text: &str) -> String {
    String::from(text)
}

#[test]
fn merge_body() {
    // RFC 3253 §11.2.1.
    let merge = Merge::parse(
        b"<D:merge xmlns:D=\"DAV:\"><D:source><D:href>http://www.webdav.org/ws/dev/sally</D:href>\
          </D:source></D:merge>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(merge.sources, [s("http://www.webdav.org/ws/dev/sally")]);
    assert!(!merge.no_auto_merge && !merge.no_checkout && !merge.checkin_activity);
    assert_eq!(merge.checkout, Checkout::default());
    assert_eq!(merge.properties, None);
    let xml = merge.to_element().to_document().unwrap();
    assert_eq!(Merge::parse(xml.as_bytes(), &LIMITS), Ok(merge));
    // Every option, with the checkout elements.
    let merge = Merge::parse(
        b"<D:merge xmlns:D=\"DAV:\"><D:source><D:href>/act/1</D:href><D:href>/v/2</D:href>\
          </D:source><D:no-auto-merge/><D:no-checkout/><D:checkin-activity/><D:fork-ok/>\
          <D:activity-set><D:new/></D:activity-set><D:prop><D:checked-in/></D:prop></D:merge>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(merge.sources.len(), 2);
    assert!(merge.no_auto_merge && merge.no_checkout && merge.checkin_activity);
    assert!(merge.checkout.fork_ok);
    assert_eq!(merge.checkout.activity_set, Some(ActivitySet::New));
    assert_eq!(
        merge.properties,
        Some(alloc::vec![super::super::CHECKED_IN])
    );
    let xml = merge.to_element().to_document().unwrap();
    assert_eq!(Merge::parse(xml.as_bytes(), &LIMITS), Ok(merge));
    for bad in [
        "<D:merge xmlns:D=\"DAV:\"/>",
        "<D:merge xmlns:D=\"DAV:\"><D:source/></D:merge>",
        "<D:merge xmlns:D=\"DAV:\"><D:source><D:href>/a</D:href></D:source>\
         <D:no-checkout/><D:no-checkout/></D:merge>",
    ] {
        assert!(Merge::parse(bad.as_bytes(), &LIMITS).is_err(), "{bad}");
    }
    // BASELINE-CONTROL, MKWORKSPACE and MKACTIVITY bodies.
    assert_eq!(
        BaselineControl::parse(b"", &LIMITS),
        Ok(BaselineControl::default())
    );
    let control = BaselineControl::parse(
        b"<D:baseline-control xmlns:D=\"DAV:\"><D:baseline>\
          <D:href>http://repo.webdav.org/bl-his/12/bl/14</D:href></D:baseline></D:baseline-control>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(
        control.baseline.as_deref(),
        Some("http://repo.webdav.org/bl-his/12/bl/14")
    );
    let xml = control.to_element().to_document().unwrap();
    assert_eq!(BaselineControl::parse(xml.as_bytes(), &LIMITS), Ok(control));
    assert_eq!(parse_creation_body(b"", &LIMITS, "mkworkspace"), Ok(None));
    assert!(
        parse_creation_body(b"<D:mkactivity xmlns:D=\"DAV:\"/>", &LIMITS, "mkactivity")
            .unwrap()
            .is_some()
    );
    assert!(
        parse_creation_body(b"<D:mkactivity xmlns:D=\"DAV:\"/>", &LIMITS, "mkworkspace").is_err()
    );
}

#[test]
fn reports() {
    // RFC 3253 §11.3.1.
    let request = element(
        "<D:merge-preview xmlns:D=\"DAV:\"><D:source><D:href>http://www.webdav.org/ws/dev/fred\
         </D:href></D:source></D:merge-preview>",
    );
    assert_eq!(
        parse_merge_preview(&request).as_deref(),
        Ok("http://www.webdav.org/ws/dev/fred")
    );
    let xml = merge_preview("/ws/dev/fred").to_document().unwrap();
    assert_eq!(
        parse_merge_preview(&element(&xml)).as_deref(),
        Ok("/ws/dev/fred")
    );
    let report = MergePreviewReport::parse(
        b"<D:merge-preview-report xmlns:D=\"DAV:\"><D:conflict-preview>\
          <D:target><D:href>http://www.webdav.org/ws/public/foo.html</D:href></D:target>\
          <D:common-ancestor><D:href>http://repo.webdav.org/his/23/ver/18</D:href></D:common-ancestor>\
          <D:version><D:href>http://repo.webdav.org/his/23/ver/42</D:href></D:version>\
          </D:conflict-preview><D:update-preview>\
          <D:target><D:href>http://www.webdav.org/ws/public/bar.html</D:href></D:target>\
          <D:version><D:href>http://www.repo/his/42/ver/3</D:href></D:version>\
          </D:update-preview></D:merge-preview-report>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(report.0.len(), 2);
    assert!(matches!(
        &report.0[0],
        MergePreviewEntry::Conflict { common_ancestor, .. } if common_ancestor.ends_with("/ver/18")
    ));
    let mut report = report;
    report.0.push(MergePreviewEntry::Ignore {
        version: s("/his/9/ver/1"),
    });
    let xml = report.to_element().to_document().unwrap();
    assert_eq!(
        MergePreviewReport::parse(xml.as_bytes(), &LIMITS),
        Ok(report)
    );
    // RFC 3253 §12.7.1.
    let request = element(
        "<D:compare-baseline xmlns:D=\"DAV:\"><D:href>http://repo.webdav.org/bl-his/12/bl/15\
         </D:href></D:compare-baseline>",
    );
    assert_eq!(
        parse_compare_baseline(&request).as_deref(),
        Ok("http://repo.webdav.org/bl-his/12/bl/15")
    );
    let xml = compare_baseline("/bl/15").to_document().unwrap();
    assert_eq!(
        parse_compare_baseline(&element(&xml)).as_deref(),
        Ok("/bl/15")
    );
    let report = CompareBaselineReport::parse(
        b"<D:compare-baseline-report xmlns:D=\"DAV:\">\
          <D:added-version><D:href>http://repo.webdav.org/his/23/ver/8</D:href></D:added-version>\
          <D:changed-version><D:href>http://repo.webdav.org/his/29/ver/12</D:href>\
          <D:href>http://repo.webdav.org/his/29/ver/19</D:href></D:changed-version>\
          <D:deleted-version><D:href>http://repo.webdav.org/his/12/ver/4</D:href></D:deleted-version>\
          </D:compare-baseline-report>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(
        report.0,
        [
            BaselineChange::Added(s("http://repo.webdav.org/his/23/ver/8")),
            BaselineChange::Changed(
                s("http://repo.webdav.org/his/29/ver/12"),
                s("http://repo.webdav.org/his/29/ver/19")
            ),
            BaselineChange::Deleted(s("http://repo.webdav.org/his/12/ver/4")),
        ]
    );
    let xml = report.to_element().to_document().unwrap();
    assert_eq!(
        CompareBaselineReport::parse(xml.as_bytes(), &LIMITS),
        Ok(report)
    );
    assert!(
        CompareBaselineReport::parse(
            b"<D:compare-baseline-report xmlns:D=\"DAV:\"><D:changed-version>\
              <D:href>/a</D:href></D:changed-version></D:compare-baseline-report>",
            &LIMITS
        )
        .is_err()
    );
    assert!(
        CompareBaselineReport::parse(
            b"<D:compare-baseline-report xmlns:D=\"DAV:\"><D:added-version>\
              <D:href/></D:added-version></D:compare-baseline-report>",
            &LIMITS
        )
        .is_err()
    );
    // RFC 3253 §13.6.
    let request = latest_activity_version("/act/7").to_document().unwrap();
    assert_eq!(
        parse_latest_activity_version(&element(&request)).as_deref(),
        Ok("/act/7")
    );
    let answer = latest_activity_version_report("/his/3/ver/5")
        .to_document()
        .unwrap();
    assert_eq!(
        parse_latest_activity_version_report(answer.as_bytes(), &LIMITS).as_deref(),
        Ok("/his/3/ver/5")
    );
    assert!(
        parse_latest_activity_version(&element("<D:latest-activity-version xmlns:D=\"DAV:\"/>"))
            .is_err()
    );
}

#[test]
fn properties() {
    assert_eq!(
        parse_boolean_property(&boolean_property(UNRESERVED, true)),
        Ok(true)
    );
    assert_eq!(
        parse_boolean_property(&boolean_property(UNRESERVED, false)),
        Ok(false)
    );
    assert!(
        parse_boolean_property(&element("<D:unreserved xmlns:D=\"DAV:\">T</D:unreserved>"))
            .is_err()
    );
    let bindings = [
        VersionControlledBinding {
            name: s("foo.html"),
            version_history: s("/his/1"),
        },
        VersionControlledBinding {
            name: s("bar"),
            version_history: s("/his/2"),
        },
    ];
    let xml = version_controlled_bindings(&bindings)
        .to_document()
        .unwrap();
    assert_eq!(
        parse_version_controlled_bindings(&element(&xml)),
        Ok(bindings.to_vec())
    );
    let xml = eclipsed_set(&["a", "b"]).to_document().unwrap();
    assert_eq!(
        parse_eclipsed_set(&element(&xml)),
        Ok(alloc::vec![s("a"), s("b")])
    );
    // Binding names are URL segments.
    for bad in ["", "a/b", ".."] {
        let xml = eclipsed_set(&[bad]).to_document().unwrap();
        assert!(parse_eclipsed_set(&element(&xml)).is_err(), "{bad:?}");
    }
}

#[test]
fn merging() {
    // 1 - 2 - 3
    //      \- 4 - 5
    let mut history = VersionHistory::new();
    let mut main = CheckState::CheckedIn(s("1"));
    for _ in 0..2 {
        main.checkout(&mut history, false).unwrap();
        main.checkin(&mut history, Checkin::default(), Forks::default())
            .unwrap();
    }
    let mut branch = CheckState::CheckedIn(s("2"));
    for _ in 0..2 {
        branch.checkout(&mut history, false).unwrap();
        branch
            .checkin(&mut history, Checkin::default(), Forks::default())
            .unwrap();
    }
    assert_eq!(main.version(), "3");
    assert_eq!(branch.version(), "5");
    assert_eq!(history.merge_kind("3", "2"), Ok(MergeKind::Ancestor));
    assert_eq!(history.merge_kind("3", "3"), Ok(MergeKind::Ancestor));
    assert_eq!(history.merge_kind("2", "5"), Ok(MergeKind::Descendant));
    assert_eq!(
        history.merge_kind("3", "5"),
        Ok(MergeKind::Conflict(s("2")))
    );
    // Versions outside the history are refused, even the same name twice.
    for (target, source) in [("99", "99"), ("1", "99"), ("99", "1")] {
        assert_eq!(
            history.merge_kind(target, source),
            Err(c::MUST_SELECT_VERSION_IN_HISTORY)
        );
    }
    assert!(!history.is_ancestor("x", "x"));
    assert_eq!(history.common_ancestor("4", "3"), Some("2"));
    assert_eq!(history.common_ancestor("5", "4"), Some("4"));
    assert_eq!(history.common_ancestor("5", "x"), None);
    // Merging 5 into 3: check out, then check in with both predecessors,
    // keeping the resource's state in step with the history.
    main.checkout(&mut history, false).unwrap();
    if let CheckState::CheckedOut { predecessors, .. } = &mut main {
        predecessors.push(s("5"));
    }
    let merged = main
        .checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    assert_eq!(history.get("3").unwrap().checkouts, 0);
    assert_eq!(history.merge_kind(&merged, "5"), Ok(MergeKind::Ancestor));
    assert_eq!(history.get(&merged).unwrap().predecessors, [s("3"), s("5")]);
    // An activity selecting 2, 4 and 5 has 5 as its latest version; one
    // selecting 3 and 4 has two.
    assert_eq!(history.latest_in(&[s("2"), s("4"), s("5")]), ["5"]);
    assert_eq!(history.latest_in(&[s("3"), s("4")]), ["3", "4"]);
    assert!(history.latest_in(&[s("99")]).is_empty());
    assert_eq!(
        history.checkout("9", false),
        Err(c::MUST_SELECT_VERSION_IN_HISTORY)
    );
}

#[test]
fn large_histories_merge_quickly() {
    // Two branches of 5 000 versions each from the root: the old
    // algorithms took time cubic in the history here.
    const N: usize = 5_000;
    let mut history = VersionHistory::new();
    let mut a = CheckState::CheckedIn(s("1"));
    let mut b = CheckState::CheckedIn(s("1"));
    for _ in 0..N {
        a.checkout(&mut history, true).unwrap();
        a.checkin(&mut history, Checkin::default(), Forks::default())
            .unwrap();
        b.checkout(&mut history, true).unwrap();
        b.checkin(&mut history, Checkin::default(), Forks::default())
            .unwrap();
    }
    assert_eq!(
        history.merge_kind(a.version(), b.version()),
        Ok(MergeKind::Conflict(s("1")))
    );
    assert_eq!(
        history.merge_kind(a.version(), "1"),
        Ok(MergeKind::Ancestor)
    );
    let selected: Vec<String> = history.versions().iter().map(|v| v.name.clone()).collect();
    assert_eq!(history.latest_in(&selected), [a.version(), b.version()]);
}
