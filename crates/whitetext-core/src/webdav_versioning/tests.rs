use alloc::string::String;
use alloc::vec::Vec;

use super::condition as c;
use super::*;
use crate::method::Method;
use crate::webdav::xml::{self, Element, Limits};

const LIMITS: Limits = Limits::DEFAULT;

fn element(xml: &str) -> Element {
    xml::parse(xml.as_bytes(), &LIMITS).unwrap()
}

fn s(text: &str) -> String {
    String::from(text)
}

#[test]
fn bodies() {
    // Empty bodies are allowed for CHECKOUT, CHECKIN, VERSION-CONTROL and
    // OPTIONS.
    assert_eq!(Checkout::parse(b"", &LIMITS), Ok(Checkout::default()));
    assert_eq!(Checkin::parse(b" \r\n", &LIMITS), Ok(Checkin::default()));
    assert_eq!(
        VersionControl::parse(b"", &LIMITS),
        Ok(VersionControl::default())
    );
    assert_eq!(
        OptionsRequest::parse(b"", &LIMITS),
        Ok(OptionsRequest::default())
    );
    let checkout = Checkout::parse(
        b"<D:checkout xmlns:D=\"DAV:\"><D:fork-ok/><D:apply-to-version/><X:y xmlns:X=\"urn:x\"/>\
          <D:activity-set><D:href>/act/1</D:href></D:activity-set></D:checkout>",
        &LIMITS,
    )
    .unwrap();
    assert!(checkout.fork_ok && checkout.apply_to_version && !checkout.unreserved);
    assert_eq!(
        checkout.activity_set,
        Some(ActivitySet::Activities(alloc::vec![s("/act/1")]))
    );
    let xml = checkout.to_element().to_document().unwrap();
    assert_eq!(Checkout::parse(xml.as_bytes(), &LIMITS), Ok(checkout));
    // RFC 3253 §13.10.
    let checkout = Checkout::parse(
        b"<D:checkout xmlns:D=\"DAV:\"><D:activity-set><D:new/></D:activity-set>\
          <D:unreserved/></D:checkout>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(checkout.activity_set, Some(ActivitySet::New));
    assert!(checkout.unreserved);
    let xml = checkout.to_element().to_document().unwrap();
    assert_eq!(Checkout::parse(xml.as_bytes(), &LIMITS), Ok(checkout));
    assert!(
        Checkout::parse(
            b"<D:checkout xmlns:D=\"DAV:\"><D:activity-set/></D:checkout>",
            &LIMITS
        )
        .is_err()
    );
    let checkin = Checkin::parse(
        b"<D:checkin xmlns:D=\"DAV:\"><D:keep-checked-out/></D:checkin>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(
        checkin,
        Checkin {
            keep_checked_out: true,
            fork_ok: false
        }
    );
    let xml = checkin.to_element().to_document().unwrap();
    assert_eq!(Checkin::parse(xml.as_bytes(), &LIMITS), Ok(checkin));
    assert!(Checkin::parse(b"<D:checkout xmlns:D=\"DAV:\"/>", &LIMITS).is_err());
    assert!(
        Checkin::parse(
            b"<D:checkin xmlns:D=\"DAV:\"><D:fork-ok/><D:fork-ok/></D:checkin>",
            &LIMITS
        )
        .is_err()
    );
    // RFC 3253 §6.7.1.
    let control = VersionControl::parse(
        b"<D:version-control xmlns:D=\"DAV:\"><D:version>\
          <D:href>http://repo.webdav.org/his/23/ver/32</D:href></D:version></D:version-control>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(
        control.version.as_deref(),
        Some("http://repo.webdav.org/his/23/ver/32")
    );
    let xml = control.to_element().to_document().unwrap();
    assert_eq!(VersionControl::parse(xml.as_bytes(), &LIMITS), Ok(control));
    // RFC 3253 §7.1.1 and §8.9.
    let update = Update::parse(
        b"<D:update xmlns:D=\"DAV:\"><D:version><D:href>http://repo.webdav.org/his/23/ver/33\
          </D:href></D:version><D:prop><D:version-name/></D:prop></D:update>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(
        update.source,
        Some(UpdateSource::Version(s(
            "http://repo.webdav.org/his/23/ver/33"
        )))
    );
    assert_eq!(update.properties, Some(alloc::vec![VERSION_NAME]));
    let xml = update.to_element().to_document().unwrap();
    assert_eq!(Update::parse(xml.as_bytes(), &LIMITS), Ok(update));
    let update = Update::parse(
        b"<D:update xmlns:D=\"DAV:\"><D:label-name>tested</D:label-name></D:update>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(update.source, Some(UpdateSource::Label(s("tested"))));
    assert_eq!(update.properties, None);
    let xml = update.to_element().to_document().unwrap();
    assert_eq!(Update::parse(xml.as_bytes(), &LIMITS), Ok(update));
    assert!(
        Update::parse(
            b"<D:update xmlns:D=\"DAV:\"><D:label-name>a</D:label-name>\
              <D:version><D:href>/v</D:href></D:version></D:update>",
            &LIMITS
        )
        .is_err()
    );
    assert!(Update::parse(b"", &LIMITS).is_err());
    // RFC 3253 §8.2.1.
    let label = LabelRequest::parse(
        b"<D:label xmlns:D=\"DAV:\"><D:set><D:label-name>default</D:label-name></D:set></D:label>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(
        label,
        LabelRequest {
            op: LabelOp::Set,
            label: s("default")
        }
    );
    let xml = label.to_element().to_document().unwrap();
    assert_eq!(LabelRequest::parse(xml.as_bytes(), &LIMITS), Ok(label));
    // Surrounding whitespace is not part of a label, as in the field.
    let spaced = LabelRequest::parse(
        b"<D:label xmlns:D=\"DAV:\"><D:add><D:label-name>\n  rel </D:label-name></D:add></D:label>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(spaced.label, "rel");
    assert!(
        Update::parse(
            b"<D:update xmlns:D=\"DAV:\"><D:label-name/></D:update>",
            &LIMITS
        )
        .is_err()
    );
    // An activity set holds hrefs or DAV:new, not both.
    assert!(
        Checkout::parse(
            b"<D:checkout xmlns:D=\"DAV:\"><D:activity-set><D:href>/a</D:href><D:new/>\
              </D:activity-set></D:checkout>",
            &LIMITS
        )
        .is_err()
    );
    for bad in [
        "<D:label xmlns:D=\"DAV:\"/>",
        "<D:label xmlns:D=\"DAV:\"><D:add><D:label-name>a</D:label-name></D:add>\
         <D:remove><D:label-name>a</D:label-name></D:remove></D:label>",
        "<D:label xmlns:D=\"DAV:\"><D:add/></D:label>",
        "<D:label xmlns:D=\"DAV:\"><D:add><D:label-name/></D:add></D:label>",
        "<D:label xmlns:D=\"DAV:\"><D:add><D:label-name>  </D:label-name></D:add></D:label>",
    ] {
        assert!(
            LabelRequest::parse(bad.as_bytes(), &LIMITS).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn options_and_reports() {
    // RFC 3253 §6.4.1.
    let request = OptionsRequest::parse(
        b"<D:options xmlns:D=\"DAV:\"><D:version-history-collection-set/>\
          <D:workspace-collection-set/></D:options>",
        &LIMITS,
    )
    .unwrap();
    assert!(request.version_history_collection_set && request.workspace_collection_set);
    assert!(!request.activity_collection_set);
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(OptionsRequest::parse(xml.as_bytes(), &LIMITS), Ok(request));
    let response = OptionsResponse::parse(
        b"<D:options-response xmlns:D=\"DAV:\"><D:version-history-collection-set>\
          <D:href>http://repo.webdav.org/his</D:href></D:version-history-collection-set>\
          <D:workspace-collection-set><D:href>http://www.webdav.org/public/ws</D:href>\
          <D:href>http://www.webdav.org/private/ws</D:href></D:workspace-collection-set>\
          </D:options-response>",
        &LIMITS,
    )
    .unwrap();
    assert_eq!(
        response.version_history_collection_set,
        Some(alloc::vec![s("http://repo.webdav.org/his")])
    );
    assert_eq!(
        response.workspace_collection_set.as_ref().map(Vec::len),
        Some(2)
    );
    assert_eq!(response.activity_collection_set, None);
    let xml = response.to_element().to_document().unwrap();
    assert_eq!(
        OptionsResponse::parse(xml.as_bytes(), &LIMITS),
        Ok(response)
    );
    // RFC 3253 §3.7.1.
    let tree = VersionTree::from_element(&element(
        "<D:version-tree xmlns:D=\"DAV:\"><D:prop><D:version-name/><D:creator-displayname/>\
         <D:successor-set/></D:prop></D:version-tree>",
    ))
    .unwrap();
    assert_eq!(
        tree.properties,
        [VERSION_NAME, CREATOR_DISPLAYNAME, SUCCESSOR_SET]
    );
    let xml = tree.to_element().to_document().unwrap();
    assert_eq!(VersionTree::from_element(&element(&xml)), Ok(tree));
    // RFC 3253 §5.4.1 (with its closing tags corrected).
    let locate = LocateByHistory::from_element(&element(
        "<D:locate-by-history xmlns:D=\"DAV:\"><D:version-history-set>\
         <D:href>http://repo.webdav.org/his/23</D:href><D:href>http://repo.webdav.org/his/84</D:href>\
         </D:version-history-set><D:prop><D:version-history/></D:prop></D:locate-by-history>",
    ))
    .unwrap();
    assert_eq!(locate.version_histories.len(), 2);
    assert_eq!(locate.properties, [VERSION_HISTORY]);
    let xml = locate.to_element().to_document().unwrap();
    assert_eq!(LocateByHistory::from_element(&element(&xml)), Ok(locate));
    assert!(
        LocateByHistory::from_element(&element(
            "<D:locate-by-history xmlns:D=\"DAV:\"><D:version-history-set/>\
             <D:prop/></D:locate-by-history>"
        ))
        .is_err()
    );
}

#[test]
fn properties() {
    for (xml, value) in [
        ("<D:auto-version xmlns:D=\"DAV:\"/>", None),
        (
            "<D:auto-version xmlns:D=\"DAV:\"><D:checkout-checkin/></D:auto-version>",
            Some(AutoVersion::CheckoutCheckin),
        ),
        (
            "<D:auto-version xmlns:D=\"DAV:\"><D:locked-checkout/></D:auto-version>",
            Some(AutoVersion::LockedCheckout),
        ),
    ] {
        let parsed = AutoVersion::from_element(&element(xml)).unwrap();
        assert_eq!(parsed, value);
        let again = AutoVersion::to_element(parsed).to_document().unwrap();
        assert_eq!(AutoVersion::from_element(&element(&again)), Ok(value));
    }
    assert!(
        AutoVersion::from_element(&element(
            "<D:auto-version xmlns:D=\"DAV:\"><D:checkout/><D:checkout-checkin/></D:auto-version>"
        ))
        .is_err()
    );
    // §3.2.2, for an unlocked and a locked resource.
    let plans: Vec<(bool, bool, bool, bool)> = [
        None,
        Some(AutoVersion::CheckoutCheckin),
        Some(AutoVersion::CheckoutUnlockedCheckin),
        Some(AutoVersion::Checkout),
        Some(AutoVersion::LockedCheckout),
    ]
    .into_iter()
    .map(|auto| {
        let (open, locked) = (
            AutoVersion::plan(auto, false),
            AutoVersion::plan(auto, true),
        );
        (open.checkout, open.checkin, locked.checkout, locked.checkin)
    })
    .collect();
    assert_eq!(
        plans,
        [
            (false, false, false, false),
            (true, true, true, true),
            (true, true, true, false),
            (true, false, true, false),
            (false, false, true, false),
        ]
    );
    for fork in [Fork::Ok, Fork::Discouraged, Fork::Forbidden] {
        let xml = fork.to_element(CHECKOUT_FORK).to_document().unwrap();
        assert_eq!(Fork::from_element(&element(&xml)), Ok(fork));
    }
    assert!(
        Fork::from_element(&element(
            "<D:checkin-fork xmlns:D=\"DAV:\"><D:discouraged/><D:forbidden/></D:checkin-fork>"
        ))
        .is_err()
    );
    let methods = SupportedMethodSet::from_element(&element(
        "<D:supported-method-set xmlns:D=\"DAV:\"><D:supported-method name=\"CHECKOUT\"/>\
         <D:supported-method name=\"VERSION-CONTROL\"/><D:supported-method name=\"bad method\"/>\
         </D:supported-method-set>",
    ))
    .unwrap();
    assert_eq!(methods.0, [Method::CHECKOUT, Method::VERSION_CONTROL]);
    let xml = methods.to_element().to_document().unwrap();
    assert_eq!(
        SupportedMethodSet::from_element(&element(&xml)),
        Ok(methods)
    );
    let live = SupportedLivePropertySet(alloc::vec![CHECKED_IN, AUTO_VERSION]);
    let xml = live.to_element().to_document().unwrap();
    assert_eq!(
        SupportedLivePropertySet::from_element(&element(&xml)),
        Ok(live)
    );
    let set = href_set_property(PREDECESSOR_SET, &["/v/1", "/v/2"]);
    assert_eq!(parse_href_property(&set), ["/v/1", "/v/2"]);
    assert_eq!(
        parse_href_property(&href_property(CHECKED_IN, "/v/3")),
        ["/v/3"]
    );
    // §8.3.
    assert_eq!(label_value("release B.3"), "release%20B.3");
    assert_eq!(
        parse_label(b" release%20B.3 ").as_deref(),
        Ok("release B.3")
    );
    assert_eq!(
        parse_label(label_value("Ünïcode/x").as_bytes()).as_deref(),
        Ok("Ünïcode/x")
    );
    assert!(parse_label(b"").is_err());
    assert!(parse_label(b"%FF").is_err());
    assert!(parse_label(b"a\x01b").is_err());
    assert!(parse_label(b"a%00").is_err());
    assert!(parse_label(b"a%0Ab").is_err());
    assert_eq!(parse_label(b"a%0A").as_deref(), Ok("a"));
    assert!(parse_label(b"%20").is_err());
    assert_eq!(parse_label(b"%20a%20").as_deref(), Ok("a"));
}

#[test]
fn history() {
    let mut history = VersionHistory::new();
    assert_eq!(history.root(), "1");
    let mut state = CheckState::CheckedIn(s("1"));
    // CHECKIN and UNCHECKOUT need a checkout.
    assert_eq!(
        state.checkin(&mut history, Checkin::default(), Forks::default()),
        Err(c::MUST_BE_CHECKED_OUT)
    );
    assert_eq!(
        state.uncheckout(&mut history),
        Err(c::MUST_BE_CHECKED_OUT_VERSION_CONTROLLED_RESOURCE)
    );
    state.checkout(&mut history, false).unwrap();
    assert_eq!(
        state,
        CheckState::CheckedOut {
            version: s("1"),
            predecessors: alloc::vec![s("1")],
            lock_checkin: false
        }
    );
    assert_eq!(history.get("1").unwrap().checkouts, 1);
    assert_eq!(
        state.checkout(&mut history, false),
        Err(c::MUST_BE_CHECKED_IN)
    );
    let v2 = state
        .checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    assert_eq!(v2, "2");
    assert_eq!(state, CheckState::CheckedIn(s("2")));
    assert_eq!(history.get("1").unwrap().checkouts, 0);
    assert_eq!(history.successors("1"), ["2"]);
    // UNCHECKOUT restores the checked-out version.
    state.checkout(&mut history, false).unwrap();
    state.uncheckout(&mut history).unwrap();
    assert_eq!(state, CheckState::CheckedIn(s("2")));
    assert_eq!(history.get("2").unwrap().checkouts, 0);
    // keep-checked-out moves the checkout to the new version.
    state.checkout(&mut history, false).unwrap();
    let keep = Checkin {
        keep_checked_out: true,
        fork_ok: false,
    };
    let v3 = state.checkin(&mut history, keep, Forks::default()).unwrap();
    assert_eq!(state.version(), v3);
    assert_eq!(history.get(&v3).unwrap().checkouts, 1);
    state
        .checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    assert_eq!(state.version(), "4");
    assert!(history.is_ancestor("1", "4"));
    assert!(!history.is_ancestor("4", "1"));
    // UPDATE to an older version, then a fork from it.
    state.update(&history, "2").unwrap();
    assert_eq!(
        state.update(&history, "9"),
        Err(c::MUST_SELECT_VERSION_IN_HISTORY)
    );
    state.checkout(&mut history, false).unwrap();
    assert_eq!(state.update(&history, "2"), Err(c::MUST_BE_CHECKED_IN));
    let v5 = state
        .checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    assert_eq!(history.successors("2"), ["3", v5.as_str()]);
}

#[test]
fn forks() {
    let forbidden = Forks {
        checkout: Fork::Forbidden,
        checkin: Fork::Forbidden,
    };
    let discouraged = Forks {
        checkout: Fork::Discouraged,
        checkin: Fork::Discouraged,
    };
    let mut history = VersionHistory::new();
    history.set_forks("1", discouraged);
    // A second checkout of a checked-out version.
    history.checkout("1", false).unwrap();
    assert_eq!(
        history.checkout("1", false),
        Err(c::CHECKOUT_OF_CHECKED_OUT_VERSION_IS_DISCOURAGED)
    );
    history.checkout("1", true).unwrap();
    assert_eq!(history.get("1").unwrap().checkouts, 2);
    // The first checkin is not a fork; the second is.
    let v2 = history
        .checkin("1", &[s("1")], false, forbidden, false)
        .unwrap();
    assert_eq!(
        history.checkin("1", &[s("1")], false, Forks::default(), false),
        Err(c::CHECKIN_FORK_DISCOURAGED)
    );
    let v3 = history
        .checkin("1", &[s("1")], true, Forks::default(), false)
        .unwrap();
    assert_eq!(
        history.checkin("1", &[s("1")], true, Forks::default(), false),
        Err(c::MUST_BE_CHECKED_OUT)
    );
    // A version with a descendant.
    assert_eq!(
        history.checkout("1", false),
        Err(c::CHECKOUT_OF_VERSION_WITH_DESCENDANT_IS_DISCOURAGED)
    );
    history.checkout(&v2, false).unwrap();
    assert_eq!(
        history.checkout(&v2, true),
        Err(c::CHECKOUT_OF_CHECKED_OUT_VERSION_IS_FORBIDDEN)
    );
    let v4 = history
        .checkin(
            &v2,
            core::slice::from_ref(&v2),
            false,
            Forks::default(),
            false,
        )
        .unwrap();
    assert_eq!(
        history.checkout(&v2, true),
        Err(c::CHECKOUT_OF_VERSION_WITH_DESCENDANT_IS_FORBIDDEN)
    );
    // A checkin from v3 naming v2 as a predecessor would fork v2.
    history.checkout(&v3, false).unwrap();
    assert_eq!(
        history.checkin(
            &v3,
            &[v3.clone(), v2.clone()],
            true,
            Forks::default(),
            false
        ),
        Err(c::CHECKIN_FORK_FORBIDDEN)
    );
    assert_eq!(
        history.checkin(&v3, &[s("99")], false, Forks::default(), false),
        Err(c::VERSION_HISTORY_IS_TREE)
    );
    assert_eq!(
        history.checkin(&v3, &[], false, Forks::default(), false),
        Err(c::VERSION_HISTORY_IS_TREE)
    );
    let merged = history
        .checkin(
            &v3,
            &[v3.clone(), v4.clone(), v3.clone()],
            false,
            Forks::default(),
            false,
        )
        .unwrap();
    assert_eq!(history.get(&merged).unwrap().predecessors, [v3, v4]);
}

#[test]
fn labels_and_deletion() {
    let mut history = VersionHistory::new();
    let mut state = CheckState::CheckedIn(s("1"));
    for _ in 0..2 {
        state.checkout(&mut history, false).unwrap();
        state
            .checkin(&mut history, Checkin::default(), Forks::default())
            .unwrap();
    }
    let label = |op, label: &str| LabelRequest {
        op,
        label: s(label),
    };
    history.label("1", &label(LabelOp::Add, "Beta")).unwrap();
    assert_eq!(
        history.label("2", &label(LabelOp::Add, "Beta")),
        Err(c::ADD_MUST_BE_NEW_LABEL)
    );
    // Labels are case-sensitive.
    history.label("2", &label(LabelOp::Add, "beta")).unwrap();
    history.label("3", &label(LabelOp::Set, "Beta")).unwrap();
    assert_eq!(history.select("Beta"), Some("3"));
    assert!(history.get("1").unwrap().labels.is_empty());
    assert_eq!(
        history.label("1", &label(LabelOp::Remove, "beta")),
        Err(c::LABEL_MUST_EXIST)
    );
    history.label("2", &label(LabelOp::Remove, "beta")).unwrap();
    assert_eq!(history.select("beta"), None);
    assert_eq!(
        history.label("9", &label(LabelOp::Set, "x")),
        Err(c::MUST_SELECT_VERSION_IN_HISTORY)
    );
    // Deleting the middle version links its neighbours; deleting the root
    // promotes its only successor; names are never reused.
    history.delete("2").unwrap();
    assert_eq!(history.get("3").unwrap().predecessors, ["1"]);
    history.delete("1").unwrap();
    assert_eq!(history.root(), "3");
    assert!(history.get("3").unwrap().predecessors.is_empty());
    assert_eq!(history.delete("3"), Err(c::NO_VERSION_DELETE));
    state.checkout(&mut history, false).unwrap();
    let v4 = state
        .checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    assert_eq!(v4, "4");
    // A checked-out version and a root with two successors stay.
    state.checkout(&mut history, false).unwrap();
    assert_eq!(history.delete("4"), Err(c::NO_VERSION_DELETE));
    state.uncheckout(&mut history).unwrap();
    state.update(&history, "3").unwrap();
    state.checkout(&mut history, false).unwrap();
    state
        .checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    assert_eq!(history.successors("3").len(), 2);
    assert_eq!(history.delete("3"), Err(c::NO_VERSION_DELETE));
}

#[test]
fn deletion_updates_checked_out_resources() {
    // A checks in 2 from 1; B checks in 3 and then 4 from 3.
    let mut history = VersionHistory::new();
    let mut a = CheckState::CheckedIn(s("1"));
    let mut b = CheckState::CheckedIn(s("1"));
    a.checkout(&mut history, true).unwrap();
    b.checkout(&mut history, true).unwrap();
    a.checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    b.checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    b.checkout(&mut history, false).unwrap();
    b.checkin(&mut history, Checkin::default(), Forks::default())
        .unwrap();
    // A checks out again and merges 3 in.
    a.checkout(&mut history, false).unwrap();
    if let CheckState::CheckedOut { predecessors, .. } = &mut a {
        // Named twice: both go.
        predecessors.push(s("3"));
        predecessors.push(s("3"));
    }
    let replaced = history.delete("3").unwrap();
    assert_eq!(replaced, ["1"]);
    assert_eq!(history.get("4").unwrap().predecessors, ["1"]);
    a.version_deleted("3", &replaced);
    let CheckState::CheckedOut { predecessors, .. } = &a else {
        panic!("not checked out");
    };
    assert_eq!(*predecessors, ["2", "1"]);
    assert_eq!(
        a.checkin(&mut history, Checkin::default(), Forks::default()),
        Ok(s("5"))
    );
}

#[test]
fn large_histories_stay_fast() {
    // Linear scans per lookup would make these quadratic or worse.
    const N: usize = 10_000;
    let mut history = VersionHistory::new();
    let mut state = CheckState::CheckedIn(s("1"));
    for _ in 1..N {
        state.checkout(&mut history, false).unwrap();
        state
            .checkin(&mut history, Checkin::default(), Forks::default())
            .unwrap();
    }
    let last = alloc::format!("{N}");
    assert!(history.is_ancestor("1", &last));
    assert!(!history.is_ancestor(&last, "1"));
    assert!(!history.is_ancestor("1", "x"));
    // A check-in naming every version, twice, and one naming many
    // versions that do not exist.
    let all: Vec<String> = history.versions().iter().map(|v| v.name.clone()).collect();
    state.checkout(&mut history, true).unwrap();
    if let CheckState::CheckedOut { predecessors, .. } = &mut state {
        predecessors.extend(all.iter().cloned());
        predecessors.extend(all.iter().cloned());
    }
    assert_eq!(
        state.checkin(&mut history, Checkin::default(), Forks::default()),
        Ok(alloc::format!("{}", N + 1))
    );
    state.checkout(&mut history, true).unwrap();
    if let CheckState::CheckedOut { predecessors, .. } = &mut state {
        predecessors.extend((0..50_000).map(|i| alloc::format!("x{i}")));
    }
    assert_eq!(
        state.checkin(&mut history, Checkin::default(), Forks::default()),
        Err(c::VERSION_HISTORY_IS_TREE)
    );
    state.uncheckout(&mut history).unwrap();
}
