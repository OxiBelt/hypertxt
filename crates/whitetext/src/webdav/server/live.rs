//! The live properties of the extensions: those of calendar and address
//! book collections, `DAV:supported-report-set` (RFC 3253 §3.1.5),
//! `DAV:sync-token` (RFC 6578 §4) and those of the principal (RFC 5397,
//! RFC 3744, RFC 4791 §6.2.1, RFC 6352 §7.1.1).

use whitetext_core::webdav::report::{EXPAND_PROPERTY, SUPPORTED_REPORT_SET, SupportedReportSet};
use whitetext_core::webdav::xml::{Element, Name, Node};
use whitetext_core::webdav::{PropFind, property};

use super::path::DavPath;
use super::{Body, Inner};
use crate::Response;

/// `DAV:current-user-principal` (RFC 5397 §3).
const CURRENT_USER_PRINCIPAL: Name = Name::dav("current-user-principal");
/// `DAV:principal-URL` (RFC 3744 §4.2).
const PRINCIPAL_URL: Name = Name::dav("principal-URL");
/// `DAV:sync-token` (RFC 6578 §4).
const SYNC_TOKEN: Name = Name::dav("sync-token");

/// What the server knows of a resource beyond its file: the type of a
/// calendar or address book collection, or of the one that holds an
/// object.
#[derive(Debug, Default)]
pub(super) struct Facts {
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) collection: Option<super::collection::Collection>,
    /// For a file, the kind of the typed collection that holds it, when
    /// the request asks for what depends on it.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) parent: Option<super::collection::Kind>,
    /// For a scheduling object resource, its schedule tag (RFC 6638
    /// §3.2.10), when the request asks for it.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) schedule_tag: Option<whitetext_core::caldav_scheduling::ScheduleTag>,
    /// For a scheduling Inbox, whether the request asks for its default
    /// calendar (RFC 6638 §9.2), which is none.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) default_calendar: bool,
    /// For a collection, the total size of the files of the tree when
    /// the request asks for a quota property and it could be counted
    /// (RFC 4331).
    #[cfg(feature = "webdav-quota")]
    pub(super) usage: Option<u64>,
}

/// The kinds of the collections a request looked up, so that the
/// members of one do not each read its type file again.
#[derive(Debug, Default)]
pub(super) struct Parents {
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    kinds: std::collections::HashMap<DavPath, Option<super::collection::Kind>>,
    /// The bytes of objects read for their schedule tags, which count
    /// against the input limit of reports.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) read: u64,
    /// The usage of the tree, counted at most once for a request: `None`
    /// until counted, `Some(None)` for a tree too large to count.
    #[cfg(feature = "webdav-quota")]
    usage: Option<Option<u64>>,
}

impl Parents {
    /// Records the kind of the collection `path`, known to the caller.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) fn known(&mut self, path: &DavPath, kind: Option<super::collection::Kind>) {
        self.kinds.insert(path.clone(), kind);
    }
}

/// Whether `request` asks for the property `name`, by name, by
/// `DAV:include` or for the names of all properties.
pub(super) fn wants(request: &PropFind, name: &Name) -> bool {
    match request {
        PropFind::PropName => true,
        PropFind::AllProp { include } => include.contains(name),
        PropFind::Prop(names) => names.contains(name),
    }
}

/// The live properties of a resource: those `DAV:allprop` returns, and
/// those returned only when named (RFC 4918 §9.1).
#[derive(Debug, Default)]
pub(super) struct Live {
    pub(super) all: Vec<Element>,
    pub(super) named: Vec<Element>,
}

impl Live {
    /// The property `name`, if the resource has it.
    pub(super) fn find(&self, name: &Name) -> Option<&Element> {
        self.all.iter().chain(&self.named).find(|p| p.name == *name)
    }
}

impl Inner {
    /// The [`Facts`] of the resource `path` that `request` needs.
    pub(super) async fn facts(
        &self,
        path: &DavPath,
        collection: bool,
        request: &PropFind,
        parents: &mut Parents,
    ) -> Result<Facts, Response<Body>> {
        #[cfg_attr(not(any(feature = "caldav", feature = "carddav")), allow(unused_mut))]
        let mut facts = Facts::default();
        #[cfg(feature = "caldav-scheduling")]
        self.scheduling_facts(path, collection, request, &mut facts, parents)
            .await?;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if collection {
            facts.collection = self.collection(path).await?;
        } else if self.typed_collections()
            && wants(request, &SUPPORTED_REPORT_SET)
            && let Some(parent) = path.parent()
        {
            let kind = match parents.kinds.get(&parent) {
                Some(kind) => *kind,
                None => {
                    // A type file that cannot be read advertises nothing.
                    let kind = self
                        .collection(&parent)
                        .await
                        .ok()
                        .flatten()
                        .map(|c| c.kind);
                    parents.kinds.insert(parent, kind);
                    kind
                }
            };
            facts.parent = kind;
        }
        #[cfg(feature = "webdav-quota")]
        if collection && super::quota::asks_usage(request) {
            if parents.usage.is_none() {
                parents.usage = Some(self.usage(false).await);
            }
            facts.usage = parents.usage.flatten();
        }
        let _ = (path, collection, request, parents);
        Ok(facts)
    }

    /// Adds the live properties of the extensions to `live`.
    pub(super) fn extension_properties(
        &self,
        path: &DavPath,
        collection: bool,
        facts: &Facts,
        request: &PropFind,
        live: &mut Live,
    ) {
        let mut types = Vec::new();
        // Every resource answers the expand-property report (RFC 3253
        // §3.8).
        let mut reports = vec![EXPAND_PROPERTY];
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if let Some(typed) = &facts.collection {
            types.push(typed.kind.resource_type());
            self.typed_properties(typed, live, &mut reports);
        }
        // The reports of the objects of a typed collection (RFC 4791
        // §7, RFC 6352 §8).
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if let Some(kind) = facts.parent {
            reports.extend(kind.reports());
        }
        #[cfg(feature = "caldav-scheduling")]
        self.scheduling_properties(path, facts, live, &mut types);
        #[cfg(not(any(feature = "caldav", feature = "carddav")))]
        let _ = facts;
        #[cfg(feature = "webdav-quota")]
        if collection {
            self.quota_properties(facts.usage, request, live);
        }
        #[cfg(feature = "webdav-search")]
        if collection {
            use whitetext_core::webdav_search::{BASICSEARCH, SupportedQueryGrammarSet};
            live.named
                .push(SupportedQueryGrammarSet(vec![BASICSEARCH]).to_element());
        }
        #[cfg(feature = "webdav-add-member")]
        if collection && self.adds_members(path, facts) {
            live.named
                .push(super::add_member::add_member_property(path));
        }
        if collection && self.synchronizes() {
            reports.push(Name::dav("sync-collection"));
            // Only when asked for: finding it takes a lookup in the log.
            if wants(request, &SYNC_TOKEN)
                && let Some(token) = self.sync_token(path)
            {
                live.named.push(Element::new(SYNC_TOKEN).with_text(token));
            }
        }
        live.named.push(SupportedReportSet(reports).to_element());
        if let Some(principal) = &self.ext.principal {
            let href = principal.href(true);
            live.named
                .push(Element::new(CURRENT_USER_PRINCIPAL).with_child(href_element(&href)));
            if principal == path {
                types.push(Name::dav("principal"));
                live.named
                    .push(Element::new(PRINCIPAL_URL).with_child(href_element(&href)));
                self.home_sets(live);
            }
        }
        if let Some(resourcetype) = live
            .all
            .iter_mut()
            .find(|p| p.name == property::RESOURCETYPE)
        {
            for name in types {
                resourcetype
                    .children
                    .push(Node::Element(Element::new(name)));
            }
        }
        #[cfg(feature = "webdav-add-member")]
        self.live_property_set(collection, request, live);
    }

    /// Whether the collection `path` takes new members by `POST` (RFC
    /// 5995): a plain one, not a scheduling Inbox or Outbox.
    #[cfg(feature = "webdav-add-member")]
    fn adds_members(&self, path: &DavPath, facts: &Facts) -> bool {
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if facts.collection.is_some() {
            return false;
        }
        #[cfg(feature = "caldav-scheduling")]
        if self.schedules() && self.scheduling().mailbox(path).is_some() {
            return false;
        }
        let _ = (path, facts);
        true
    }

    /// Adds `DAV:supported-live-property-set` (RFC 3253 §3.1.4), which
    /// RFC 5995 §3.2.1 asks servers of `DAV:add-member` to report, if
    /// `request` asks for it: the live properties of the resource,
    /// including those reported only when named.
    #[cfg(feature = "webdav-add-member")]
    fn live_property_set(&self, collection: bool, request: &PropFind, live: &mut Live) {
        use super::add_member::{SUPPORTED_LIVE_PROPERTY_SET, supported_live_property_set};
        if !wants(request, &SUPPORTED_LIVE_PROPERTY_SET) {
            return;
        }
        if matches!(request, PropFind::PropName) {
            live.named.push(Element::new(SUPPORTED_LIVE_PROPERTY_SET));
            return;
        }
        let mut names: Vec<Name> = Vec::new();
        let mut add = |name: &Name| {
            if !names.contains(name) {
                names.push(name.clone());
            }
        };
        live.all
            .iter()
            .chain(&live.named)
            .for_each(|p| add(&p.name));
        // Those computed only when named.
        #[cfg(feature = "webdav-quota")]
        if collection {
            self.quota_names().iter().for_each(&mut add);
        }
        if collection && self.synchronizes() {
            add(&SYNC_TOKEN);
        }
        add(&SUPPORTED_LIVE_PROPERTY_SET);
        live.named.push(supported_live_property_set(&names));
    }

    /// The homes of the principal.
    fn home_sets(&self, live: &mut Live) {
        #[cfg(feature = "caldav")]
        if let Some(home) = &self.ext.calendar_home {
            live.named
                .push(whitetext_core::caldav::property::calendar_home_set_element(
                    &[home.href(true)],
                ));
        }
        #[cfg(feature = "carddav")]
        if let Some(home) = &self.ext.addressbook_home {
            live.named.push(
                whitetext_core::carddav::property::addressbook_home_set_element(&[home.href(true)]),
            );
        }
        let _ = live;
    }

    /// The properties of a calendar or address book collection, and its
    /// reports.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    fn typed_properties(
        &self,
        typed: &super::collection::Collection,
        live: &mut Live,
        reports: &mut Vec<Name>,
    ) {
        use super::collection::Kind;
        let max_size = self.ext.max_object_size;
        match typed.kind {
            #[cfg(feature = "caldav")]
            Kind::Calendar => {
                use whitetext_core::caldav::{self, property as cal};
                for element in &typed.properties {
                    // Not for allprop (RFC 4791 §5.2.3, RFC 6638 §9.1).
                    if element.name == cal::SUPPORTED_CALENDAR_COMPONENT_SET
                        || schedule_transp(&element.name)
                    {
                        live.named.push(element.clone());
                    } else {
                        live.all.push(element.clone());
                    }
                }
                live.named
                    .push(caldav::SupportedCalendarData::default().to_element());
                live.named
                    .push(caldav::SupportedCollationSet::default().to_element());
                live.named.push(cal::positive_integer_element(
                    cal::MAX_RESOURCE_SIZE,
                    max_size,
                ));
                reports.extend(typed.kind.reports());
            }
            #[cfg(feature = "carddav")]
            Kind::AddressBook => {
                use whitetext_core::carddav::{self, property as card};
                live.all.extend(typed.properties.iter().cloned());
                live.named
                    .push(super::objects::supported_address_data().to_element());
                live.named
                    .push(carddav::SupportedCollationSet::default().to_element());
                live.named.push(card::positive_integer_element(
                    card::MAX_RESOURCE_SIZE,
                    max_size,
                ));
                reports.extend(typed.kind.reports());
            }
        }
    }

    /// Whether the extensions make `name` a protected live property,
    /// which `PROPPATCH` cannot set.
    pub(super) fn extension_protects(&self, name: &Name) -> bool {
        if self.ext.principal.is_some()
            && (*name == CURRENT_USER_PRINCIPAL || *name == PRINCIPAL_URL)
        {
            return true;
        }
        if *name == SUPPORTED_REPORT_SET {
            return true;
        }
        #[cfg(feature = "webdav-quota")]
        if super::quota::is_quota_property(name) {
            return true;
        }
        #[cfg(feature = "webdav-add-member")]
        if super::add_member::is_add_member_property(name) {
            return true;
        }
        #[cfg(feature = "webdav-search")]
        if *name == whitetext_core::webdav_search::SUPPORTED_QUERY_GRAMMAR_SET {
            return true;
        }
        if self.synchronizes() && *name == SYNC_TOKEN {
            return true;
        }
        #[cfg(feature = "caldav-scheduling")]
        if self.scheduling_protects(name) {
            return true;
        }
        #[cfg(feature = "caldav")]
        if self.calendars() {
            use whitetext_core::caldav::property as cal;
            if [
                cal::SUPPORTED_CALENDAR_COMPONENT_SET,
                cal::SUPPORTED_CALENDAR_DATA,
                cal::MAX_RESOURCE_SIZE,
                cal::MIN_DATE_TIME,
                cal::MAX_DATE_TIME,
                cal::MAX_INSTANCES,
                cal::MAX_ATTENDEES_PER_INSTANCE,
                cal::CALENDAR_HOME_SET,
                cal::SUPPORTED_COLLATION_SET,
                cal::CALENDAR_DATA,
            ]
            .contains(name)
            {
                return true;
            }
        }
        #[cfg(feature = "carddav")]
        if self.address_books() {
            use whitetext_core::carddav::property as card;
            if [
                card::SUPPORTED_ADDRESS_DATA,
                card::MAX_RESOURCE_SIZE,
                card::ADDRESSBOOK_HOME_SET,
                card::SUPPORTED_COLLATION_SET,
                card::ADDRESS_DATA,
            ]
            .contains(name)
            {
                return true;
            }
        }
        false
    }
}

/// Whether `name` is `CALDAV:schedule-calendar-transp` (RFC 6638 §9.1),
/// which `DAV:allprop` leaves out.
#[cfg(feature = "caldav")]
fn schedule_transp(name: &Name) -> bool {
    #[cfg(feature = "caldav-scheduling")]
    return *name == whitetext_core::caldav_scheduling::property::SCHEDULE_CALENDAR_TRANSP;
    #[cfg(not(feature = "caldav-scheduling"))]
    {
        let _ = name;
        false
    }
}

/// A `DAV:href` element.
pub(super) fn href_element(href: &str) -> Element {
    Element::new(Name::dav("href")).with_text(href)
}
