//! The live properties of the extensions: those of calendar and address
//! book collections, `DAV:supported-report-set` (RFC 3253 §3.1.5),
//! `DAV:sync-token` (RFC 6578 §4) and those of the principal (RFC 5397,
//! RFC 3744, RFC 4791 §6.2.1, RFC 6352 §7.1.1).

use whitetext_core::webdav::xml::{Element, Name, Node};
use whitetext_core::webdav::{PropFind, property};

use super::path::DavPath;
use super::{Body, Inner};
use crate::Response;

/// `DAV:current-user-principal` (RFC 5397 §3).
const CURRENT_USER_PRINCIPAL: Name = Name::dav("current-user-principal");
/// `DAV:principal-URL` (RFC 3744 §4.2).
const PRINCIPAL_URL: Name = Name::dav("principal-URL");
/// `DAV:supported-report-set` (RFC 3253 §3.1.5).
const SUPPORTED_REPORT_SET: Name = Name::dav("supported-report-set");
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
    /// For a scheduling Inbox, its default calendar (RFC 6638 §9.2),
    /// when the request asks for it.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) default_calendar: Option<Option<DavPath>>,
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
        let mut reports = Vec::new();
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
        if collection && self.synchronizes() {
            reports.push(Name::dav("sync-collection"));
            // Only when asked for: finding it takes a lookup in the log.
            if wants(request, &SYNC_TOKEN)
                && let Some(token) = self.sync_token(path)
            {
                live.named.push(Element::new(SYNC_TOKEN).with_text(token));
            }
        }
        if !reports.is_empty() {
            let mut set = Element::new(SUPPORTED_REPORT_SET);
            for report in reports {
                let report = Element::new(Name::dav("supported-report"))
                    .with_child(Element::new(Name::dav("report")).with_child(Element::new(report)));
                set.children.push(Node::Element(report));
            }
            live.named.push(set);
        }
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
        if self.reports() && *name == SUPPORTED_REPORT_SET {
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
