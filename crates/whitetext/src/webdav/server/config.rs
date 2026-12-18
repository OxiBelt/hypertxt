//! The WebDAV extensions a [`FileSystem`] serves, turned on by its
//! builder methods, and their limits.

#[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
use std::sync::Mutex;

#[cfg(feature = "webdav-sync")]
use super::tokens::SyncState;

use super::path::DavPath;
use super::{ALLOW, FileSystem, Inner};
use crate::HeaderValue;

/// The extensions of a server and their state.
#[derive(Debug)]
pub(super) struct Extensions {
    /// The principal every request acts as (RFC 5397).
    pub(super) principal: Option<DavPath>,
    /// Whether calendar collections are served (RFC 4791).
    #[cfg(feature = "caldav")]
    pub(super) caldav: bool,
    /// The `CALDAV:calendar-home-set` of the principal.
    #[cfg(feature = "caldav")]
    pub(super) calendar_home: Option<DavPath>,
    /// Whether address book collections are served (RFC 6352).
    #[cfg(feature = "carddav")]
    pub(super) carddav: bool,
    /// The `CARDDAV:addressbook-home-set` of the principal.
    #[cfg(feature = "carddav")]
    pub(super) addressbook_home: Option<DavPath>,
    /// The changes of the tree, when collections synchronize (RFC 6578).
    #[cfg(feature = "webdav-sync")]
    pub(super) sync: Option<Mutex<SyncState>>,
    /// The most changes the sync log keeps.
    #[cfg(feature = "webdav-sync")]
    pub(super) max_sync_changes: usize,
    /// The largest calendar or address object resource.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) max_object_size: u64,
    /// The most resources a report answers for.
    #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
    pub(super) max_report_results: usize,
    /// The most bytes of data a report answers with, roughly.
    #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
    pub(super) max_report_bytes: usize,
    /// The most bytes of stored objects a report reads.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) max_report_input: u64,
    /// The `UID`s of the objects of each typed collection.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) uids: Mutex<super::uid::UidIndex>,
    /// The hold on the writes that depend on the types of collections
    /// (see `Inner::hold_writes`), so that two writes do not both take a
    /// `UID` and no write goes by a type that changed meanwhile.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) object_writes: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// The calendar users that schedule (RFC 6638) and its limits.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) scheduling: super::scheduling::Scheduling,
}

impl Extensions {
    pub(super) fn new() -> Self {
        Self {
            principal: None,
            #[cfg(feature = "caldav")]
            caldav: false,
            #[cfg(feature = "caldav")]
            calendar_home: None,
            #[cfg(feature = "carddav")]
            carddav: false,
            #[cfg(feature = "carddav")]
            addressbook_home: None,
            #[cfg(feature = "webdav-sync")]
            sync: None,
            #[cfg(feature = "webdav-sync")]
            max_sync_changes: 100_000,
            #[cfg(any(feature = "caldav", feature = "carddav"))]
            max_object_size: 1024 * 1024,
            #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
            max_report_results: 10_000,
            #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
            max_report_bytes: 32 * 1024 * 1024,
            #[cfg(any(feature = "caldav", feature = "carddav"))]
            max_report_input: 64 * 1024 * 1024,
            #[cfg(any(feature = "caldav", feature = "carddav"))]
            uids: Mutex::new(super::uid::UidIndex::new(16 * 1024 * 1024)),
            #[cfg(any(feature = "caldav", feature = "carddav"))]
            object_writes: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(feature = "caldav-scheduling")]
            scheduling: super::scheduling::Scheduling::new(),
        }
    }
}

/// The path of a builder argument; `None`, which leaves the setting
/// off, for one that is not an absolute path of valid names.
pub(super) fn configured(path: &str) -> Option<DavPath> {
    let parsed = DavPath::parse(path);
    debug_assert!(parsed.is_some(), "invalid path {path:?}");
    parsed
}

impl FileSystem {
    /// Serves one principal (RFC 3744 §2) at `path`, a collection of the
    /// tree, which every request acts as, since the server does not
    /// authenticate: every resource has it as its
    /// `DAV:current-user-principal` (RFC 5397), and the principal has
    /// its `DAV:principal-URL` and the homes of
    /// [`with_calendar_home`](Self::with_calendar_home) and
    /// [`with_addressbook_home`](Self::with_addressbook_home), from which
    /// CalDAV and CardDAV clients find their collections. The server does
    /// not create the collections: the application makes them, as
    /// directories of the tree, before clients come.
    ///
    /// A server of several users authenticates requests in a wrapping
    /// service and passes each user's to a `FileSystem` of their own, or
    /// to one whose tree holds a principal and homes per user, whose
    /// properties it then cannot report.
    ///
    /// `path` is an absolute path such as `/principals/user/`; one with
    /// names the server refuses leaves the setting off.
    pub fn with_principal(mut self, path: &str) -> Self {
        self.inner_mut().ext.principal = configured(path);
        self
    }

    /// Serves calendar collections (RFC 4791, feature `caldav`): the
    /// `calendar-access` compliance class, `MKCALENDAR`, extended
    /// `MKCOL` (RFC 5689) and the calendar reports.
    ///
    /// A `PUT`, `COPY` or `MOVE` of a calendar object resource into a
    /// calendar collection is checked first (§5.3.2.1): its media type
    /// (`text/calendar`, iCalendar 2.0), its data and the rules of
    /// `whitetext_core::caldav::validate_object`, the components the
    /// collection supports, its size
    /// ([`with_max_object_size`](Self::with_max_object_size)) and that
    /// no other object of the collection has its `UID` (a `UID` of more
    /// than 4 KiB is refused with `CALDAV:valid-calendar-object-resource`);
    /// the objects are stored as they were sent, so their entity tags are
    /// strong (within the resolution of file times, see
    /// [`FileSystem`]), and writes to them honour `If-Match` and
    /// `If-None-Match`. A calendar collection holds no calendar or address
    /// book collection at any depth, and nothing but its objects is
    /// copied or moved into it.
    ///
    /// The reports are answered by calendars and their objects, which
    /// advertise them in `DAV:supported-report-set` (RFC 4791 §7); a
    /// `calendar-multiget` answers each resource once however often it is
    /// named, and refuses with 403 (Forbidden) those that are not below
    /// its request URI (§7.9). The objects a report reads count against
    /// [`with_max_report_input`](Self::with_max_report_input).
    #[cfg(feature = "caldav")]
    pub fn with_caldav(mut self) -> Self {
        self.inner_mut().ext.caldav = true;
        self
    }

    /// Sets the collection that holds the principal's calendars, its
    /// `CALDAV:calendar-home-set` (RFC 4791 §6.2.1), such as
    /// `/calendars/user/`; see
    /// [`with_principal`](Self::with_principal).
    #[cfg(feature = "caldav")]
    pub fn with_calendar_home(mut self, path: &str) -> Self {
        let ext = &mut self.inner_mut().ext;
        ext.calendar_home = configured(path);
        #[cfg(feature = "caldav-scheduling")]
        ext.scheduling
            .set_principal_home(ext.calendar_home.as_ref());
        self
    }

    /// Serves address book collections (RFC 6352, feature `carddav`):
    /// the `addressbook` compliance class, extended `MKCOL` (RFC 5689),
    /// which makes them, and the address book reports.
    ///
    /// A `PUT`, `COPY` or `MOVE` of an address object resource into an
    /// address book collection is checked as
    /// `whitetext_core::carddav::validate_object` says (§6.3.2.1), with
    /// the size of
    /// [`with_max_object_size`](Self::with_max_object_size), and so that
    /// no other object of the collection has its `UID` (of at most 4 KiB,
    /// else `CARDDAV:valid-address-data`); the reports behave as
    /// [`with_caldav`](Self::with_caldav) says of calendars.
    #[cfg(feature = "carddav")]
    pub fn with_carddav(mut self) -> Self {
        self.inner_mut().ext.carddav = true;
        self
    }

    /// Sets the collection that holds the principal's address books,
    /// its `CARDDAV:addressbook-home-set` (RFC 6352 §7.1.1), such as
    /// `/addressbooks/user/`; see
    /// [`with_principal`](Self::with_principal).
    #[cfg(feature = "carddav")]
    pub fn with_addressbook_home(mut self, path: &str) -> Self {
        self.inner_mut().ext.addressbook_home = configured(path);
        self
    }

    /// Serves collection synchronization (RFC 6578, feature
    /// `webdav-sync`) on every collection: the `DAV:sync-collection`
    /// report and the `DAV:sync-token` property, which is also a state
    /// token for the `If` field (§5).
    ///
    /// The server records the members that its own methods map, change
    /// and unmap in a log kept in memory, of at most
    /// [`with_max_sync_changes`](Self::with_max_sync_changes) paths;
    /// changes made to the tree by other means are not seen.
    /// `DAV:sync-token` is returned only when a request names it. Tokens
    /// are URIs of the form `http://whitetext.invalid/sync/<run>/<revision>`
    /// with a random `<run>`, so those of an earlier run, and those older
    /// than the log, are refused with `DAV:valid-sync-token` and the
    /// client synchronizes again from scratch, as RFC 6578 §3.2 allows.
    #[cfg(feature = "webdav-sync")]
    pub fn with_sync(mut self) -> Self {
        let inner = self.inner_mut();
        let log = SyncState::new(super::sync::token_base(), inner.ext.max_sync_changes);
        inner.ext.sync = Some(Mutex::new(log));
        self
    }

    /// Sets how many changed paths the sync log keeps, 100 000 by
    /// default; tokens older than its oldest change are refused.
    #[cfg(feature = "webdav-sync")]
    pub fn with_max_sync_changes(mut self, max: usize) -> Self {
        let inner = self.inner_mut();
        inner.ext.max_sync_changes = max.max(1);
        if inner.ext.sync.is_some() {
            let log = SyncState::new(super::sync::token_base(), inner.ext.max_sync_changes);
            inner.ext.sync = Some(Mutex::new(log));
        }
        self
    }

    /// Sets the largest calendar or address object resource, 1 MiB by
    /// default: its `max-resource-size` property (RFC 4791 §5.2.5, RFC
    /// 6352 §6.2.3), past which a write is refused with that
    /// precondition. Reports read no larger object.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub fn with_max_object_size(mut self, max: u64) -> Self {
        self.inner_mut().ext.max_object_size = max.max(1);
        self
    }

    /// Sets how many resources a report answers for, 10 000 by default;
    /// past them a query, or a synchronization from a token, is truncated
    /// with a 507 (Insufficient Storage) response for the request URI and
    /// the `DAV:number-of-matches-within-limits` condition (RFC 4791 §7.8,
    /// RFC 6352 §8.6.2, RFC 6578 §3.6; the client continues from the
    /// token returned), and a multiget or synchronization from scratch
    /// that needs more fails with 507 and that condition.
    #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
    pub fn with_max_report_results(mut self, max: usize) -> Self {
        self.inner_mut().ext.max_report_results = max.max(1);
        self
    }

    /// Sets about how many bytes a report answers with, 32 MiB by
    /// default: the calendar and address data of queries and multigets,
    /// the properties of the members a synchronization reports; past them
    /// it is truncated or fails as for
    /// [`with_max_report_results`](Self::with_max_report_results).
    #[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
    pub fn with_max_report_bytes(mut self, max: usize) -> Self {
        self.inner_mut().ext.max_report_bytes = max.max(1);
        self
    }

    /// Sets how many bytes of stored objects a calendar or address book
    /// report may read and parse, 64 MiB by default, which bounds the
    /// work of one report however many objects it names. A query that
    /// reaches it is truncated as for
    /// [`with_max_report_results`](Self::with_max_report_results); a
    /// multiget or `free-busy-query` fails with 507 (Insufficient
    /// Storage) and `DAV:number-of-matches-within-limits`.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub fn with_max_report_input(mut self, max: u64) -> Self {
        self.inner_mut().ext.max_report_input = max.max(1);
        self
    }

    /// Sets how many bytes the index of the `UID`s of the objects of
    /// calendar and address book collections may take, 16 MiB by
    /// default. The index is built as writes need it, by reading every
    /// object of the collection (before the write holds other writes up),
    /// and built again when it was dropped to make room for others, the
    /// least recently used first; a collection whose index does not fit
    /// gets 507 (Insufficient Storage) for writes.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub fn with_max_uid_index(mut self, max: usize) -> Self {
        self.inner_mut().ext.uids = Mutex::new(super::uid::UidIndex::new(max));
        self
    }
}

/// A hold on the writes, from [`Inner::hold_writes`]; `None` when the
/// server serves no typed collections and holds nothing. It is owned,
/// so that a task that must finish the write may keep it.
pub(super) type Writing = Option<tokio::sync::OwnedMutexGuard<()>>;

impl Inner {
    /// The hold on the writes that depend on the types of collections
    /// or on locks, when typed collections are served. `LOCK`, `MKCOL`,
    /// `MKCALENDAR`, `COPY`, `MOVE`, the `DELETE` of a collection (and,
    /// with scheduling, of a file in a calendar home) and the
    /// `PROPPATCH` of a collection take it before they look at the tree, the
    /// `If` field and the locks, and keep it until they are done; a
    /// `PUT` takes it to rename its file into place, after the body is
    /// written, and checks again what it depends on. So the type of a
    /// collection cannot change between a check and the write (no
    /// unchecked file goes into a calendar or address book, no typed
    /// collection goes below another, no two objects of one take a
    /// `UID`), and no lock is granted between the lock check of a write
    /// and the write. Bodies are read before it is taken. It is not
    /// reentrant: a caller holds it at most once. The guard is owned, so
    /// that the task that finishes a scheduling write keeps it.
    pub(super) async fn hold_writes(&self) -> Writing {
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if self.calendars() || self.address_books() {
            return Some(self.ext.object_writes.clone().lock_owned().await);
        }
        None
    }

    /// Whether calendar collections are served.
    pub(super) fn calendars(&self) -> bool {
        #[cfg(feature = "caldav")]
        return self.ext.caldav;
        #[cfg(not(feature = "caldav"))]
        false
    }

    /// Whether address book collections are served.
    pub(super) fn address_books(&self) -> bool {
        #[cfg(feature = "carddav")]
        return self.ext.carddav;
        #[cfg(not(feature = "carddav"))]
        false
    }

    /// Whether calendar users schedule (RFC 6638): calendars are served
    /// and at least one calendar user is configured.
    pub(super) fn schedules(&self) -> bool {
        #[cfg(feature = "caldav-scheduling")]
        return self.calendars() && self.ext.scheduling.any();
        #[cfg(not(feature = "caldav-scheduling"))]
        false
    }

    /// Whether calendar users schedule and `path` is in a calendar home
    /// or holds one, so that its removal or transfer may schedule.
    pub(super) fn near_home(&self, path: &DavPath) -> bool {
        #[cfg(feature = "caldav-scheduling")]
        return self.schedules() && self.ext.scheduling.near_home(path);
        #[cfg(not(feature = "caldav-scheduling"))]
        {
            let _ = path;
            false
        }
    }

    /// Whether collections synchronize.
    pub(super) fn synchronizes(&self) -> bool {
        #[cfg(feature = "webdav-sync")]
        return self.ext.sync.is_some();
        #[cfg(not(feature = "webdav-sync"))]
        false
    }

    /// The `DAV` field of `OPTIONS` (RFC 4918 §10.1, RFC 4791 §5.1, RFC
    /// 6352 §6.1, RFC 5689 §3).
    pub(super) fn compliance(&self) -> HeaderValue {
        let mut value = String::from("1, 2");
        if self.calendars() {
            value.push_str(", calendar-access");
        }
        if self.address_books() {
            value.push_str(", addressbook");
        }
        if cfg!(feature = "webdav-mkcol") || self.calendars() || self.address_books() {
            value.push_str(", extended-mkcol");
        }
        if self.schedules() {
            value.push_str(", calendar-auto-schedule");
        }
        HeaderValue::from_vec(value.into_bytes()).unwrap_or(HeaderValue::from_static("1, 2"))
    }

    /// The `Allow` field: the methods the server answers.
    pub(super) fn allow(&self) -> HeaderValue {
        let mut value = String::from(ALLOW);
        if self.calendars() {
            value.push_str(", MKCALENDAR");
        }
        if cfg!(feature = "webdav-add-member") || self.schedules() {
            value.push_str(", POST");
        }
        if cfg!(feature = "webdav-search") {
            value.push_str(", SEARCH");
        }
        HeaderValue::from_vec(value.into_bytes()).unwrap_or(HeaderValue::from_static(ALLOW))
    }

    /// The `Allow` field of a 405 (Method Not Allowed) answer to
    /// `refused`: the methods the server answers, but that one.
    pub(super) fn allow_except(&self, refused: &crate::Method) -> HeaderValue {
        let all = self.allow();
        let Ok(all) = all.to_str() else {
            return all;
        };
        let value = all
            .split(", ")
            .filter(|method| *method != refused.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        HeaderValue::from_vec(value.into_bytes()).unwrap_or(HeaderValue::from_static(ALLOW))
    }

    /// The current sync token of the collection `path`, when collections
    /// synchronize.
    pub(super) fn sync_token(&self, path: &DavPath) -> Option<String> {
        #[cfg(feature = "webdav-sync")]
        return self.sync_log().map(|log| log.token(&path.href(false)));
        #[cfg(not(feature = "webdav-sync"))]
        {
            let _ = path;
            None
        }
    }

    /// Records that `path` was mapped or changed, for synchronization.
    pub(super) fn record_changed(&self, path: &DavPath) {
        #[cfg(feature = "webdav-sync")]
        if let Some(mut log) = self.sync_log() {
            log.changed(&path.href(false));
        }
        #[cfg(not(feature = "webdav-sync"))]
        let _ = path;
    }

    /// Records that `path`, a collection or not, was unmapped.
    pub(super) fn record_removed(&self, path: &DavPath, collection: bool) {
        #[cfg(feature = "webdav-sync")]
        if let Some(mut log) = self.sync_log() {
            if collection {
                log.collection_removed(&path.href(false));
            } else {
                log.removed(&path.href(false));
            }
        }
        #[cfg(not(feature = "webdav-sync"))]
        let _ = (path, collection);
    }
}
