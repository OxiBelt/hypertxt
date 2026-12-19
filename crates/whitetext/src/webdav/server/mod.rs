//! A WebDAV server of a directory tree, with the extensions it serves
//! when they are enabled: collection synchronization (RFC 6578), CalDAV
//! (RFC 4791) with its scheduling (RFC 6638) and CardDAV (RFC 6352).

#[cfg(feature = "webdav-add-member")]
mod add_member;
#[cfg(feature = "caldav")]
mod calendar;
#[cfg(feature = "carddav")]
mod card;
#[cfg(any(feature = "caldav", feature = "carddav"))]
mod collection;
mod config;
#[cfg(any(feature = "caldav", feature = "carddav"))]
mod create;
mod dead;
mod files;
#[cfg(feature = "caldav-scheduling")]
mod implicit;
mod live;
mod locks;
#[cfg(feature = "webdav-mkcol")]
mod mkcol;
#[cfg(any(feature = "caldav", feature = "carddav"))]
mod objects;
#[cfg(feature = "caldav-scheduling")]
mod outbox;
mod path;
#[cfg(feature = "caldav-scheduling")]
mod plan;
mod prefer;
mod props;
#[cfg(feature = "webdav-quota")]
mod quota;
mod report;
#[cfg(feature = "caldav-scheduling")]
mod scheduling;
#[cfg(feature = "webdav-search")]
mod search;
#[cfg(feature = "webdav-sync")]
mod sync;
#[cfg(feature = "webdav-sync")]
mod tokens;
mod transfer;
#[cfg(any(feature = "caldav", feature = "carddav"))]
mod uid;

use std::fs::Metadata;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, UNIX_EPOCH};

use whitetext_core::webdav::xml::{Element, Limits};
use whitetext_core::webdav::{Condition, IfHeader, IfResolver, LockTable, SimpleRef};

use crate::server::Service;
use crate::{Body, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode};

use config::{Extensions, Writing};
use dead::DeadProperties;
use path::DavPath;

/// The media type of WebDAV response bodies (RFC 4918 §8.2).
const XML: HeaderValue = HeaderValue::from_static("application/xml; charset=\"utf-8\"");

/// Fields of RFC 9110 the core crate has no constants for.
const ALLOW_FIELD: HeaderName = HeaderName::from_static("allow");
const ETAG_FIELD: HeaderName = HeaderName::from_static("etag");
const LAST_MODIFIED: HeaderName = HeaderName::from_static("last-modified");
const CONTENT_RANGE: HeaderName = HeaderName::from_static("content-range");

/// The methods the server answers without extensions, for `Allow`.
const ALLOW: &str = "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, \
                     UNLOCK, REPORT";

/// A WebDAV server of a directory tree (RFC 4918 classes 1 and 2): a
/// [`Service`] that maps request paths to files under a root directory.
///
/// Paths are percent-decoded once into names that must be valid file
/// names on every platform; `.` and `..` segments, separators, control
/// characters, symbolic links below the root and, on Windows, its device
/// names and names shaped like its short (8.3) names are refused, so a
/// request never reaches outside the root.
/// Listings and copies leave out files the server does not serve (links,
/// names it refuses); they go with their collection when it is deleted,
/// and a `MOVE` across file systems that would leave them behind is
/// refused. Dead properties are kept in memory, within a size limit, and
/// are lost when the server stops. Entity tags come from the file length
/// and modification time, so they tell writes apart only as finely as the
/// file system keeps times: two writes of the same length within one
/// tick of a coarse clock (a second, or two on FAT) share a tag.
///
/// Write locks (`LOCK`, `UNLOCK`, exclusive and shared, depth 0 and
/// infinity) are kept in memory and lost when the server stops; a
/// changing method needs the token of each lock on the resources it
/// changes, in its `If` field, or gets 423 (Locked). Lock tokens are
/// `urn:uuid:` URIs, unique but not secret: `DAV:lockdiscovery` shows
/// them to every client (RFC 4918 §6.5). Locks protect request paths: on
/// a file system that ignores case, another spelling of a locked path is
/// not locked (nor, with scheduling, scheduled: see below). The server
/// checks locks before a write and, for `PUT`, again before the new
/// content replaces the old. Without calendars or address books it
/// does not hold them during the file operation: a `LOCK` that arrives
/// meanwhile is granted on what the write leaves.
/// With them, `LOCK` and the writes that hold the others up (below)
/// check and grant locks in turn, so a lock granted while such a write
/// waits holds for it; a `LOCK` refresh then waits, as other writes do,
/// for a `COPY`, `MOVE` or `DELETE` in progress. As clients expect, an
/// `If` state token of an unmapped path inside a depth infinity lock
/// matches that lock, though RFC 4918 §10.4.4 gives unmapped paths no
/// state.
///
/// The server does not authenticate: an application that needs it wraps
/// the service and checks requests before passing them on. Without
/// principals, any client that submits a lock's token may use, refresh
/// or remove the lock.
///
/// A `PUT` writes the new content to a file of a hidden staging
/// directory at the root (`.~whitetext-staging`, which requests cannot
/// reach) and renames it into place, so that a failed or interrupted
/// transfer leaves the old content, and a `MOVE` or `DELETE` of the
/// collection meanwhile leaves no file behind. Where the target is on
/// another file system than the root, or the staging directory cannot
/// be made (a read-only root), the file is written next to it instead.
/// Files a stopped server left in the staging
/// directory are removed after a day by the next one.
///
/// The server checks for symbolic links before it opens, renames or
/// removes a file, by path; a local user who can write in the tree could
/// swap a directory for a link in between. Serve a tree that only the
/// server and trusted users can change. Another mount of one of the
/// tree's own directories inside it (a bind mount) is another name the
/// server recognizes only along a request's paths: `COPY` or `MOVE` onto
/// a destination that holds such a mount of the source can delete part
/// of the source, so do not serve a tree with such mounts.
///
/// A `MOVE` across file systems that fails for some members answers 207
/// and leaves the source and a partial copy, which replaced the
/// destination (RFC 4918 §9.9.4).
///
/// `REPORT` answers the expand-property report (RFC 3253 §3.8) at depth 0
/// or 1, and every resource lists it in `DAV:supported-report-set`. The
/// `DAV:href`s in property values that the report expands are resolved
/// against the request URI; those of other servers, and paths the server
/// refuses, are reported as not found, and an expansion that would read
/// more than 100 000 properties, or copy more than 16 MiB of property
/// values, in all gets 507 (Insufficient Storage).
///
/// With the `webdav-prefer` feature the server applies the preferences of
/// RFC 8144: `return=minimal` leaves the 404 propstats out of `PROPFIND`
/// and expand-property `REPORT` answers and answers a `PROPPATCH` that
/// fully succeeded with 204 (No Content), `depth-noroot` leaves the
/// request's collection out of those `Depth: 1` answers, and
/// `return=representation` answers a `PUT` of a file outside calendars
/// and address books with the stored file; `Preference-Applied` names
/// what it applied.
///
/// With the `webdav-mkcol` feature `MKCOL` takes a `DAV:mkcol` body (RFC
/// 5689) and sets its dead properties on the new collection, all or none;
/// without calendars or address books served it creates plain
/// collections only, so another resource type is refused with 403
/// (Forbidden) and `DAV:valid-resourcetype`.
///
/// # Extensions
///
/// Builder methods turn on WebDAV extensions, each with its feature;
/// without them the server is the plain WebDAV server above:
///
/// - [`with_sync`](Self::with_sync) (`webdav-sync`): the
///   `DAV:sync-collection` report (RFC 6578) and `DAV:sync-token` on
///   every collection, from a log of the changes the server makes, kept
///   in memory: tokens of an earlier run are refused with
///   `DAV:valid-sync-token` and the client synchronizes from scratch.
/// - [`with_caldav`](Self::with_caldav) (`caldav`): calendar collections
///   (RFC 4791) made with `MKCALENDAR` or an extended `MKCOL` (RFC 5689),
///   calendar object resources checked before they are stored, and the
///   `calendar-query`, `calendar-multiget` and `free-busy-query` reports.
/// - [`with_carddav`](Self::with_carddav) (`carddav`): address book
///   collections (RFC 6352) made with an extended `MKCOL`, address object
///   resources checked before they are stored, and the
///   `addressbook-query` and `addressbook-multiget` reports.
/// - [`with_principal`](Self::with_principal): one principal (RFC 5397,
///   RFC 3744) that every request acts as, with its calendar and address
///   book homes.
/// - `with_scheduling` (`caldav-scheduling`): CalDAV scheduling (RFC
///   6638) between the calendar users of the server; see
///   [Scheduling](#scheduling).
///
/// The type of a calendar or address book collection and the properties
/// it was made with (`DAV:displayname`, its description, the
/// `CALDAV:calendar-timezone` and `CALDAV:supported-calendar-component-set`)
/// are kept on disk, in a hidden file of the collection (named like the
/// temporary files, so requests cannot reach it), which `COPY` and
/// `MOVE` take along; other dead properties stay in memory. A collection
/// made by other means than the server is a plain collection. A typed
/// collection is made under a temporary name, with that file, and renamed
/// into place. Properties whose file the server could not read back
/// (more than 64 KiB in all, or past the limits of its XML parser) are
/// refused with 507 (Insufficient Storage); a listing reports a member
/// whose file cannot be read with 500 (Internal Server Error) in its own
/// response.
///
/// With calendars or address books served, the writes whose checks
/// depend on the types of collections or on locks take one lock in turn,
/// one global hold on the writes: `LOCK`, `MKCOL`, `MKCALENDAR`, `COPY`,
/// `MOVE`, the `DELETE` and `PROPPATCH` of a collection take it before
/// they check the tree, the `If` field and the locks, and keep it until
/// they are done; `PUT` takes it to rename the file into place, after
/// the body is written and synced, and checks again what it depends on.
/// So no unchecked file lands in a calendar or address book that a
/// `MOVE` put in place meanwhile, no two objects of one take the same
/// `UID`, and no lock is granted between the lock check of such a write
/// and the write. Reads (`GET`, `PROPFIND`, `REPORT`) and the `DELETE`
/// or `PROPPATCH` of a file do not take it, but for the `DELETE` of a
/// file in a calendar home with scheduling (below). The cost is that a long
/// copy, move across file systems or removal of a tree holds up every
/// other write and `LOCK` for its whole duration; serve large trees, or
/// many users, from servers of their own.
///
/// # Scheduling
///
/// With `caldav-scheduling`, `with_scheduling` names the calendar user
/// addresses of the principal and `with_calendar_user` adds other
/// calendar users, each a calendar home and its addresses; the server
/// then has the `calendar-auto-schedule` compliance class and answers
/// `POST`. A calendar user's calendars are the calendar collections
/// that are members of its home, its scheduling Inbox and Outbox
/// (`CALDAV:schedule-inbox`, `CALDAV:schedule-outbox`) the members
/// `inbox/` and `outbox/` of the home, which the application makes as
/// plain collections, as it makes the homes. The principal has
/// `CALDAV:calendar-user-address-set`, `CALDAV:schedule-inbox-URL` and
/// `CALDAV:schedule-outbox-URL`; the other users have no principal
/// resource. An Inbox has an empty `CALDAV:schedule-default-calendar-URL`,
/// which cannot be set: there is no default calendar (RFC 6638 §9.2),
/// so every calendar may be removed (§4.3), and new copies go to the
/// first calendar of the home by name that holds their components.
/// Calendars keep `CALDAV:schedule-calendar-transp`,
/// which leaves their objects out of busy time when transparent. Inboxes
/// and Outboxes hold no client writes, nor a file that a `LOCK` would
/// make in or at the place of one (403, Forbidden): their owner reads
/// and deletes the messages of an Inbox. Access control is not
/// served: no `DAV:acl`, privileges or `DAV:current-user-privilege-set`,
/// and the scheduling privileges (RFC 6638 §6) are granted to all; an
/// Inbox and Outbox answer no report but expand-property.
///
/// Implicit scheduling (RFC 6638 §3.2) runs on the `PUT`, `DELETE`,
/// `COPY` and `MOVE` of the objects of the calendars of a calendar user,
/// its owner, as `whitetext_core::caldav_scheduling::Scheduler` has it:
/// an organizer's change sends `REQUEST`s and `CANCEL`s to the
/// attendees, an attendee's a `REPLY` to the organizer, removals decline
/// (unless `Schedule-Reply: F`); `SCHEDULE-AGENT=CLIENT` or `NONE`
/// leaves a recipient to the client, `SCHEDULE-STATUS` tells each
/// recipient's delivery, and the preconditions of RFC 6638 §3.2.4 are
/// checked (`CALDAV:unique-scheduling-object-resource` across the
/// owner's calendars). Messages go only to the calendar users of the
/// server: there is no iMIP, other addresses get 3.7. Each message is
/// kept in the recipient's Inbox and processed into the recipient's copy
/// of the object (a new one in the first calendar that holds it); a
/// `REPLY` updates the organizer's copy and is forwarded to the other
/// attendees. `ADD`, `REFRESH`, `COUNTER` and `DECLINECOUNTER` are not
/// served. The `DELETE`
/// of a calendar, or of a collection that is or holds calendar homes,
/// removes each scheduling object of their calendars so, as the removal
/// of the others left it (one that it removed sends nothing); a `COPY` or
/// `MOVE` of an object into a calendar of a user from elsewhere stores
/// as a `PUT`, a `MOVE` out of one removes as a `DELETE`, and between
/// calendars only the schedule tag changes. A `COPY` or `MOVE` of a
/// collection into, over or out of a calendar home, or of a resource
/// over a collection there, is refused (403): its objects would not be
/// scheduled, and could repeat a `UID` or carry a schedule tag of a
/// client; so is the renaming of a calendar by a `MOVE` inside its
/// home. Deliveries take the hold on the writes (as does the `DELETE`
/// of any resource in a calendar home) and are planned in memory before
/// anything is written, so a failure leaves nothing done; then the
/// resource of the request and the deliveries are written by a task of
/// their own, which ends even if the request is dropped, and whatever
/// the locks on the recipients' resources. A write that fails there (a
/// full disk, a calendar removed meanwhile by other means than the
/// server) leaves the others done. A `DELETE`, `COPY` or `MOVE` that
/// fails, even partly (an error, or 207 for a transfer), applies
/// nothing of its plan: the objects it removed send no messages. The
/// task is not tracked: the end of the runtime may stop it with the
/// deliveries partly written, and a panic in it answers 500 (Internal
/// Server Error) with those written so far.
///
/// Scheduling knows a calendar user's resources by the spelling of
/// their paths, as configured: on a file system that ignores case
/// (as macOS and Windows have by default), another spelling of a home,
/// calendar, Inbox or Outbox reaches the same files without scheduling
/// or the checks that keep collections out of homes. Serve scheduling
/// from a file system that tells case apart.
///
/// A scheduling object resource keeps its schedule tag in its data, as
/// the `VCALENDAR` property `X-WHITETEXT-SCHEDULE-TAG`, which a write
/// replaces: `Schedule-Tag` answers `GET`, `HEAD`, `PUT`, `COPY` and
/// `MOVE`, `CALDAV:schedule-tag` is reported when named, and
/// `If-Schedule-Tag-Match` (RFC 6638 §3.2.10, §8.3) is evaluated for
/// `PUT`, `DELETE`, `COPY` and `MOVE` (412 for a resource that is no
/// scheduling object). A `PUT` of a scheduling object stores what the
/// scheduler made, not the body, and answers with `Schedule-Tag` and no
/// `ETag`. A `POST` of a busy time request (RFC 6638 §5) to an Outbox,
/// whose `ORGANIZER` must be its owner's, answers the busy time of each
/// recipient that is a calendar user, from the objects of its calendars
/// that are not transparent.
///
/// Scheduling is bounded: at most `with_max_attendees` attendees per
/// component and recipients per busy time request (1000 by default,
/// else `CALDAV:max-attendees-per-instance`); at most
/// `with_max_inbox_messages` messages per Inbox (1000 by default), past
/// which recipients get 5.3 and nothing, as do users without an Inbox or
/// a calendar; each message and stored object
/// within [`with_max_object_size`](Self::with_max_object_size) and each
/// request within 4 000 000 steps, 32 MiB of output and 10 000
/// deliveries, else 507 (Insufficient Storage) and nothing done; busy
/// time within the report limits. The `DELETE` of a calendar or home
/// reads all of its objects (each within the object size limit) and
/// gets 507 when its scheduling objects together are past
/// [`with_max_report_input`](Self::with_max_report_input); plain
/// objects do not count. A request looks up its recipients' copies of
/// its own objects only, by `UID`, in their calendars' `UID` indexes:
/// it gets 507 when the copies it finds, in all, are past
/// [`with_max_uid_index`](Self::with_max_uid_index), as a calendar
/// removal may when many recipients hold copies of its many events. A
/// `PROPFIND` that names `CALDAV:schedule-tag` reads its objects within
/// [`with_max_report_input`](Self::with_max_report_input).
///
/// With the `webdav-quota` feature collections report the size of the
/// tree's files in `DAV:quota-used-bytes` (RFC 4331), and a quota set
/// with [`FileSystem::with_quota`] limits it.
///
/// With the `webdav-add-member` feature a `POST` to a plain collection
/// stores a new member (RFC 5995), named after the `Slug` field when that
/// makes a usable, free name and by the server otherwise, and answers 201
/// (Created) with its `Location`; such collections report
/// `DAV:add-member`, and every resource `DAV:supported-live-property-set`.
///
/// With the `webdav-search` feature `SEARCH` evaluates `DAV:basicsearch`
/// queries (RFC 5323) over the properties `DAV:allprop` reports of the
/// resources in their scopes, reading at most 100 000 resources.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::server::Server;
/// use whitetext::webdav::FileSystem;
///
/// let server = Server::bind("127.0.0.1:8080").await?;
/// server.serve(FileSystem::new("/srv/dav")).await
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct FileSystem {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    root: PathBuf,
    limits: Limits,
    max_xml_body: usize,
    max_put: u64,
    max_members: usize,
    max_propfind_bytes: usize,
    max_lock_timeout: u32,
    dead: Mutex<DeadProperties>,
    locks: Mutex<LockTable>,
    /// The most bytes the files of the tree may hold together.
    #[cfg(feature = "webdav-quota")]
    quota: Option<u64>,
    #[cfg(feature = "webdav-quota")]
    walks: quota::Walks,
    /// How many requests that may change the tree the server answered.
    #[cfg(feature = "webdav-quota")]
    writes: AtomicU64,
    /// The start of the lock clock, which only moves forward.
    epoch: Instant,
    /// Whether old files of the staging directory were looked for.
    staging_swept: std::sync::atomic::AtomicBool,
    /// Whether the staging directory was made and checked.
    staging_ready: std::sync::atomic::AtomicBool,
    /// Whether the staging directory could not be made: files are then
    /// staged next to their targets.
    staging_unusable: std::sync::atomic::AtomicBool,
    /// The file system of the root, once known.
    #[cfg(unix)]
    root_device: std::sync::OnceLock<Option<u64>>,
    /// The extensions and their state.
    ext: Extensions,
}

impl FileSystem {
    /// A server of the tree under `root`, which must be a directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            inner: Arc::new(Inner {
                root: root.into(),
                limits: Limits::DEFAULT,
                max_xml_body: 1024 * 1024,
                max_put: 1024 * 1024 * 1024,
                max_members: 10_000,
                max_propfind_bytes: 32 * 1024 * 1024,
                max_lock_timeout: 3600,
                dead: Mutex::new(DeadProperties::new(16 * 1024 * 1024)),
                locks: Mutex::new(LockTable::new(10_000)),
                #[cfg(feature = "webdav-quota")]
                quota: None,
                #[cfg(feature = "webdav-quota")]
                walks: quota::Walks::default(),
                #[cfg(feature = "webdav-quota")]
                writes: AtomicU64::new(0),
                epoch: Instant::now(),
                staging_swept: std::sync::atomic::AtomicBool::new(false),
                staging_ready: std::sync::atomic::AtomicBool::new(false),
                staging_unusable: std::sync::atomic::AtomicBool::new(false),
                #[cfg(unix)]
                root_device: std::sync::OnceLock::new(),
                ext: Extensions::new(),
            }),
        }
    }

    fn inner_mut(&mut self) -> &mut Inner {
        Arc::get_mut(&mut self.inner).unwrap_or_else(|| unreachable!("configured before cloning"))
    }

    /// Sets the limits of the XML parser for request bodies.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.inner_mut().limits = limits;
        self
    }

    /// Sets the largest XML request body, 1 MiB by default; larger ones
    /// get 413 (Content Too Large).
    pub fn with_max_xml_body(mut self, max: usize) -> Self {
        self.inner_mut().max_xml_body = max;
        self
    }

    /// Sets the largest file a `PUT` may write, 1 GiB by default.
    pub fn with_max_put(mut self, max: u64) -> Self {
        self.inner_mut().max_put = max;
        self
    }

    /// Sets how many members a collection may have for a listing (`GET`
    /// of a collection, `PROPFIND` with depth 1), 10 000 by default; a
    /// larger collection gets 507 (Insufficient Storage), since the
    /// answer is built in memory.
    pub fn with_max_members(mut self, max: usize) -> Self {
        self.inner_mut().max_members = max;
        self
    }

    /// Sets about how many bytes of XML a `PROPFIND` answers with, 32
    /// MiB by default, counted from the properties it reports (dead
    /// ones, those kept for calendars and address books, live ones);
    /// past them it gets 507 (Insufficient Storage), since the answer is
    /// built in memory.
    pub fn with_max_propfind_bytes(mut self, max: usize) -> Self {
        self.inner_mut().max_propfind_bytes = max.max(1);
        self
    }

    /// Sets how many locks the server keeps, 10 000 by default; a `LOCK`
    /// beyond them gets 503 (Service Unavailable).
    pub fn with_max_locks(mut self, max: usize) -> Self {
        self.inner_mut().locks = Mutex::new(LockTable::new(max));
        self
    }

    /// Sets the longest lock timeout the server grants, an hour by
    /// default, in whole seconds; a client asking for more, or for an
    /// infinite one, gets this.
    pub fn with_max_lock_timeout(mut self, max: Duration) -> Self {
        self.inner_mut().max_lock_timeout = u32::try_from(max.as_secs()).unwrap_or(u32::MAX).max(1);
        self
    }

    /// Sets a quota (RFC 4331): the most bytes the files of the tree may
    /// hold together, none by default. A `PUT` or `COPY` that would go
    /// beyond it gets 507 (Insufficient Storage) with
    /// `DAV:quota-not-exceeded`, and collections report the space left in
    /// `DAV:quota-available-bytes`.
    ///
    /// The usage is the size of the files under the root, so it includes
    /// changes made outside the server. Each write counts it anew; the
    /// properties report a count up to a second old. Counts run one at a
    /// time. A tree of more than a million entries cannot be counted, and
    /// writes to it get 507. Writes that run at the same time are each
    /// checked against the usage before them, so together they can go
    /// beyond the quota by their sizes. The objects of calendars and
    /// address books count like other files; the deliveries of scheduling
    /// to other principals' inboxes are not checked against it, though
    /// their files count in the usage.
    #[cfg(feature = "webdav-quota")]
    pub fn with_quota(mut self, max: u64) -> Self {
        self.inner_mut().quota = Some(max);
        self
    }

    /// Sets how many bytes of dead properties the server keeps, as their
    /// XML text, 16 MiB by default; a `PROPPATCH` that would keep more
    /// gets 507 (Insufficient Storage).
    pub fn with_max_dead_properties(mut self, max: usize) -> Self {
        self.inner_mut().dead = Mutex::new(DeadProperties::new(max));
        self
    }
}

impl Service for FileSystem {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let inner = self.inner.clone();
        async move { inner.handle(request).await }
    }
}

/// What a request path names.
#[derive(Debug)]
enum Found {
    /// Nothing; the parent collection exists.
    Missing,
    /// Nothing, and the parent is not a collection.
    Orphan,
    /// A file.
    File(Metadata),
    /// A collection.
    Collection(Metadata),
}

impl Found {
    fn exists(&self) -> bool {
        matches!(self, Self::File(_) | Self::Collection(_))
    }

    fn metadata(&self) -> Option<&Metadata> {
        match self {
            Self::File(m) | Self::Collection(m) => Some(m),
            _ => None,
        }
    }
}

/// A request, decoded.
struct Exchange {
    method: Method,
    path: DavPath,
    head: crate::RequestHead,
    body: Body,
}

impl Exchange {
    /// The request's authority, from the target or `Host`.
    fn authority(&self) -> Option<String> {
        if let Some(authority) = &self.head.authority {
            return Some(authority.as_str().to_owned());
        }
        let host = self.head.headers.get(HeaderName::HOST)?;
        host.to_str().ok().map(str::to_owned)
    }

    /// Takes the body, which is read before the request holds the
    /// writes, leaving an empty one.
    fn take_body(&mut self) -> Body {
        std::mem::take(&mut self.body)
    }

    /// The only value of the field `name`; `Err` for more than one.
    fn single(&self, name: HeaderName) -> Result<Option<&HeaderValue>, Response<Body>> {
        let mut values = self.head.headers.get_all(name);
        let first = values.next();
        if values.next().is_some() {
            return Err(status(StatusCode::BAD_REQUEST));
        }
        Ok(first)
    }
}

impl Inner {
    async fn handle(self: Arc<Self>, request: Request<Body>) -> Response<Body> {
        let (head, body) = request.into_parts();
        let Some(path) = head
            .path
            .as_ref()
            .and_then(|path| DavPath::parse(path.as_str()))
        else {
            return status(StatusCode::BAD_REQUEST);
        };
        let exchange = Exchange {
            method: head.method.clone(),
            path,
            head,
            body,
        };
        let method = exchange.method.clone();
        #[cfg(feature = "webdav-quota")]
        let safe = method.is_safe();
        let asked = method.clone();
        let result = match method {
            m if m == Method::OPTIONS => Ok(self.options()),
            m if m == Method::GET => self.get(exchange, true).await,
            m if m == Method::HEAD => self.get(exchange, false).await,
            m if m == Method::PUT => self.put(exchange).await,
            m if m == Method::DELETE => self.delete(exchange).await,
            m if m == Method::MKCOL => self.mkcol(exchange).await,
            #[cfg(feature = "caldav")]
            m if m == Method::MKCALENDAR && self.calendars() => self.mkcalendar(exchange).await,
            m if m == Method::REPORT => self.clone().report(exchange).await,
            m if m == Method::COPY || m == Method::MOVE => self.transfer(exchange).await,
            #[cfg(feature = "webdav-add-member")]
            m if m == Method::POST => self.add_member(exchange).await,
            #[cfg(feature = "caldav-scheduling")]
            m if m == Method::POST && self.schedules() => self.post(exchange).await,
            #[cfg(feature = "webdav-search")]
            m if m == Method::SEARCH => self.clone().search(exchange).await,
            m if m == Method::PROPFIND => self.propfind(exchange).await,
            m if m == Method::PROPPATCH => self.proppatch(exchange).await,
            m if m == Method::LOCK => self.lock(exchange).await,
            m if m == Method::UNLOCK => self.unlock(exchange).await,
            _ => Err(status(StatusCode::METHOD_NOT_ALLOWED)),
        };
        #[cfg(feature = "webdav-quota")]
        if !safe {
            self.changed();
        }
        let mut response = result.unwrap_or_else(|response| response);
        // Every 405 says what the resource allows (RFC 9110 §15.5.6):
        // what the server answers, but the method it refused.
        if response.status() == StatusCode::METHOD_NOT_ALLOWED {
            response
                .headers_mut()
                .insert(ALLOW_FIELD, self.allow_except(&asked));
        }
        response
    }

    fn options(&self) -> Response<Body> {
        let mut response = status(StatusCode::OK);
        let headers = response.headers_mut();
        headers.insert(HeaderName::DAV, self.compliance());
        #[cfg(feature = "webdav-search")]
        headers.insert(
            HeaderName::DASL,
            HeaderValue::from_static("<DAV:basicsearch>"),
        );
        headers.insert(ALLOW_FIELD, self.allow());
        response
    }

    /// What `path` names. A symbolic link anywhere below the root is
    /// refused with 403 (Forbidden); the root itself may be one.
    async fn find(&self, path: &DavPath) -> Result<Found, Response<Body>> {
        let mut file = self.root.clone();
        let mut metadata = tokio::fs::metadata(&file).await.map_err(io_error)?;
        let count = path.segments().len();
        for (i, segment) in path.segments().iter().enumerate() {
            if !metadata.is_dir() {
                return Ok(Found::Orphan);
            }
            file.push(segment);
            metadata = match tokio::fs::symlink_metadata(&file).await {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(if i + 1 == count {
                        Found::Missing
                    } else {
                        Found::Orphan
                    });
                }
                Err(error) => return Err(io_error(error)),
            };
            if metadata.file_type().is_symlink() {
                return Err(status(StatusCode::FORBIDDEN));
            }
        }
        if metadata.is_dir() {
            Ok(Found::Collection(metadata))
        } else if metadata.is_file() {
            Ok(Found::File(metadata))
        } else {
            Err(status(StatusCode::FORBIDDEN))
        }
    }

    fn dead(&self) -> MutexGuard<'_, DeadProperties> {
        self.dead
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Evaluates the `If` field (RFC 4918 §10.4): 400 (Bad Request) for
    /// an invalid one, 412 (Precondition Failed) for a false one. Returns
    /// the field, whose lock tokens the request submits.
    async fn check_if(&self, exchange: &Exchange) -> Result<Option<IfHeader>, Response<Body>> {
        let Some(value) = exchange.single(HeaderName::IF)? else {
            return Ok(None);
        };
        let header =
            IfHeader::parse(value.as_bytes()).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let authority = exchange.authority();
        // The state of each resource the field names, looked up first.
        let mut state = Vec::new();
        for group in header.groups() {
            let path = match &group.resource {
                None => Some(exchange.path.clone()),
                Some(tag) => path::local(tag, authority.as_deref()),
            };
            let found = match &path {
                Some(path) => self.find(path).await.ok(),
                None => None,
            };
            let sync_token = match (&path, &found) {
                (Some(path), Some(Found::Collection(_))) => self.sync_token(path),
                _ => None,
            };
            state.push(Known {
                tag: group.resource.clone(),
                etag: found.as_ref().and_then(|f| f.metadata().map(etag)),
                sync_token,
                path: path.map(|path| path.href(false)),
            });
        }
        let now = self.now();
        let locks = self.locks();
        let mut resolver = Resolver {
            state: &state,
            locks: &locks,
            now,
        };
        match header.evaluate(&mut resolver) {
            Ok(true) => Ok(Some(header)),
            _ => Err(status(StatusCode::PRECONDITION_FAILED)),
        }
    }

    fn locks(&self) -> MutexGuard<'_, LockTable> {
        self.locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The time on the lock clock, in seconds.
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    /// Reads an XML request body, up to the limit.
    async fn xml_body(&self, body: Body) -> Result<Vec<u8>, Response<Body>> {
        body.collect_limited(self.max_xml_body)
            .await
            .map_err(|_| status(StatusCode::CONTENT_TOO_LARGE))
    }
}

/// What is known of a resource an `If` field names.
struct Known {
    tag: Option<SimpleRef>,
    etag: Option<String>,
    /// The current sync token of a collection, which is a state token
    /// too (RFC 6578 §5).
    sync_token: Option<String>,
    /// The lock path, for a resource of this server.
    path: Option<String>,
}

/// The entity tags and locks of the resources an `If` field names.
struct Resolver<'a> {
    state: &'a [Known],
    locks: &'a LockTable,
    now: u64,
}

impl Resolver<'_> {
    fn known(&self, resource: Option<&SimpleRef>) -> Option<&Known> {
        self.state
            .iter()
            .find(|known| known.tag.as_ref() == resource)
    }
}

impl IfResolver for Resolver<'_> {
    type Error = core::convert::Infallible;

    fn has_entity_tag(
        &mut self,
        resource: Option<&SimpleRef>,
        entity_tag: &[u8],
    ) -> Result<bool, Self::Error> {
        // The weak comparison: the opaque tags match (RFC 9110 §8.8.3.2).
        let opaque = |tag: &[u8]| tag.strip_prefix(b"W/").unwrap_or(tag).to_vec();
        Ok(self
            .known(resource)
            .and_then(|known| known.etag.as_ref())
            .is_some_and(|etag| opaque(etag.as_bytes()) == opaque(entity_tag)))
    }

    fn has_state_token(
        &mut self,
        resource: Option<&SimpleRef>,
        token: &str,
    ) -> Result<bool, Self::Error> {
        let Some(known) = self.known(resource) else {
            return Ok(false);
        };
        Ok(known.sync_token.as_deref() == Some(token)
            || known
                .path
                .as_deref()
                .is_some_and(|path| self.locks.has_token(path, token, self.now)))
    }
}

/// A number unique in this process, for temporary file names and lock
/// tokens.
fn unique() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The entity tag of a file or collection: its length and modification
/// time.
fn etag(metadata: &Metadata) -> String {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    format!(
        "\"{:x}-{:x}{:08x}\"",
        metadata.len(),
        modified.as_secs(),
        modified.subsec_nanos()
    )
}

/// A response with `code` and no body.
fn status(code: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(code), Body::empty())
}

/// A response with `code` and an XML body.
fn xml(code: StatusCode, element: &Element) -> Response<Body> {
    match element.to_document() {
        Ok(document) => {
            let mut response = Response::new(ResponseHead::new(code), Body::full(document));
            response.headers_mut().insert(HeaderName::CONTENT_TYPE, XML);
            response
        }
        Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// A response with `code` and a `DAV:error` body naming `conditions`.
fn error(code: StatusCode, conditions: &[Condition]) -> Response<Body> {
    xml(code, &Condition::to_error(conditions))
}

/// The response to a failed file operation.
fn io_error(error: io::Error) -> Response<Body> {
    status(match error.kind() {
        io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
            StatusCode::FORBIDDEN
        }
        // The tree changed under the request.
        io::ErrorKind::AlreadyExists
        | io::ErrorKind::NotADirectory
        | io::ErrorKind::IsADirectory
        | io::ErrorKind::DirectoryNotEmpty => StatusCode::CONFLICT,
        io::ErrorKind::InvalidFilename => StatusCode::BAD_REQUEST,
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => {
            StatusCode::INSUFFICIENT_STORAGE
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    })
}
