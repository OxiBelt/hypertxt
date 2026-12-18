//! Calendar and address book collections: their type and the properties
//! they keep, stored on disk in a hidden file of the collection, since
//! dead properties are kept in memory only.
//!
//! The file, [`METADATA`], holds an XML document: a `DAV:prop` with the
//! `DAV:resourcetype` of the collection and its kept properties as they
//! were set. Its name starts like the server's temporary files, so
//! requests cannot name it and listings leave it out; it goes with its
//! collection when that is deleted or moved, and copies copy it.

use std::io;

use tokio::io::AsyncReadExt;
use whitetext_core::webdav::xml::{self, Element, Name, Node};
use whitetext_core::webdav::{Condition, property};

use super::files::{Temporary, temporary_name};
use super::path::DavPath;
use super::{Inner, io_error, status};
use crate::{Body, Response, StatusCode};

/// The name of the file that holds a typed collection's type and kept
/// properties.
pub(super) const METADATA: &str = ".~whitetext-collection";

/// The largest such file the server writes and reads: room for a
/// display name, a description and a `VTIMEZONE` with years of rules,
/// while a listing of many typed collections, which reads each file and
/// may report its properties, stays within its limits.
const MAX_METADATA: u64 = 64 * 1024;

/// The type of a collection that holds objects of one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// A calendar collection (RFC 4791 §4.2).
    #[cfg(feature = "caldav")]
    Calendar,
    /// An address book collection (RFC 6352 §5.2).
    #[cfg(feature = "carddav")]
    AddressBook,
}

impl Kind {
    /// The element of `DAV:resourcetype` beside `DAV:collection`.
    pub(super) fn resource_type(self) -> Name {
        match self {
            #[cfg(feature = "caldav")]
            Self::Calendar => whitetext_core::caldav::CALENDAR,
            #[cfg(feature = "carddav")]
            Self::AddressBook => whitetext_core::carddav::ADDRESSBOOK,
        }
    }

    /// The kind of a `DAV:resourcetype` child, if it names one.
    pub(super) fn from_resource_type(name: &Name) -> Option<Self> {
        #[cfg(feature = "caldav")]
        if *name == whitetext_core::caldav::CALENDAR {
            return Some(Self::Calendar);
        }
        #[cfg(feature = "carddav")]
        if *name == whitetext_core::carddav::ADDRESSBOOK {
            return Some(Self::AddressBook);
        }
        None
    }

    /// The precondition of a request that would make a collection of
    /// this kind where it may not be (RFC 4791 §5.3.1, RFC 6352 §6.3.1).
    pub(super) fn location_ok(self) -> Name {
        match self {
            #[cfg(feature = "caldav")]
            Self::Calendar => whitetext_core::caldav::condition::CALENDAR_COLLECTION_LOCATION_OK,
            #[cfg(feature = "carddav")]
            Self::AddressBook => {
                whitetext_core::carddav::condition::ADDRESSBOOK_COLLECTION_LOCATION_OK
            }
        }
    }

    /// The reports the collections of this kind and their objects
    /// answer (RFC 4791 §7, RFC 6352 §8).
    pub(super) fn reports(self) -> Vec<Name> {
        match self {
            #[cfg(feature = "caldav")]
            Self::Calendar => {
                use whitetext_core::caldav;
                vec![
                    caldav::CALENDAR_QUERY,
                    caldav::CALENDAR_MULTIGET,
                    caldav::FREE_BUSY_QUERY,
                ]
            }
            #[cfg(feature = "carddav")]
            Self::AddressBook => {
                use whitetext_core::carddav;
                vec![carddav::ADDRESSBOOK_QUERY, carddav::ADDRESSBOOK_MULTIGET]
            }
        }
    }

    /// The precondition of an object larger than the limit.
    pub(super) fn max_size(self) -> Name {
        match self {
            #[cfg(feature = "caldav")]
            Self::Calendar => whitetext_core::caldav::condition::MAX_RESOURCE_SIZE,
            #[cfg(feature = "carddav")]
            Self::AddressBook => whitetext_core::carddav::condition::MAX_RESOURCE_SIZE,
        }
    }

    /// The `no-uid-conflict` precondition naming the object at `href`.
    pub(super) fn uid_conflict(self, href: String) -> Condition {
        match self {
            #[cfg(feature = "caldav")]
            Self::Calendar => whitetext_core::caldav::condition::no_uid_conflict(href),
            #[cfg(feature = "carddav")]
            Self::AddressBook => whitetext_core::carddav::condition::no_uid_conflict(href),
        }
    }

    /// Whether the property `name` of a collection of this kind is kept
    /// on disk: set when the collection is made, and for those that are
    /// not protected with `PROPPATCH`.
    pub(super) fn keeps(self, name: &Name) -> bool {
        if *name == property::DISPLAYNAME {
            return true;
        }
        match self {
            #[cfg(feature = "caldav")]
            Self::Calendar => {
                use whitetext_core::caldav::property as cal;
                #[cfg(feature = "caldav-scheduling")]
                if *name == whitetext_core::caldav_scheduling::property::SCHEDULE_CALENDAR_TRANSP {
                    return true;
                }
                [
                    cal::CALENDAR_DESCRIPTION,
                    cal::CALENDAR_TIMEZONE,
                    cal::SUPPORTED_CALENDAR_COMPONENT_SET,
                ]
                .contains(name)
            }
            #[cfg(feature = "carddav")]
            Self::AddressBook => {
                *name == whitetext_core::carddav::property::ADDRESSBOOK_DESCRIPTION
            }
        }
    }

    /// Checks the value of a kept property: the precondition it breaks,
    /// if any. A `CALDAV:calendar-timezone` must be an iCalendar object
    /// with one readable `VTIMEZONE`, a
    /// `CALDAV:supported-calendar-component-set` name components, a
    /// `CALDAV:schedule-calendar-transp` one value (no condition).
    pub(super) fn check(self, value: &Element) -> Result<(), Option<Name>> {
        match self {
            #[cfg(feature = "caldav")]
            Self::Calendar => {
                use whitetext_core::caldav::{SupportedCalendarComponentSet, condition, property};
                use whitetext_core::icalendar;
                if value.name == property::CALENDAR_TIMEZONE {
                    whitetext_core::caldav::parse_timezone(
                        &value.text(),
                        &icalendar::Limits::DEFAULT,
                    )
                    .map_err(|_| Some(condition::VALID_CALENDAR_DATA))?;
                }
                if value.name == property::SUPPORTED_CALENDAR_COMPONENT_SET {
                    SupportedCalendarComponentSet::from_element(value)
                        .map_err(|_| Some(condition::SUPPORTED_CALENDAR_COMPONENT))?;
                }
                #[cfg(feature = "caldav-scheduling")]
                {
                    use whitetext_core::caldav_scheduling::ScheduleCalendarTransp;
                    use whitetext_core::caldav_scheduling::property::SCHEDULE_CALENDAR_TRANSP;
                    if value.name == SCHEDULE_CALENDAR_TRANSP {
                        ScheduleCalendarTransp::from_element(value).map_err(|_| None)?;
                    }
                }
                Ok(())
            }
            #[cfg(feature = "carddav")]
            Self::AddressBook => {
                let _ = value;
                Ok(())
            }
        }
    }
}

/// A calendar or address book collection: its kind and kept properties.
#[derive(Clone, Debug)]
pub(super) struct Collection {
    pub(super) kind: Kind,
    /// The kept properties, each once, in the order they were set.
    pub(super) properties: Vec<Element>,
}

impl Collection {
    /// The kept property `name`.
    #[cfg(feature = "caldav")]
    pub(super) fn property(&self, name: &Name) -> Option<&Element> {
        self.properties.iter().find(|p| p.name == *name)
    }

    /// Sets (`Some`) or removes (`None`) the kept property `name`.
    pub(super) fn set(&mut self, name: &Name, value: Option<Element>) {
        match value {
            Some(value) => match self.properties.iter_mut().find(|p| p.name == *name) {
                Some(old) => *old = value,
                None => self.properties.push(value),
            },
            None => self.properties.retain(|p| p.name != *name),
        }
    }

    /// The collection's `CALDAV:supported-calendar-component-set`, if
    /// it was made with one.
    #[cfg(feature = "caldav")]
    pub(super) fn components(
        &self,
    ) -> Option<whitetext_core::caldav::SupportedCalendarComponentSet> {
        let element =
            self.property(&whitetext_core::caldav::property::SUPPORTED_CALENDAR_COMPONENT_SET)?;
        whitetext_core::caldav::SupportedCalendarComponentSet::from_element(element).ok()
    }

    /// The zone of the collection's `CALDAV:calendar-timezone`, for
    /// floating times (RFC 4791 §5.2.2).
    #[cfg(feature = "caldav")]
    pub(super) fn timezone(&self) -> Option<whitetext_core::icalendar::TimeZone> {
        let element = self.property(&whitetext_core::caldav::property::CALENDAR_TIMEZONE)?;
        whitetext_core::caldav::parse_timezone(
            &element.text(),
            &whitetext_core::icalendar::Limits::DEFAULT,
        )
        .ok()
    }

    /// The document of the [`METADATA`] file.
    fn to_document(&self) -> Option<String> {
        let resourcetype = Element::new(property::RESOURCETYPE)
            .with_child(Element::new(Name::dav("collection")))
            .with_child(Element::new(self.kind.resource_type()));
        let mut root = Element::new(Name::dav("prop")).with_child(resourcetype);
        for element in &self.properties {
            root.children.push(Node::Element(element.clone()));
        }
        root.to_document().ok()
    }

    /// Reads a [`METADATA`] document.
    fn parse(document: &[u8], limits: &xml::Limits) -> Option<Self> {
        let root = xml::parse(document, limits).ok()?;
        if !root.name.is_dav("prop") {
            return None;
        }
        let mut kind = None;
        let mut properties = Vec::new();
        for element in root.elements() {
            if element.name == property::RESOURCETYPE {
                kind = element
                    .elements()
                    .find_map(|e| Kind::from_resource_type(&e.name));
            } else {
                properties.push(element.clone());
            }
        }
        Some(Self {
            kind: kind?,
            properties,
        })
    }
}

impl Inner {
    /// Whether some kind of typed collection is served.
    pub(super) fn typed_collections(&self) -> bool {
        self.calendars() || self.address_books()
    }

    /// Whether collections of `kind` are served.
    pub(super) fn serves(&self, kind: Kind) -> bool {
        match kind {
            #[cfg(feature = "caldav")]
            Kind::Calendar => self.calendars(),
            #[cfg(feature = "carddav")]
            Kind::AddressBook => self.address_books(),
        }
    }

    /// The typed collection at `path`, if it is one of a kind the server
    /// serves; `None` for a plain collection or a file. A type file that
    /// cannot be read fails the request, so that a calendar or address
    /// book is never taken for a plain collection.
    pub(super) async fn collection(
        &self,
        path: &DavPath,
    ) -> Result<Option<Collection>, Response<Body>> {
        if !self.typed_collections() {
            return Ok(None);
        }
        let file = path.file(&self.root).join(METADATA);
        let metadata = match tokio::fs::symlink_metadata(&file).await {
            Ok(metadata) => metadata,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(io_error(error)),
        };
        if !metadata.is_file() || metadata.len() > MAX_METADATA {
            return Err(status(StatusCode::INTERNAL_SERVER_ERROR));
        }
        let mut document = Vec::new();
        tokio::fs::File::open(&file)
            .await
            .map_err(io_error)?
            .take(MAX_METADATA)
            .read_to_end(&mut document)
            .await
            .map_err(io_error)?;
        let collection = Collection::parse(&document, &self.limits)
            .ok_or_else(|| status(StatusCode::INTERNAL_SERVER_ERROR))?;
        Ok(self.serves(collection.kind).then_some(collection))
    }

    /// The typed collection that holds `path`, if any.
    pub(super) async fn parent_collection(
        &self,
        path: &DavPath,
    ) -> Result<Option<Collection>, Response<Body>> {
        match path.parent() {
            Some(parent) if self.typed_collections() => self.collection(&parent).await,
            _ => Ok(None),
        }
    }

    /// The nearest typed collection above `path`, if any: no typed
    /// collection may be made there, nor a collection moved or copied
    /// there.
    pub(super) async fn typed_ancestor(
        &self,
        path: &DavPath,
    ) -> Result<Option<Collection>, Response<Body>> {
        let mut current = path.parent();
        while let Some(ancestor) = current {
            if let Some(collection) = self.collection(&ancestor).await? {
                return Ok(Some(collection));
            }
            current = ancestor.parent();
        }
        Ok(None)
    }

    /// The [`METADATA`] document of `collection`, if the server can read
    /// it back: within the size it reads and the limits of its XML
    /// parser, which properties set one at a time can each meet and
    /// together pass. `None` means no room for the properties: the
    /// request that sets them fails with 507 (Insufficient Storage).
    pub(super) fn storable(&self, collection: &Collection) -> Option<String> {
        let document = collection.to_document()?;
        if document.len() as u64 > MAX_METADATA {
            return None;
        }
        let read = Collection::parse(document.as_bytes(), &self.limits)?;
        (read.kind == collection.kind && read.properties.len() == collection.properties.len())
            .then_some(document)
    }

    /// Writes `document`, from [`storable`](Self::storable), as the type
    /// file of the collection `path`: to a temporary file renamed over
    /// it, so a failure leaves the old one.
    pub(super) async fn write_collection(
        &self,
        path: &DavPath,
        document: &str,
    ) -> Result<(), Response<Body>> {
        write_metadata(&path.file(&self.root), document).await
    }

    /// Copies the type file of the collection `from`, if it has one, to
    /// the collection `to`, which a copy just made.
    pub(super) async fn copy_collection_type(
        &self,
        from: &DavPath,
        to: &DavPath,
    ) -> Result<(), Response<Body>> {
        let source = from.file(&self.root).join(METADATA);
        match tokio::fs::symlink_metadata(&source).await {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_error(error)),
        }
        tokio::fs::copy(&source, to.file(&self.root).join(METADATA))
            .await
            .map(drop)
            .map_err(io_error)
    }
}

/// Writes `document` as the type file of the directory `dir`, through a
/// temporary file renamed over it.
pub(super) async fn write_metadata(
    dir: &std::path::Path,
    document: &str,
) -> Result<(), Response<Body>> {
    let target = dir.join(METADATA);
    let temporary = temporary_name(&target);
    // Removed if the request is dropped before the rename.
    let mut guard = Temporary(Some(temporary.clone()));
    let written = async {
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .await?;
        tokio::io::AsyncWriteExt::write_all(&mut out, document.as_bytes()).await?;
        out.sync_all().await?;
        tokio::fs::rename(&temporary, &target).await
    }
    .await;
    guard.0 = None;
    if let Err(error) = written {
        let _ = tokio::fs::remove_file(&temporary).await;
        return Err(io_error(error));
    }
    Ok(())
}
