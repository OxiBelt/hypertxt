//! TimeMaps (RFC 7089 §5): the Mementos of an Original Resource, in the
//! link-value serialization of `application/link-format`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::{InvalidMemento, LINK_FORMAT, MEMENTO, ORIGINAL, TIMEGATE, link, parse_datetime};
use crate::date::HttpDate;
use crate::link::{self, Link};

/// A Memento: the URI of a past state of a resource and its archival
/// datetime.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Memento {
    uri: String,
    datetime: HttpDate,
}

impl Memento {
    /// The Memento at `uri`, a URI reference, of `datetime`.
    pub fn new(uri: impl Into<String>, datetime: HttpDate) -> Result<Self, InvalidMemento> {
        let uri = uri.into();
        Link::new(uri.as_str()).map_err(|_| InvalidMemento)?;
        Ok(Self { uri, datetime })
    }

    /// The URI, as given or sent.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The archival datetime.
    pub fn datetime(&self) -> HttpDate {
        self.datetime
    }

    /// The Memento of a link with the relation type `memento` and a valid
    /// `datetime` attribute (§2.2.4), whose target a link can hold again
    /// (the parser takes some that [`Link::new`] refuses).
    pub(super) fn from_link(link: &Link) -> Option<Self> {
        let datetime = parse_datetime(link.attribute("datetime")?.value().as_bytes()).ok()?;
        Self::new(link.target(), datetime).ok()
    }

    /// A link to the Memento with the relation types `rels`.
    fn to_link(&self, rels: &[&str]) -> Option<Link> {
        let mut link = Link::new(self.uri.as_str()).ok()?;
        for rel in rels {
            link = link.with_rel(rel).ok()?;
        }
        link.with_attribute("datetime", &self.datetime.to_string())
            .ok()
    }
}

/// The TimeMap of an Original Resource (§5): its URI, its TimeGates, and
/// its Mementos in the order of their datetimes (Mementos of the same
/// datetime in the order they were added).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeMap {
    original: String,
    timegates: Vec<String>,
    mementos: Vec<Memento>,
}

impl TimeMap {
    /// An empty TimeMap of the Original Resource at `original`, a URI
    /// reference.
    pub fn new(original: impl Into<String>) -> Result<Self, InvalidMemento> {
        let original = original.into();
        Link::new(original.as_str()).map_err(|_| InvalidMemento)?;
        Ok(Self {
            original,
            timegates: Vec::new(),
            mementos: Vec::new(),
        })
    }

    /// This TimeMap with `memento`, in the order of datetimes.
    pub fn with_memento(mut self, memento: Memento) -> Self {
        let at = self
            .mementos
            .partition_point(|m| m.datetime <= memento.datetime);
        self.mementos.insert(at, memento);
        self
    }

    /// This TimeMap listing a TimeGate at `uri`, a URI reference.
    pub fn with_timegate(mut self, uri: impl Into<String>) -> Result<Self, InvalidMemento> {
        let uri = uri.into();
        Link::new(uri.as_str()).map_err(|_| InvalidMemento)?;
        self.timegates.push(uri);
        Ok(self)
    }

    /// The URI of the Original Resource.
    pub fn original(&self) -> &str {
        &self.original
    }

    /// The URIs of the TimeGates listed.
    pub fn timegates(&self) -> &[String] {
        &self.timegates
    }

    /// The Mementos, in the order of their datetimes.
    pub fn mementos(&self) -> &[Memento] {
        &self.mementos
    }

    /// The index of the Memento that a TimeGate chooses for `datetime`
    /// (§4.5.3): the one closest to it (the earlier of two equally close),
    /// which is the first or the most recent one outside the interval
    /// they cover; the most recent one without a datetime. `None` without
    /// Mementos.
    pub fn select(&self, datetime: Option<HttpDate>) -> Option<usize> {
        let last = self.mementos.len().checked_sub(1)?;
        let Some(datetime) = datetime else {
            return Some(last);
        };
        let after = self.mementos.partition_point(|m| m.datetime < datetime);
        if after == 0 {
            return Some(0);
        }
        if after > last {
            return Some(last);
        }
        let distance = |m: &Memento| m.datetime.unix_secs().abs_diff(datetime.unix_secs());
        let before = after - 1;
        // The latest of equal datetimes before, for an exact match the
        // first one at it.
        Some(
            if distance(&self.mementos[after]) < distance(&self.mementos[before]) {
                after
            } else {
                before
            },
        )
    }

    /// The datetimes of the first and the last Memento.
    fn interval(&self) -> Option<(HttpDate, HttpDate)> {
        Some((
            self.mementos.first()?.datetime,
            self.mementos.last()?.datetime,
        ))
    }

    /// The link to the Original Resource.
    pub(super) fn original_link(&self) -> Option<Link> {
        link(&self.original, ORIGINAL).ok()
    }

    /// A link with relation type `rel` to the TimeMap at `uri`, with its
    /// media type and the interval its Mementos cover (§2.2.3).
    pub(super) fn timemap_link(&self, uri: &str, rel: &str) -> Option<Link> {
        let mut link = link(uri, rel).ok()?.with_media_type(LINK_FORMAT).ok()?;
        if let Some((from, until)) = self.interval() {
            link = link
                .with_attribute("from", &from.to_string())
                .ok()?
                .with_attribute("until", &until.to_string())
                .ok()?;
        }
        Some(link)
    }

    /// Links to the first and last Mementos and, around the one at
    /// `index`, the previous and next ones when `adjacent`, or the one at
    /// `index` itself otherwise; each Memento once, with all its relation
    /// types.
    pub(super) fn navigation_links(&self, index: usize, adjacent: bool) -> Vec<Link> {
        let Some(last) = self.mementos.len().checked_sub(1) else {
            return Vec::new();
        };
        let mut roles: Vec<(usize, Vec<&str>)> = Vec::new();
        let mut add = |at: usize, rel: &'static str| match roles.iter_mut().find(|(i, _)| *i == at)
        {
            Some((_, rels)) => rels.push(rel),
            None => roles.push((at, alloc::vec![rel])),
        };
        add(0, "first");
        if adjacent {
            if let Some(prev) = index.checked_sub(1) {
                add(prev, "prev");
            }
            if index < last {
                add(index + 1, "next");
            }
        } else {
            add(index, "");
        }
        add(last, "last");
        roles.sort_unstable_by_key(|(i, _)| *i);
        roles
            .into_iter()
            .filter_map(|(i, rels)| {
                let mut types: Vec<&str> = rels.into_iter().filter(|r| !r.is_empty()).collect();
                types.push(MEMENTO);
                self.mementos[i].to_link(&types)
            })
            .collect()
    }

    /// Reads a TimeMap in the link-value serialization (§5): the link with
    /// the relation type `original` (exactly one), the TimeGates, and the
    /// Mementos with a valid `datetime`, each with a target that
    /// [`Link::new`] takes, so that [`serialize`](Self::serialize) writes
    /// all of them. Line breaks between links are
    /// taken as spaces; links with an `anchor` are about another context
    /// and are left out, as are other links (`self` and paging
    /// `timemap`s, which [`Links`](super::Links) reads from fields).
    pub fn parse(body: &[u8]) -> Result<Self, InvalidMemento> {
        let text: Vec<u8> = body
            .iter()
            .map(|&b| if b == b'\r' || b == b'\n' { b' ' } else { b })
            .collect();
        let mut map: Option<Self> = None;
        let mut timegates = Vec::new();
        let mut mementos = Vec::new();
        for link in Link::parse(&text) {
            if link.anchor().is_some() {
                continue;
            }
            if link.has_rel(ORIGINAL) {
                if map.is_some() {
                    return Err(InvalidMemento);
                }
                map = Some(Self::new(link.target())?);
            }
            if link.has_rel(TIMEGATE) && Link::new(link.target()).is_ok() {
                timegates.push(String::from(link.target()));
            }
            if link.has_rel(MEMENTO)
                && let Some(memento) = Memento::from_link(&link)
            {
                mementos.push(memento);
            }
        }
        let mut map = map.ok_or(InvalidMemento)?;
        map.timegates = timegates;
        mementos.sort_by_key(|m| m.datetime);
        map.mementos = mementos;
        Ok(map)
    }

    /// The TimeMap in the link-value serialization (§5), one link per
    /// line: the Original Resource, the TimeMap itself at `self_uri` when
    /// given (`self`, with the interval it covers), the TimeGates, and
    /// the Mementos, the first and last ones marked so.
    pub fn serialize(&self, self_uri: Option<&str>) -> String {
        let mut links: Vec<Link> = self.original_link().into_iter().collect();
        links.extend(self_uri.and_then(|uri| self.timemap_link(uri, "self")));
        links.extend(
            self.timegates
                .iter()
                .filter_map(|uri| link(uri, TIMEGATE).ok()),
        );
        let last = self.mementos.len().saturating_sub(1);
        for (i, memento) in self.mementos.iter().enumerate() {
            let rels: &[&str] = match (i == 0, i == last) {
                (true, true) => &["first", "last", MEMENTO],
                (true, false) => &["first", MEMENTO],
                (false, true) => &["last", MEMENTO],
                (false, false) => &[MEMENTO],
            };
            links.extend(memento.to_link(rels));
        }
        let mut out = String::new();
        for (i, one) in links.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str(&link::serialize(core::slice::from_ref(one)));
        }
        out
    }
}
