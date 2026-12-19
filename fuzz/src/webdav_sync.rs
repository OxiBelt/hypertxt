//! `webdav_sync`: collection synchronization for WebDAV (RFC 6578).
//!
//! A mode byte comes first. With its low bit clear, two limits bytes and
//! an XML document follow, read as a `DAV:sync-collection` request and as
//! its `DAV:multistatus` response: what is read is written as an element
//! and as a document and reads back unchanged.
//!
//! With the low bit set, the rest is a program for a [`SyncLog`]: a byte
//! for its size, then operations that record changes, take tokens and ask
//! for the changes since a token, on paths of up to three segments. Every
//! current token of a collection is valid and brings no change; members
//! are unique and in the collection's scope; asking page by page gives the
//! members and the token of the request without a limit; tokens the log
//! never gave are refused. While the log forgets nothing, the answers
//! equal those of an independent model of the log's events.

use std::collections::BTreeMap;

use whitetext_core::webdav::xml::{self, Limits};
use whitetext_core::webdav_sync::{
    Change, Changes, Member, SyncCollection, SyncLevel, SyncLog, SyncResponse,
};

use crate::input::Input;

/// The base of the tokens of the log.
const BASE: &str = "http://example.com/sync/";
/// The segments of the paths, `ab` sharing a prefix with `a`.
const SEGMENTS: [&str; 3] = ["a", "b", "ab"];
/// The most operations of a program.
const MAX_OPS: usize = 64;

/// The `webdav_sync` fuzz target.
pub fn webdav_sync(data: &[u8]) {
    let mut input = Input::new(data);
    if input.byte() & 1 == 0 {
        let limits = crate::webdav_xml::limits(input.byte(), input.byte());
        bodies(input.rest(), &limits);
    } else {
        log_program(input);
    }
}

/// Reads `document` as a request and a response and checks that what is
/// read writes back to the same value.
fn bodies(document: &[u8], limits: &Limits) {
    if let Ok(request) = SyncCollection::parse(document, limits) {
        assert!(request.limit != Some(0));
        let element = request.to_element();
        assert_eq!(
            SyncCollection::from_element(&element).as_ref(),
            Ok(&request)
        );
        let written = element.to_document().expect("a request can be written");
        let again = SyncCollection::parse(written.as_bytes(), &Limits::DEFAULT);
        assert_eq!(again.as_ref(), Ok(&request), "{written}");
    }
    if let Ok(response) = SyncResponse::parse(document, limits) {
        assert!(!response.sync_token.is_empty());
        let element = response
            .to_element()
            .expect("a read response can be written");
        assert_eq!(SyncResponse::from_element(&element).as_ref(), Ok(&response));
        let written = element.to_document().expect("a response can be written");
        let again = SyncResponse::parse(written.as_bytes(), &Limits::DEFAULT)
            .expect("a written response reads back");
        assert_eq!(again, response, "{written}");
        assert_eq!(again.truncated(), response.truncated());
    }
    if let Ok(tree) = xml::parse(document, limits) {
        // The same checks on the tree, which `parse` reads.
        if let Ok(request) = SyncCollection::from_element(&tree) {
            assert_eq!(SyncCollection::parse(document, limits), Ok(request));
        }
    }
}

/// A path as segment indices; the root is empty.
type Path = Vec<u8>;

fn path_text(path: &[u8]) -> String {
    let mut text = String::new();
    for &segment in path {
        text.push('/');
        text.push_str(SEGMENTS[usize::from(segment)]);
    }
    if text.is_empty() {
        text.push('/');
    }
    text
}

/// A path of up to three segments, written with or without a trailing
/// `/`.
fn read_path(input: &mut Input<'_>) -> (Path, String) {
    let shape = input.byte();
    let depth = usize::from(shape & 3);
    let path: Path = (0..depth)
        .map(|_| input.byte() % SEGMENTS.len() as u8)
        .collect();
    let mut text = path_text(&path);
    if shape & 4 != 0 && !path.is_empty() {
        text.push('/');
    }
    (path, text)
}

/// One recorded change.
struct Event {
    path: Path,
    change: Change,
    collection: bool,
}

/// The events recorded, from which the model answers.
struct Model {
    events: Vec<Event>,
}

impl Model {
    /// The revision and change of the latest event of `path`.
    fn latest(&self, path: &[u8]) -> Option<(u64, Change)> {
        self.events
            .iter()
            .enumerate()
            .rev()
            .find(|(_, e)| e.path == path)
            .map(|(i, e)| (i as u64 + 1, e.change))
    }

    /// The revision of the latest removal of `path` as a collection.
    fn collection_removed(&self, path: &[u8]) -> Option<u64> {
        self.events
            .iter()
            .enumerate()
            .rev()
            .find(|(_, e)| e.path == path && e.collection)
            .map(|(i, _)| i as u64 + 1)
    }

    /// The distinct paths recorded.
    fn paths(&self) -> Vec<&Path> {
        let mut paths: Vec<&Path> = self.events.iter().map(|e| &e.path).collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// What `since` answers for `collection` from the revision `from`,
    /// without a limit: `None` for a refused token.
    fn since(&self, collection: &[u8], from: u64, level: SyncLevel) -> Option<Changes> {
        let removed_after = |path: &[u8]| self.collection_removed(path).is_some_and(|at| at > from);
        if (0..=collection.len()).any(|n| removed_after(&collection[..n])) {
            return None;
        }
        let mut found: Vec<(u64, Member)> = Vec::new();
        for path in self.paths() {
            let (revision, change) = self.latest(path).expect("a recorded path");
            let in_scope = path.starts_with(collection)
                && match level {
                    SyncLevel::One => path.len() == collection.len() + 1,
                    SyncLevel::Infinite => path.len() > collection.len(),
                };
            let below_removed = (collection.len() + 1..path.len()).any(|n| {
                self.latest(&path[..n])
                    .is_some_and(|(_, c)| c == Change::Removed)
            });
            if revision <= from || !in_scope || below_removed {
                continue;
            }
            if level == SyncLevel::Infinite && change == Change::Changed && removed_after(path) {
                return None;
            }
            let member = Member {
                path: path_text(path),
                change,
            };
            found.push((revision, member));
        }
        found.sort_by_key(|(revision, _)| *revision);
        let below = self
            .paths()
            .into_iter()
            .filter(|p| p.len() > collection.len() && p.starts_with(collection))
            .filter_map(|p| self.latest(p).map(|(r, _)| r))
            .max()
            .unwrap_or(0);
        let above = (0..=collection.len())
            .filter_map(|n| self.collection_removed(&collection[..n]))
            .max()
            .unwrap_or(0);
        Some(Changes {
            members: found.into_iter().map(|(_, m)| m).collect(),
            sync_token: format!("{BASE}{}", below.max(above).max(from)),
            truncated: false,
        })
    }
}

/// Runs a program on a [`SyncLog`].
fn log_program(mut input: Input<'_>) {
    let size = input.byte();
    let max_changes = if size & 0x80 != 0 {
        usize::MAX
    } else {
        usize::from(size & 0x0f)
    };
    let mut log = SyncLog::new(BASE, max_changes);
    let mut model = Model { events: Vec::new() };
    let mut tokens: Vec<(Path, String)> = Vec::new();
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        let (path, text) = read_path(&mut input);
        let change = match op % 6 {
            0 => Some((Change::Changed, false)),
            1 => Some((Change::Removed, false)),
            2 => Some((Change::Removed, true)),
            _ => None,
        };
        if let Some((change, collection)) = change {
            match (change, collection) {
                (Change::Changed, _) => log.changed(&text),
                (Change::Removed, false) => log.removed(&text),
                (Change::Removed, true) => log.collection_removed(&text),
            }
            model.events.push(Event {
                path: path.clone(),
                change,
                collection,
            });
        }
        // The log forgets nothing while it holds no more paths than it
        // may keep.
        let complete = model.paths().len() <= max_changes.max(1);
        match op % 6 {
            3 => tokens.push((path.clone(), log.token(&text))),
            4 if !tokens.is_empty() => {
                let (_, token) = &tokens[input.choose(tokens.len())];
                let token = token.clone();
                let selector = input.byte();
                query(&log, &model, selector, &path, &text, &token, complete);
            }
            5 => forged(&log, &model, &text, input.byte()),
            _ => {}
        }
        current_token(&log, &text, input.byte());
    }
}

/// The level and limit chosen by `selector`.
fn level_and_limit(selector: u8) -> (SyncLevel, Option<usize>) {
    let level = if selector & 1 == 0 {
        SyncLevel::One
    } else {
        SyncLevel::Infinite
    };
    let limit = (selector & 2 != 0).then_some(usize::from(selector >> 2 & 7));
    (level, limit)
}

/// The current token of `collection` brings no change, at any level and
/// limit.
fn current_token(log: &SyncLog, collection: &str, selector: u8) {
    let token = log.token(collection);
    assert!(token.starts_with(BASE));
    let (level, limit) = level_and_limit(selector);
    let changes = log
        .since(collection, &token, level, limit)
        .expect("the current token is valid");
    assert!(changes.members.is_empty(), "{changes:?}");
    assert!(!changes.truncated);
    assert_eq!(changes.sync_token, token);
}

/// Asks for the changes of `collection` since `token`, without a limit
/// and page by page.
fn query(
    log: &SyncLog,
    model: &Model,
    selector: u8,
    path: &[u8],
    collection: &str,
    token: &str,
    complete: bool,
) {
    let (level, limit) = level_and_limit(selector);
    let whole = log.since(collection, token, level, None);
    if complete {
        let from: u64 = token[BASE.len()..].parse().expect("a token of the log");
        assert_eq!(whole.as_ref().ok(), model.since(path, from, level).as_ref());
    }
    let Ok(whole) = whole else {
        assert!(log.since(collection, token, level, limit).is_err());
        return;
    };
    assert!(!whole.truncated);
    let mut seen = BTreeMap::new();
    for member in &whole.members {
        assert!(seen.insert(member.path.clone(), ()).is_none(), "{whole:?}");
        assert!(in_scope(&member.path, collection, level), "{whole:?}");
    }
    // Page by page with the limit (0 counts as 1): the same members, then
    // the same token, in at most one page per member and a last one.
    let Some(limit) = limit else { return };
    let page_size = limit.max(1);
    let mut members = Vec::new();
    let mut token = String::from(token);
    for _ in 0..=whole.members.len() {
        let page = log
            .since(collection, &token, level, Some(limit))
            .expect("a page's token is valid");
        if page.truncated {
            assert_eq!(page.members.len(), page_size);
        } else {
            assert!(page.members.len() <= page_size);
        }
        members.extend(page.members);
        token = page.sync_token;
        if !page.truncated {
            assert_eq!(members, whole.members);
            assert_eq!(token, whole.sync_token);
            return;
        }
    }
    panic!("paging did not end: {whole:?}");
}

/// Whether `path` is in the scope of `collection` at `level`.
fn in_scope(path: &str, collection: &str, level: SyncLevel) -> bool {
    let collection = collection.trim_end_matches('/');
    let Some(rest) = path.strip_prefix(collection) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('/') else {
        return false;
    };
    !rest.is_empty() && (level == SyncLevel::Infinite || !rest.contains('/'))
}

/// Tokens the log never gave are refused.
fn forged(log: &SyncLog, model: &Model, collection: &str, selector: u8) {
    let (level, limit) = level_and_limit(selector);
    let next = model.events.len() + 1;
    for token in [
        format!("{BASE}{next}"),
        format!("{BASE}00"),
        format!("{BASE}0{}", model.events.len()),
        String::from(BASE),
        format!("{BASE}+1"),
        format!("http://example.org/sync/{}", model.events.len()),
        format!("{BASE}18446744073709551616"),
    ] {
        assert!(
            log.since(collection, &token, level, limit).is_err(),
            "{token}"
        );
    }
}
