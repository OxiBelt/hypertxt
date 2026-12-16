//! Cache groups (RFC 9875): the `Cache-Groups` and
//! `Cache-Group-Invalidation` response fields.
//!
//! `Cache-Groups` puts a response in groups, named by opaque Strings
//! (§2); two stored responses are in the same group when both list the
//! same String (compared case-sensitively) and their URIs have the same
//! origin (§2.1). A cache that invalidates a stored response may
//! invalidate the others of its groups, without cascading further
//! (§2.2.1), and a response to an unsafe request may name groups to
//! invalidate in `Cache-Group-Invalidation` (§3); the field is ignored on
//! responses to safe methods.
//!
//! Both fields are Structured Field Lists of Strings: members that are
//! not Strings are skipped, parameters are ignored, and a field that does
//! not parse counts as absent. Groups are kept once each, in order; there
//! is no limit beyond the size of the field, so every value of up to 32
//! groups of 32 characters that §2 and §3 require works.

use alloc::string::String;
use alloc::vec::Vec;

use super::CacheKey;
use super::policy::{CacheOptions, CachePolicy, same_origin};
use crate::sf::{BareItem, List};
use crate::{HeaderMap, HeaderName, HeaderValue, RequestHead, ResponseHead};

/// The Strings of the List field `name` in `headers`, each once.
fn strings(headers: &HeaderMap, name: &HeaderName) -> Vec<String> {
    let mut lines = headers.get_all(name).map(HeaderValue::as_bytes).peekable();
    if lines.peek().is_none() {
        return Vec::new();
    }
    let Ok(list) = List::parse_lines(lines) else {
        return Vec::new();
    };
    let mut groups: Vec<String> = Vec::new();
    for entry in list.iter() {
        if let Some(BareItem::String(group)) = entry.as_item().map(|item| &item.bare_item)
            && !groups.contains(group)
        {
            groups.push(group.clone());
        }
    }
    groups
}

/// The groups that a response's `headers` put it in (`Cache-Groups`, RFC
/// 9875 §2).
pub fn groups(headers: &HeaderMap) -> Vec<String> {
    strings(headers, &HeaderName::CACHE_GROUPS)
}

/// The groups that `response` to `request` invalidates
/// (`Cache-Group-Invalidation`, RFC 9875 §3): none if the request's method
/// is safe ([`CacheOptions::is_safe`]). The stored responses to
/// invalidate are those of these groups with the origin of the request's
/// target ([`CachePolicy::in_groups`]).
pub fn group_invalidations(
    options: &CacheOptions,
    request: &RequestHead,
    response: &ResponseHead,
) -> Vec<String> {
    if options.is_safe(&request.method) {
        return Vec::new();
    }
    strings(&response.headers, &HeaderName::CACHE_GROUP_INVALIDATION)
}

impl CachePolicy {
    /// The groups of the stored response (`Cache-Groups`), updated by a
    /// `304`.
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// Whether the response stored under `key` is in one of `groups` of
    /// the origin of `origin` (RFC 9875 §2.1): a group of
    /// [`groups`](Self::groups), and the same origin.
    pub fn in_groups(&self, key: &CacheKey, origin: &CacheKey, groups: &[String]) -> bool {
        self.groups.iter().any(|group| groups.contains(group))
            && same_origin(key.uri(), origin.uri())
    }
}
