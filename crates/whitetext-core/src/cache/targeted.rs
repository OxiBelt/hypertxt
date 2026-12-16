//! Targeted cache control (RFC 9213): fields such as `CDN-Cache-Control`
//! that hold cache directives for one class of caches.
//!
//! A cache that obeys targeted fields has a target list, the field names
//! it uses, most applicable first ([`CacheOptions::targets`]). The first
//! of them that a response has with a valid, non-empty value replaces
//! that response's `Cache-Control` and `Expires` for this cache (§2.2);
//! without one, `Cache-Control` and `Expires` apply as usual. Fields that
//! are not on the list change nothing.
//!
//! A targeted field is a Structured Field Dictionary of cache directives
//! (§2.1): a directive without a value is the Boolean true, and a value
//! is an Integer, a Token or a String. [`targeted_control`] maps it to
//! [`CacheControl`] directives, which the policy then reads with the
//! semantics of `Cache-Control`. A directive whose value breaks the
//! constraints of its type is ignored, as §2.1 asks recipients not to
//! consume it: `max-age`, `s-maxage` and the other `delta-seconds`
//! directives need a non-negative Integer; `no-store`, `must-revalidate`,
//! `public` and the other directives without arguments need the Boolean
//! true; `no-cache` and `private` need true or a String. Any directive
//! that is false, or whose value is a Decimal, a Byte Sequence, a Date, a
//! Display String, an inner list or a negative Integer, is ignored too.
//! Parameters are ignored.

use alloc::string::ToString;
use alloc::vec::Vec;

use super::policy::CacheOptions;
use super::{CacheControl, Directive};
use crate::sf::{BareItem, Dictionary, ListEntry};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// Directives whose argument is `delta-seconds` (RFC 9111 §5.2, RFC
/// 5861).
const SECONDS: [&str; 6] = [
    "max-age",
    "s-maxage",
    "max-stale",
    "min-fresh",
    "stale-while-revalidate",
    "stale-if-error",
];

/// Directives without an argument (RFC 9111 §5.2, RFC 8246).
const FLAGS: [&str; 9] = [
    "no-store",
    "no-transform",
    "only-if-cached",
    "must-revalidate",
    "proxy-revalidate",
    "must-understand",
    "public",
    "immutable",
    "im",
];

impl CacheOptions {
    /// These options with `targets` as the target list (RFC 9213 §2.2):
    /// the targeted fields this cache obeys, most applicable first, such
    /// as `[HeaderName::CDN_CACHE_CONTROL]` for a CDN. Empty by default:
    /// a cache that is not the target of a field must not obey it.
    pub fn targets(mut self, targets: impl IntoIterator<Item = HeaderName>) -> Self {
        self.targets = targets.into_iter().collect();
        self
    }

    /// The target list.
    pub fn target_list(&self) -> &[HeaderName] {
        &self.targets
    }
}

/// The directives of the targeted field `name` in `headers` (RFC 9213
/// §2.1), or `None` if it is absent, empty or does not parse as a
/// Dictionary, in which case it is ignored.
pub fn targeted_control(headers: &HeaderMap, name: &HeaderName) -> Option<CacheControl> {
    let mut lines = headers.get_all(name).map(HeaderValue::as_bytes).peekable();
    lines.peek()?;
    let dictionary = Dictionary::parse_lines(lines).ok()?;
    if dictionary.is_empty() {
        return None;
    }
    let mut control = CacheControl::new();
    for (key, member) in dictionary.iter() {
        if let Some(directive) = directive(key.as_str(), member) {
            control = control.with(directive);
        }
    }
    Some(control)
}

/// The directive `name` with the value `member`, if it keeps to the
/// constraints of its type.
fn directive(name: &str, member: &ListEntry) -> Option<Directive> {
    let item = member.as_item()?;
    let argument: Option<Vec<u8>> = match &item.bare_item {
        BareItem::Boolean(true) => None,
        BareItem::Integer(n) if *n >= 0 => Some(n.to_string().into_bytes()),
        BareItem::Token(token) => Some(token.as_str().as_bytes().to_vec()),
        BareItem::String(string) => Some(string.as_bytes().to_vec()),
        _ => return None,
    };
    let integer = matches!(item.bare_item, BareItem::Integer(_));
    let string = matches!(item.bare_item, BareItem::String(_));
    let fits = if SECONDS.contains(&name) {
        integer
    } else if FLAGS.contains(&name) {
        argument.is_none()
    } else if matches!(name, "no-cache" | "private") {
        argument.is_none() || string
    } else {
        true
    };
    if !fits {
        return None;
    }
    Directive::new(name, argument.as_deref()).ok()
}

/// The directives of the first field of the target list of `options` that
/// `headers` has with a valid, non-empty value (RFC 9213 §2.2).
pub(super) fn select(options: &CacheOptions, headers: &HeaderMap) -> Option<CacheControl> {
    options
        .targets
        .iter()
        .find_map(|name| targeted_control(headers, name))
}
