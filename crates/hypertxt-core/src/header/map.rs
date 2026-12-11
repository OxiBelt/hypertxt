//! Field sections (RFC 9110 §5).

use alloc::vec::Vec;
use core::fmt;

use super::{HeaderName, HeaderValue};

/// A header or trailer section (RFC 9110 §5): field lines in order.
///
/// The map keeps every field line in the order it was added, including
/// repeated names, so that a message can be forwarded or compared field by
/// field (RFC 9110 §5.3). Lookups compare names case-insensitively and take
/// time linear in the number of fields, which suits the few dozen fields of
/// a typical message; the protocol layers bound how many a peer can send.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HeaderMap {
    entries: Vec<(HeaderName, HeaderValue)>,
}

impl HeaderMap {
    /// An empty map.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// An empty map with room for `capacity` field lines.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    /// The number of field lines.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the map has no field lines.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The value of the first field line named `name`.
    pub fn get(&self, name: impl AsRef<str>) -> Option<&HeaderValue> {
        let name = name.as_ref();
        self.entries
            .iter()
            .find(|(n, _)| n.as_str().eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// The values of every field line named `name`, in order.
    pub fn get_all<'a>(
        &'a self,
        name: impl AsRef<str> + 'a,
    ) -> impl Iterator<Item = &'a HeaderValue> + 'a {
        self.entries
            .iter()
            .filter(move |(n, _)| n.as_str().eq_ignore_ascii_case(name.as_ref()))
            .map(|(_, v)| v)
    }

    /// Whether a field line is named `name`.
    pub fn contains(&self, name: impl AsRef<str>) -> bool {
        self.get(name).is_some()
    }

    /// Adds a field line after the existing ones.
    pub fn append(&mut self, name: HeaderName, value: HeaderValue) {
        self.entries.push((name, value));
    }

    /// Replaces the field lines named `name` with one holding `value`, at
    /// the place of the first one (or at the end), and returns whether any
    /// was replaced.
    pub fn insert(&mut self, name: HeaderName, value: HeaderValue) -> bool {
        match self.entries.iter().position(|(n, _)| *n == name) {
            Some(first) => {
                self.entries[first].1 = value;
                let mut index = 0;
                self.entries.retain(|(n, _)| {
                    let keep = index <= first || *n != name;
                    index += 1;
                    keep
                });
                true
            }
            None => {
                self.entries.push((name, value));
                false
            }
        }
    }

    /// Removes the field lines named `name` and returns their values, in
    /// order.
    pub fn remove(&mut self, name: impl AsRef<str>) -> Vec<HeaderValue> {
        let name = name.as_ref();
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for (n, v) in self.entries.drain(..) {
            if n.as_str().eq_ignore_ascii_case(name) {
                removed.push(v);
            } else {
                kept.push((n, v));
            }
        }
        self.entries = kept;
        removed
    }

    /// Keeps the field lines for which `keep` returns `true`.
    pub fn retain(&mut self, mut keep: impl FnMut(&HeaderName, &HeaderValue) -> bool) {
        self.entries.retain(|(n, v)| keep(n, v));
    }

    /// Removes every field line.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The field lines, in order.
    pub fn iter(&self) -> Iter<'_> {
        Iter(self.entries.iter())
    }

    /// The field lines, in order, with mutable values.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&HeaderName, &mut HeaderValue)> {
        self.entries.iter_mut().map(|(n, v)| (&*n, v))
    }
}

/// An iterator over the field lines of a [`HeaderMap`].
#[derive(Clone, Debug)]
pub struct Iter<'a>(core::slice::Iter<'a, (HeaderName, HeaderValue)>);

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a HeaderName, &'a HeaderValue);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(n, v)| (n, v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl DoubleEndedIterator for Iter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.0.next_back().map(|(n, v)| (n, v))
    }
}

impl<'a> IntoIterator for &'a HeaderMap {
    type Item = (&'a HeaderName, &'a HeaderValue);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl IntoIterator for HeaderMap {
    type Item = (HeaderName, HeaderValue);
    type IntoIter = alloc::vec::IntoIter<(HeaderName, HeaderValue)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl FromIterator<(HeaderName, HeaderValue)> for HeaderMap {
    fn from_iter<I: IntoIterator<Item = (HeaderName, HeaderValue)>>(iter: I) -> Self {
        Self {
            entries: iter.into_iter().collect(),
        }
    }
}

impl Extend<(HeaderName, HeaderValue)> for HeaderMap {
    fn extend<I: IntoIterator<Item = (HeaderName, HeaderValue)>>(&mut self, iter: I) {
        self.entries.extend(iter);
    }
}

impl fmt::Debug for HeaderMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn name(s: &'static str) -> HeaderName {
        HeaderName::from_static(s)
    }

    fn value(s: &'static str) -> HeaderValue {
        HeaderValue::from_static(s)
    }

    #[test]
    fn keeps_order_and_repeats() {
        let mut map = HeaderMap::new();
        map.append(name("a"), value("1"));
        map.append(name("b"), value("2"));
        map.append(name("a"), value("3"));
        assert_eq!(map.len(), 3);
        assert_eq!(map.get("A"), Some(&value("1")));
        assert_eq!(
            map.get_all("a").collect::<Vec<_>>(),
            [&value("1"), &value("3")]
        );
        let names: Vec<&str> = map.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["a", "b", "a"]);
    }

    #[test]
    fn insert_replaces_in_place() {
        let mut map = HeaderMap::new();
        map.append(name("a"), value("1"));
        map.append(name("b"), value("2"));
        map.append(name("a"), value("3"));
        assert!(map.insert(name("a"), value("4")));
        let lines: Vec<_> = map
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_bytes()))
            .collect();
        assert_eq!(lines, [("a", &b"4"[..]), ("b", b"2")]);
        assert!(!map.insert(name("c"), value("5")));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn remove_and_retain() {
        let mut map: HeaderMap = vec![
            (name("a"), value("1")),
            (name("b"), value("2")),
            (name("a"), value("3")),
        ]
        .into_iter()
        .collect();
        assert_eq!(map.remove("A"), [value("1"), value("3")]);
        assert!(!map.contains("a"));
        map.retain(|n, _| n != "b");
        assert!(map.is_empty());
    }
}
