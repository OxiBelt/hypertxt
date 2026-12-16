//! Dead properties (RFC 4918 §4.2), kept in memory.

use std::collections::BTreeMap;

use whitetext_core::webdav::xml::{Element, Name};

use super::path::DavPath;

/// The dead properties of each resource, within a size limit counted in
/// bytes of XML text.
#[derive(Debug)]
pub(super) struct DeadProperties {
    by_path: BTreeMap<DavPath, Vec<(Element, usize)>>,
    size: usize,
    max_size: usize,
}

impl DeadProperties {
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            by_path: BTreeMap::new(),
            size: 0,
            max_size,
        }
    }

    /// The dead properties of `path`.
    pub(super) fn get(&self, path: &DavPath) -> impl Iterator<Item = &Element> {
        self.by_path
            .get(path)
            .into_iter()
            .flatten()
            .map(|(element, _)| element)
    }

    /// Whether `path` has the property `name`.
    pub(super) fn find(&self, path: &DavPath, name: &Name) -> Option<&Element> {
        self.get(path).find(|element| element.name == *name)
    }

    /// Applies `changes` to the properties of `path`, all or none: `Some`
    /// sets a property, replacing one of the same name, `None` removes
    /// one. Fails if the result would pass the size limit.
    pub(super) fn apply(
        &mut self,
        path: &DavPath,
        changes: Vec<(Name, Option<Element>)>,
    ) -> Result<(), ()> {
        let mut properties = self.by_path.get(path).cloned().unwrap_or_default();
        let before: usize = properties.iter().map(|(_, size)| size).sum();
        for (name, value) in changes {
            properties.retain(|(element, _)| element.name != name);
            if let Some(element) = value {
                let size = element.to_xml().map_err(|_| ())?.len();
                properties.push((element, size));
            }
        }
        let after: usize = properties.iter().map(|(_, size)| size).sum();
        let size = self.size - before + after;
        if size > self.max_size {
            return Err(());
        }
        self.size = size;
        if properties.is_empty() {
            self.by_path.remove(path);
        } else {
            self.by_path.insert(path.clone(), properties);
        }
        Ok(())
    }

    /// Removes the properties of `path` and the resources below it.
    pub(super) fn remove_tree(&mut self, path: &DavPath) {
        for key in self.keys_below(path) {
            if let Some(properties) = self.by_path.remove(&key) {
                self.size -= properties.iter().map(|(_, size)| size).sum::<usize>();
            }
        }
    }

    /// Moves the properties of `from` and below to `to`, replacing what
    /// `to` and below had.
    pub(super) fn move_tree(&mut self, from: &DavPath, to: &DavPath) {
        self.remove_tree(to);
        for key in self.keys_below(from) {
            if let (Some(properties), Some(moved)) =
                (self.by_path.remove(&key), key.rebase(from, to))
            {
                self.by_path.insert(moved, properties);
            }
        }
    }

    /// Copies the properties of `from` and, with `deep`, below to `to`,
    /// replacing what `to` and below had, all or none: `false`, and no
    /// change, if they would pass the size limit.
    pub(super) fn copy_tree(&mut self, from: &DavPath, to: &DavPath, deep: bool) -> bool {
        if !self.copy_fits(from, to, deep) {
            return false;
        }
        self.remove_tree(to);
        let keys: Vec<DavPath> = if deep {
            self.keys_below(from)
        } else {
            vec![from.clone()]
        };
        for key in keys {
            let Some(properties) = self.by_path.get(&key).cloned() else {
                continue;
            };
            let size: usize = properties.iter().map(|(_, size)| size).sum();
            if let Some(copied) = key.rebase(from, to) {
                self.size += size;
                self.by_path.insert(copied, properties);
            }
        }
        true
    }

    /// Whether [`copy_tree`](Self::copy_tree) would copy every property,
    /// once what `to` and below had is removed; `from` and `to` must not
    /// overlap.
    pub(super) fn copy_fits(&self, from: &DavPath, to: &DavPath, deep: bool) -> bool {
        let size_of = |key: &DavPath| -> usize {
            self.by_path.get(key).map_or(0, |properties| {
                properties.iter().map(|(_, size)| size).sum()
            })
        };
        let copied: usize = if deep {
            self.keys_below(from).iter().map(size_of).sum()
        } else {
            size_of(from)
        };
        let freed: usize = self.keys_below(to).iter().map(size_of).sum();
        self.size - freed + copied <= self.max_size
    }

    fn keys_below(&self, path: &DavPath) -> Vec<DavPath> {
        self.by_path
            .range(path.clone()..)
            .map(|(key, _)| key)
            .take_while(|key| key.starts_with(path))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn property(local: &'static str, text: &str) -> Element {
        Element::new(Name::new("urn:x", local)).with_text(text)
    }

    fn names(store: &DeadProperties, path: &str) -> Vec<String> {
        let path = DavPath::parse(path).unwrap();
        store.get(&path).map(|e| e.text()).collect()
    }

    #[test]
    fn keeps_moves_and_copies() {
        let mut store = DeadProperties::new(1000);
        let a = DavPath::parse("/a").unwrap();
        let ab = DavPath::parse("/a/b").unwrap();
        let name = Name::new("urn:x", "p");
        store
            .apply(&a, vec![(name.clone(), Some(property("p", "1")))])
            .unwrap();
        store
            .apply(&ab, vec![(name.clone(), Some(property("p", "2")))])
            .unwrap();
        store
            .apply(
                &DavPath::parse("/ab").unwrap(),
                vec![(name.clone(), Some(property("p", "3")))],
            )
            .unwrap();
        // Replacing keeps one property of a name.
        store
            .apply(&a, vec![(name.clone(), Some(property("p", "4")))])
            .unwrap();
        assert_eq!(names(&store, "/a"), ["4"]);
        assert_eq!(store.find(&a, &name).unwrap().text(), "4");

        assert!(store.copy_tree(&a, &DavPath::parse("/c").unwrap(), true));
        assert_eq!(names(&store, "/c/b"), ["2"]);
        assert!(store.copy_tree(&a, &DavPath::parse("/d").unwrap(), false));
        assert_eq!(names(&store, "/d"), ["4"]);
        assert!(names(&store, "/d/b").is_empty());

        store.move_tree(&a, &DavPath::parse("/e").unwrap());
        assert!(names(&store, "/a").is_empty() && names(&store, "/a/b").is_empty());
        assert_eq!(names(&store, "/e/b"), ["2"]);
        assert_eq!(names(&store, "/ab"), ["3"]);

        store.remove_tree(&DavPath::parse("/e").unwrap());
        assert!(names(&store, "/e/b").is_empty());
        store.apply(&ab, vec![(name.clone(), None)]).unwrap();
        let total: usize = store.by_path.values().flatten().map(|(_, size)| size).sum();
        assert_eq!(store.size, total);
    }

    #[test]
    fn limits_the_size() {
        let mut store = DeadProperties::new(100);
        let a = DavPath::parse("/a").unwrap();
        let big = property("p", &"x".repeat(200));
        assert!(
            store
                .apply(&a, vec![(big.name.clone(), Some(big))])
                .is_err()
        );
        assert_eq!(store.size, 0);
        assert!(names(&store, "/a").is_empty());

        let small = property("p", &"x".repeat(30));
        let size = small.to_xml().unwrap().len();
        store
            .apply(&a, vec![(small.name.clone(), Some(small))])
            .unwrap();
        let b = DavPath::parse("/b").unwrap();
        let c = DavPath::parse("/c").unwrap();
        let fits = 2 * size <= 100;
        assert_eq!(store.copy_fits(&a, &b, true), fits);
        if fits {
            assert!(store.copy_tree(&a, &b, true));
            // Copying onto `/b` again frees what it had.
            assert!(store.copy_fits(&a, &b, true));
            assert_eq!(store.copy_fits(&a, &c, false), 3 * size <= 100);
        }
    }
}
