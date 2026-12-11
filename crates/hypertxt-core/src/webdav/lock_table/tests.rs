use super::*;
use alloc::string::ToString;
use alloc::vec;

fn new(token: &str, root: &str, scope: LockScope, depth: Depth) -> NewLock {
    NewLock {
        token: alloc::format!("urn:uuid:{token}"),
        root: root.into(),
        scope,
        depth,
        owner: None,
        principal: None,
        timeout: Timeout::Seconds(100),
    }
}

fn exclusive(token: &str, root: &str, depth: Depth) -> NewLock {
    new(token, root, LockScope::Exclusive, depth)
}

fn shared(token: &str, root: &str, depth: Depth) -> NewLock {
    new(token, root, LockScope::Shared, depth)
}

fn tokens<'a>(locks: impl IntoIterator<Item = &'a Lock>) -> Vec<&'a str> {
    locks.into_iter().map(|l| l.token.as_str()).collect()
}

fn conflict(roots: &[&str]) -> LockError {
    LockError::Conflict(roots.iter().map(ToString::to_string).collect())
}

#[test]
fn paths() {
    assert_eq!(ancestors("/a/b").collect::<Vec<_>>(), ["", "/a", "/a/b"]);
    assert_eq!(ancestors("").collect::<Vec<_>>(), [""]);
    assert_eq!(ancestors("/a//b").collect::<Vec<_>>(), ["", "/a", "/a//b"]);
    assert_eq!(ancestors("a/b").collect::<Vec<_>>(), ["", "a", "a/b"]);
    assert_eq!(parent("a"), Some(""));
    assert!(is_below("a", ""));
    assert_eq!(parent("/a/b"), Some("/a"));
    assert_eq!(parent("/a"), Some(""));
    assert_eq!(parent(""), None);
    assert!(is_below("/a/b", "/a"));
    assert!(is_below("/a", ""));
    assert!(!is_below("/ab", "/a"));
    assert!(!is_below("/a", "/a"));
    assert_eq!(key("/a/b/"), "/a/b");
    assert_eq!(key("/"), "");
}

#[test]
fn exclusive_locks() {
    let mut table = LockTable::new(10);
    table.lock(exclusive("1", "/a", Depth::Zero), 0).unwrap();
    assert_eq!(
        table.lock(shared("2", "/a/", Depth::Zero), 0),
        Err(conflict(&["/a"]))
    );
    // A depth 0 lock does not cover members.
    table.lock(exclusive("3", "/a/b", Depth::Zero), 0).unwrap();
    // Siblings with a common prefix are unrelated.
    table
        .lock(exclusive("4", "/ab", Depth::Infinity), 0)
        .unwrap();
    // A depth infinity lock above conflicts with the locks below.
    assert_eq!(
        table.lock(exclusive("5", "/", Depth::Infinity), 0),
        Err(conflict(&["/a", "/a/b", "/ab"]))
    );
    assert_eq!(table.len(), 3);
}

#[test]
fn shared_locks() {
    let mut table = LockTable::new(10);
    table.lock(shared("1", "/c/", Depth::Infinity), 0).unwrap();
    table.lock(shared("2", "/c/d", Depth::Zero), 0).unwrap();
    table.lock(shared("3", "/", Depth::Infinity), 0).unwrap();
    assert_eq!(
        table.lock(exclusive("4", "/c/d/e", Depth::Zero), 0),
        Err(conflict(&["/", "/c/"]))
    );
    assert_eq!(
        tokens(table.covering("/c/d", 0)),
        ["urn:uuid:3", "urn:uuid:1", "urn:uuid:2"]
    );
    assert_eq!(
        tokens(table.covering("/c", 0)),
        ["urn:uuid:3", "urn:uuid:1"]
    );
    assert_eq!(tokens(table.covering("/x", 0)), ["urn:uuid:3"]);
}

#[test]
fn invalid_locks() {
    let mut table = LockTable::new(1);
    let mut lock = exclusive("1", "/a", Depth::Zero);
    lock.token = "not-a-uri".into();
    assert_eq!(table.lock(lock, 0), Err(LockError::InvalidToken));
    assert_eq!(
        table.lock(exclusive("1", "a", Depth::Zero), 0),
        Err(LockError::InvalidPath)
    );
    assert_eq!(
        table.lock(exclusive("1", "/a", Depth::One), 0),
        Err(LockError::InvalidDepth)
    );
    table.lock(exclusive("1", "/a", Depth::Zero), 0).unwrap();
    assert_eq!(
        table.lock(exclusive("1", "/b", Depth::Zero), 0),
        Err(LockError::InvalidToken)
    );
    assert_eq!(
        table.lock(exclusive("2", "/b", Depth::Zero), 0),
        Err(LockError::Full)
    );
    // Expired locks make room.
    table.lock(exclusive("2", "/b", Depth::Zero), 100).unwrap();
}

#[test]
fn expiry() {
    let mut table = LockTable::new(10);
    table.lock(exclusive("1", "/a", Depth::Zero), 50).unwrap();
    let mut forever = exclusive("2", "/b", Depth::Zero);
    forever.timeout = Timeout::Infinite;
    table.lock(forever, 50).unwrap();
    assert!(table.get("urn:uuid:1", 149).is_some());
    // Expired locks are not reported, even before they are removed.
    assert!(table.get("urn:uuid:1", 150).is_none());
    assert_eq!(tokens(table.covering("/a", 150)), Vec::<&str>::new());
    assert!(!table.has_token("/a", "urn:uuid:1", 150));
    assert_eq!(table.len(), 2);
    let expired = table.expire(150);
    assert_eq!(tokens(&expired), ["urn:uuid:1"]);
    assert_eq!(table.len(), 1);
    assert!(table.get("urn:uuid:2", u64::MAX).is_some());

    let lock = table.get("urn:uuid:2", 0).unwrap();
    assert_eq!(lock.to_active_lock(60).timeout, Some(Timeout::Infinite));
    // A timeout from near the end of the clock saturates.
    let mut late = exclusive("3", "/c", Depth::Zero);
    late.timeout = Timeout::Seconds(u32::MAX);
    let lock = table.lock(late, u64::MAX - 5).unwrap();
    assert_eq!(lock.expires, Some(u64::MAX));
}

#[test]
fn active_lock() {
    let mut table = LockTable::new(10);
    let lock = table.lock(shared("1", "/a/", Depth::Infinity), 10).unwrap();
    assert_eq!(
        lock.to_active_lock(40),
        ActiveLock {
            scope: LockScope::Shared,
            depth: Depth::Infinity,
            owner: None,
            timeout: Some(Timeout::Seconds(70)),
            token: Some("urn:uuid:1".into()),
            root: Some("/a/".into()),
        }
    );
    assert_eq!(lock.to_active_lock(500).timeout, Some(Timeout::Seconds(0)));
}

#[test]
fn refresh() {
    let mut table = LockTable::new(10);
    table
        .lock(exclusive("1", "/a", Depth::Infinity), 0)
        .unwrap();
    assert_eq!(
        table.refresh("urn:uuid:9", "/a", Timeout::Seconds(10), 0),
        Err(LockError::NoSuchLock)
    );
    assert_eq!(
        table.refresh("urn:uuid:1", "/b", Timeout::Seconds(10), 0),
        Err(LockError::NotInScope)
    );
    // Any resource in the scope of the lock may be the target.
    let lock = table
        .refresh("urn:uuid:1", "/a/x", Timeout::Seconds(500), 90)
        .unwrap();
    assert_eq!(lock.expires, Some(590));
    table.expire(100);
    assert!(table.get("urn:uuid:1", 589).is_some());
    table.expire(590);
    assert!(table.is_empty());
    assert_eq!(
        table.refresh("urn:uuid:1", "/a", Timeout::Seconds(10), 590),
        Err(LockError::NoSuchLock)
    );
    // A refresh to an infinite timeout leaves no deadline behind.
    table.lock(exclusive("2", "/a", Depth::Zero), 0).unwrap();
    table
        .refresh("urn:uuid:2", "/a", Timeout::Infinite, 0)
        .unwrap();
    table.expire(u64::MAX);
    assert_eq!(table.len(), 1);
    assert!(table.deadlines.is_empty());
}

#[test]
fn unlock() {
    let mut table = LockTable::new(10);
    table
        .lock(exclusive("1", "/a/", Depth::Infinity), 0)
        .unwrap();
    table.lock(exclusive("2", "/b", Depth::Zero), 0).unwrap();
    assert_eq!(
        table.unlock("urn:uuid:1", "/b", 0),
        Err(LockError::NotInScope)
    );
    assert_eq!(
        table.unlock("urn:uuid:3", "/a", 0),
        Err(LockError::NoSuchLock)
    );
    let lock = table.unlock("urn:uuid:1", "/a/deep/x", 0).unwrap();
    assert_eq!(lock.root, "/a/");
    assert!(!table.by_root.contains_key("/a"));
    assert_eq!(table.deadlines.len(), 1);
    // The resource may be locked again.
    table.lock(exclusive("4", "/a", Depth::Zero), 0).unwrap();
    assert_eq!(
        table.unlock("urn:uuid:2", "/b", 100),
        Err(LockError::NoSuchLock)
    );
}

#[test]
fn writes() {
    let mut table = LockTable::new(10);
    table.lock(exclusive("col", "/c", Depth::Zero), 0).unwrap();
    table
        .lock(exclusive("deep", "/c/d/e", Depth::Zero), 0)
        .unwrap();
    table
        .lock(shared("tree", "/t/", Depth::Infinity), 0)
        .unwrap();
    let none = |_: &Lock| false;
    let missing = |path, write| {
        tokens(
            table
                .check_write(path, write, 0, none)
                .err()
                .unwrap_or_default(),
        )
    };

    // A depth 0 lock on a collection protects its own state and its
    // membership, not the state of its members.
    assert_eq!(missing("/c", Write::Content), ["urn:uuid:col"]);
    assert_eq!(missing("/c/x", Write::Content), Vec::<&str>::new());
    assert_eq!(missing("/c/x", Write::Create), ["urn:uuid:col"]);
    assert_eq!(
        missing("/c/d", Write::Remove),
        ["urn:uuid:col", "urn:uuid:deep"]
    );
    assert_eq!(missing("/c/d/e", Write::Content), ["urn:uuid:deep"]);
    // Removing a collection needs the tokens of everything below it.
    assert_eq!(missing("/", Write::Remove), {
        let mut all = vec!["urn:uuid:col", "urn:uuid:deep", "urn:uuid:tree"];
        all.sort();
        all
    });
    // Members of a depth infinity lock, present or new.
    assert_eq!(missing("/t/new", Write::Create), ["urn:uuid:tree"]);
    assert_eq!(missing("/t", Write::Remove), ["urn:uuid:tree"]);
    assert_eq!(missing("/u", Write::Create), Vec::<&str>::new());

    // Submitted tokens are not missing.
    assert_eq!(
        table.check_write("/c/d", Write::Remove, 0, |l| l.token == "urn:uuid:col"),
        Err(vec![table.get("urn:uuid:deep", 0).unwrap()])
    );
    assert!(
        table
            .check_write("/c/d", Write::Remove, 0, |_| true)
            .is_ok()
    );
}

#[test]
fn remove_tree() {
    let mut table = LockTable::new(10);
    table.lock(exclusive("1", "/a", Depth::Zero), 0).unwrap();
    table.lock(exclusive("2", "/a/b/", Depth::Zero), 0).unwrap();
    table.lock(exclusive("3", "/ab", Depth::Zero), 0).unwrap();
    table.lock(exclusive("4", "/", Depth::Zero), 0).unwrap();
    let removed = table.remove_tree("/a/");
    assert_eq!(tokens(&removed), ["urn:uuid:1", "urn:uuid:2"]);
    assert_eq!(table.len(), 2);
    assert!(table.has_token("/ab", "urn:uuid:3", 0));
    assert_eq!(
        tokens(&table.remove_tree("/")),
        ["urn:uuid:4", "urn:uuid:3"]
    );
    assert!(table.is_empty() && table.by_root.is_empty() && table.deadlines.is_empty());
}

#[test]
fn uuids() {
    let token = urn_uuid([0xff; 16]);
    assert_eq!(token, "urn:uuid:ffffffff-ffff-4fff-bfff-ffffffffffff");
    assert_eq!(
        urn_uuid([0; 16]),
        "urn:uuid:00000000-0000-4000-8000-000000000000"
    );
    assert!(is_absolute_uri(token.as_bytes()));
}

#[test]
fn one_shared_token_is_enough() {
    let mut table = LockTable::new(10);
    table.lock(shared("1", "/s", Depth::Zero), 0).unwrap();
    table.lock(shared("2", "/s", Depth::Zero), 0).unwrap();
    table.lock(shared("3", "/", Depth::Infinity), 0).unwrap();
    assert!(
        table
            .check_write("/s", Write::Content, 0, |l| l.token == "urn:uuid:2")
            .is_ok()
    );
    // The lock on `/` covers `/s` and its parent.
    assert!(
        table
            .check_write("/s", Write::Remove, 0, |l| l.token == "urn:uuid:3")
            .is_ok()
    );
    // A token for `/s` does not cover the membership of `/`.
    let missing = table
        .check_write("/s", Write::Remove, 0, |l| l.token == "urn:uuid:1")
        .unwrap_err();
    assert_eq!(tokens(missing), ["urn:uuid:3"]);
    let missing = table
        .check_write("/s", Write::Content, 0, |_| false)
        .unwrap_err();
    assert_eq!(tokens(missing), ["urn:uuid:1", "urn:uuid:2", "urn:uuid:3"]);
}

#[test]
fn conflicts_name_each_path_once() {
    let mut table = LockTable::new(10);
    table.lock(shared("1", "/c", Depth::Zero), 0).unwrap();
    table.lock(shared("2", "/c/", Depth::Infinity), 0).unwrap();
    assert_eq!(
        table.lock(exclusive("3", "/c", Depth::Zero), 0),
        Err(conflict(&["/c"]))
    );
}

#[test]
fn malformed_paths_fail_closed() {
    let mut table = LockTable::new(10);
    table.lock(exclusive("1", "/", Depth::Infinity), 0).unwrap();
    for path in ["a", "a/b", "*", "%2Fa", "", "/a"] {
        for write in [Write::Content, Write::Create, Write::Remove] {
            assert!(
                table.check_write(path, write, 0, |_| false).is_err(),
                "{path} {write:?}"
            );
        }
        assert_eq!(tokens(table.covering(path, 0)), ["urn:uuid:1"], "{path}");
        assert!(table.has_token(path, "urn:uuid:1", 0));
    }
}

#[test]
fn principals() {
    let mut table = LockTable::new(10);
    let mut lock = shared("1", "/a", Depth::Zero);
    lock.principal = Some("alice".into());
    table.lock(lock.clone(), 0).unwrap();
    lock.token = "urn:uuid:2".into();
    table.lock(lock, 0).unwrap();
    assert_eq!(table.count_of("alice"), 2);
    assert_eq!(table.count_of("bob"), 0);
    assert_eq!(
        table.get("urn:uuid:1", 0).unwrap().principal.as_deref(),
        Some("alice")
    );
    table.unlock("urn:uuid:1", "/a", 0).unwrap();
    assert_eq!(table.count_of("alice"), 1);
    table.expire(100);
    assert_eq!(table.count_of("alice"), 0);
    assert!(table.principals.is_empty());
}

#[test]
fn many_shared_locks_on_one_path() {
    // Adding, checking and removing stay fast with many locks on a path.
    let count = 20_000;
    let mut table = LockTable::new(count);
    for i in 0..count {
        table
            .lock(shared(&alloc::format!("{i}"), "/busy", Depth::Zero), 0)
            .unwrap();
    }
    assert_eq!(
        table.lock(exclusive("x", "/busy", Depth::Zero), 0),
        Err(conflict(&["/busy"]))
    );
    assert!(
        table
            .check_write("/busy", Write::Content, 0, |_| true)
            .is_ok()
    );
    assert_eq!(table.expire(100).len(), count);
    assert!(table.is_empty() && table.by_root.is_empty());
}

/// Compares the table with a direct reading of RFC 4918 over random
/// operations: segment lists for paths, every lock looked at each time.
#[test]
fn model() {
    fn segments(path: &str) -> Vec<&str> {
        path.split('/').filter(|s| !s.is_empty()).collect()
    }
    fn covers(lock: &Lock, path: &str) -> bool {
        let (root, path) = (segments(&lock.root), segments(path));
        root == path
            || (lock.depth == Depth::Infinity && path.starts_with(&root) && path.len() > root.len())
    }
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut rng = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let names = ["a", "b", "ab"];
    let mut universe: Vec<Vec<&str>> = vec![vec![]];
    for depth in 0..4 {
        let deeper: Vec<Vec<&str>> = universe
            .iter()
            .filter(|p| p.len() == depth)
            .flat_map(|p| {
                names.iter().map(move |n| {
                    let mut p = p.clone();
                    p.push(n);
                    p
                })
            })
            .collect();
        universe.extend(deeper);
    }
    for _ in 0..300 {
        let mut table = LockTable::new(1000);
        let mut now = 0;
        for step in 0..60 {
            let mut path = String::new();
            for _ in 0..rng() % 4 {
                path.push('/');
                path.push_str(names[(rng() % 3) as usize]);
            }
            if path.is_empty() || rng() % 3 == 0 {
                path.push('/');
            }
            now += rng() % 20;
            let live: Vec<Lock> = table
                .locks
                .values()
                .filter(|l| l.is_live(now))
                .cloned()
                .collect();
            let mut lock = new(
                &alloc::format!("{step}"),
                &path,
                LockScope::Shared,
                Depth::Zero,
            );
            if rng() % 2 == 0 {
                lock.scope = LockScope::Exclusive;
            }
            if rng() % 2 == 0 {
                lock.depth = Depth::Infinity;
            }
            lock.timeout = Timeout::Seconds((rng() % 200) as u32);
            let probe = Lock {
                token: lock.token.clone(),
                root: path.clone(),
                scope: lock.scope,
                depth: lock.depth,
                owner: None,
                principal: None,
                timeout: lock.timeout,
                expires: None,
            };
            let mut expected: Vec<String> = live
                .iter()
                .filter(|l| covers(l, &path) || covers(&probe, &l.root))
                .filter(|l| l.scope == LockScope::Exclusive || lock.scope == LockScope::Exclusive)
                .map(|l| segments(&l.root).join("/"))
                .collect();
            expected.sort();
            expected.dedup();
            match table.lock(lock, now) {
                Ok(_) => assert!(expected.is_empty(), "{expected:?}"),
                Err(LockError::Conflict(roots)) => {
                    let mut roots: Vec<String> =
                        roots.iter().map(|r| segments(r).join("/")).collect();
                    roots.sort();
                    assert_eq!(roots, expected);
                }
                Err(other) => panic!("{other:?}"),
            }

            let live: Vec<Lock> = table
                .locks
                .values()
                .filter(|l| l.is_live(now))
                .cloned()
                .collect();
            let write = [Write::Content, Write::Create, Write::Remove][(rng() % 3) as usize];
            let parity = rng() % 2;
            let submitted = |l: &Lock| (l.token.len() as u64 + parity).is_multiple_of(3);
            let mut resources = vec![segments(&path)];
            let own = segments(&path);
            if write != Write::Content && !own.is_empty() {
                resources.push(own[..own.len() - 1].to_vec());
            }
            if write == Write::Remove {
                // Every path one segment deeper than the generated ones
                // exists, so every resource has members.
                for member in &universe {
                    if member.starts_with(&own) && member.len() > own.len() {
                        resources.push(member.clone());
                    }
                }
            }
            let mut expected: Vec<&str> = Vec::new();
            for resource in resources {
                let resource = alloc::format!("/{}", resource.join("/"));
                let covering: Vec<&Lock> = live.iter().filter(|l| covers(l, &resource)).collect();
                if !covering.is_empty() && !covering.iter().any(|l| submitted(l)) {
                    expected.extend(covering.iter().map(|l| l.token.as_str()));
                }
            }
            expected.sort();
            expected.dedup();
            let got = table
                .check_write(&path, write, now, submitted)
                .err()
                .unwrap_or_default();
            // The write is refused exactly when a changed resource lacks a
            // token. A refusal reports locks of such resources, but for
            // members below only those rooted at the member itself.
            let got = tokens(got);
            assert_eq!(
                got.is_empty(),
                expected.is_empty(),
                "{path} {write:?} {expected:?} {:?}",
                live.iter()
                    .map(|l| (&l.token, &l.root, l.scope, l.depth, submitted(l)))
                    .collect::<Vec<_>>()
            );
            assert!(got.iter().all(|t| expected.contains(t)), "{path} {write:?}");
            if write != Write::Remove {
                assert_eq!(got, expected, "{path} {write:?}");
            }
            match rng() % 8 {
                0 => {
                    let _ = table.remove_tree(&path);
                }
                1 | 2 => {
                    let token = live
                        .get((rng() as usize) % live.len().max(1))
                        .map(|l| l.token.clone());
                    if let Some(token) = token {
                        if rng() % 2 == 0 {
                            table.unlock(&token, &path, now).ok();
                        } else {
                            let timeout = Timeout::Seconds((rng() % 50) as u32);
                            table.refresh(&token, &path, timeout, now).ok();
                        }
                    }
                }
                _ => {}
            }
            // The indexes agree with the locks.
            let mut indexed: Vec<&String> = table.by_root.values().flat_map(Root::tokens).collect();
            indexed.sort();
            assert_eq!(indexed, table.locks.keys().collect::<Vec<_>>());
            assert!(table.by_root.values().all(|root| !root.is_empty()));
            let deadlines: BTreeSet<(u64, String)> = table
                .locks
                .values()
                .filter_map(|l| Some((l.expires?, l.token.clone())))
                .collect();
            assert_eq!(table.deadlines, deadlines);
        }
    }
}

#[test]
fn removing_needs_inherited_tokens() {
    // A shared lock of depth infinity on a collection protects its
    // members, so another client's depth 0 lock on the collection does
    // not let it remove them.
    let mut table = LockTable::new(10);
    table.lock(shared("1", "/a/b", Depth::Infinity), 0).unwrap();
    table.lock(shared("2", "/a/b", Depth::Zero), 0).unwrap();
    let only_2 = |l: &Lock| l.token == "urn:uuid:2";
    assert!(table.check_write("/a/b", Write::Content, 0, only_2).is_ok());
    let missing = table
        .check_write("/a/b", Write::Remove, 0, only_2)
        .unwrap_err();
    assert_eq!(tokens(missing), ["urn:uuid:1"]);
    let only_1 = |l: &Lock| l.token == "urn:uuid:1";
    assert!(table.check_write("/a/b", Write::Remove, 0, only_1).is_ok());
}

#[test]
fn removing_many_locked_members() {
    // Inherited locks are looked at once, not for each member.
    let mut table = LockTable::new(10_000);
    for i in 0..4000 {
        let token = alloc::format!("s{i}");
        table
            .lock(shared(&token, "/a", Depth::Infinity), 0)
            .unwrap();
        let member = alloc::format!("/a/b/{i}");
        table
            .lock(shared(&alloc::format!("m{i}"), &member, Depth::Zero), 0)
            .unwrap();
    }
    let missing = table
        .check_write("/a/b", Write::Remove, 0, |_| false)
        .unwrap_err();
    assert_eq!(missing.len(), 8000);
    let some = |l: &Lock| l.token.ends_with("3999");
    assert!(table.check_write("/a/b", Write::Remove, 0, some).is_ok());
}
