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
    table.expire(150);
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
