//! A version history (RFC 3253) under a program of operations, with
//! version-controlled resources and working resources checked out of it.

use std::collections::{BTreeMap, BTreeSet};

use whitetext_core::webdav::xml::Name;
use whitetext_core::webdav_versioning::{
    CheckState, Checkin, Fork, Forks, LabelOp, LabelRequest, MergeKind, VersionHistory,
};

use super::MAX_OPS;
use crate::input::Input;

/// The labels: few, so that operations meet.
const LABELS: [&str; 3] = ["alpha", "beta", "gamma"];

/// The history, the resources whose state refers to it, and what the
/// harness expects of its checkouts and labels.
struct State {
    history: VersionHistory,
    resources: [CheckState; 3],
    /// The versions working resources are checked out from.
    working: Vec<String>,
    /// The version each label is on.
    labels: BTreeMap<&'static str, String>,
}

/// A version of the history, or now and then a name it does not have.
fn version(input: &mut Input<'_>, history: &VersionHistory) -> String {
    let versions = history.versions();
    let i = input.choose(versions.len() + 1);
    versions
        .get(i)
        .map_or_else(|| String::from("0"), |v| v.name.clone())
}

fn fork(input: &mut Input<'_>) -> Fork {
    *input.pick(&[Fork::Ok, Fork::Ok, Fork::Discouraged, Fork::Forbidden])
}

fn forks(input: &mut Input<'_>) -> Forks {
    Forks {
        checkout: fork(input),
        checkin: fork(input),
    }
}

/// Runs a program on a history and checks it after each operation.
pub(super) fn run(input: &mut Input<'_>) {
    let mut state = State {
        history: VersionHistory::new(),
        resources: core::array::from_fn(|_| CheckState::CheckedIn(String::from("1"))),
        working: Vec::new(),
        labels: BTreeMap::new(),
    };
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        let before = state.history.clone();
        if let Err(condition) = step(&mut state, input) {
            assert_eq!(state.history, before, "failed with {condition}");
        }
        check(&state);
        queries(&state.history, input);
    }
}

/// One operation; an error is the precondition the history refused.
fn step(state: &mut State, input: &mut Input<'_>) -> Result<(), String> {
    let op = input.choose(10);
    let r = input.choose(3);
    let (history, resource) = (&mut state.history, &mut state.resources[r]);
    let error = |name: Name| name.to_string();
    match op {
        0 => resource.checkout(history, input.bool()).map_err(error)?,
        1 => {
            let flags = input.byte();
            let request = Checkin {
                keep_checked_out: flags & 1 != 0,
                fork_ok: flags & 2 != 0,
            };
            let expected = match &*resource {
                CheckState::CheckedOut { predecessors, .. } => dedup(predecessors),
                CheckState::CheckedIn(_) => Vec::new(),
            };
            let forks = forks(input);
            let new = resource.checkin(history, request, forks).map_err(error)?;
            let entry = history.versions().last().expect("a version was created");
            assert_eq!(entry.name, new);
            assert_eq!(entry.predecessors, expected);
            assert_eq!(
                (entry.checkout_fork, entry.checkin_fork),
                (forks.checkout, forks.checkin)
            );
            assert_eq!(resource.version(), new);
        }
        2 => resource.uncheckout(history).map_err(error)?,
        3 => {
            let name = version(input, history);
            resource.update(history, &name).map_err(error)?;
            assert_eq!(resource.version(), name);
        }
        4 => {
            let name = version(input, history);
            let label = *input.pick(&LABELS);
            let op = *input.pick(&[LabelOp::Add, LabelOp::Set, LabelOp::Remove]);
            let request = LabelRequest {
                op,
                label: label.into(),
            };
            history.label(&name, &request).map_err(error)?;
            if op == LabelOp::Remove {
                state.labels.remove(label);
            } else {
                state.labels.insert(label, name);
            }
        }
        5 => {
            let name = version(input, history);
            // The server refuses to delete a version a resource has
            // checked in: the history does not know those resources.
            let checked_in = CheckState::CheckedIn(name.clone());
            if state.resources.contains(&checked_in) {
                return Ok(());
            }
            let predecessors = history.delete(&name).map_err(error)?;
            for resource in &mut state.resources {
                resource.version_deleted(&name, &predecessors);
            }
            state.labels.retain(|_, v| *v != name);
        }
        6 => {
            let name = version(input, history);
            let forks = forks(input);
            let set = history.set_forks(&name, forks);
            assert_eq!(set, history.get(&name).is_some());
        }
        7 => {
            let name = version(input, history);
            history.checkout(&name, input.bool()).map_err(error)?;
            state.working.push(name);
        }
        8 => {
            if !state.working.is_empty() {
                let k = input.choose(state.working.len());
                history.release(&state.working.remove(k));
            }
        }
        _ => {
            if state.working.is_empty() {
                return Ok(());
            }
            let k = input.choose(state.working.len());
            let predecessors: Vec<String> = (0..input.choose(3) + 1)
                .map(|_| version(input, history))
                .collect();
            let flags = input.byte();
            let (fork_ok, keep) = (flags & 1 != 0, flags & 2 != 0);
            let forks = forks(input);
            let new = history
                .checkin(&state.working[k], &predecessors, fork_ok, forks, keep)
                .map_err(error)?;
            assert_eq!(
                history.versions().last().unwrap().predecessors,
                dedup(&predecessors)
            );
            if keep {
                state.working[k] = new;
            } else {
                state.working.remove(k);
            }
        }
    }
    Ok(())
}

/// `names` without repetitions, the first of each kept.
fn dedup(names: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    names.iter().filter(|n| seen.insert(*n)).cloned().collect()
}

/// The invariants of the history and of what refers to it.
fn check(state: &State) {
    let history = &state.history;
    let versions = history.versions();
    let numbers: Vec<u64> = versions.iter().map(|v| v.name.parse().unwrap()).collect();
    assert!(numbers.windows(2).all(|w| w[0] < w[1]), "{numbers:?}");
    let root = history.get(history.root()).expect("the root is a version");
    assert!(root.predecessors.is_empty());
    for (i, version) in versions.iter().enumerate() {
        // Every version descends from the root: only the root has no
        // predecessors, and predecessors are older versions, once each.
        assert_eq!(
            version.predecessors.is_empty(),
            version.name == history.root()
        );
        assert_eq!(dedup(&version.predecessors), version.predecessors);
        for predecessor in &version.predecessors {
            let at = versions.iter().position(|v| v.name == *predecessor);
            assert!(
                at.is_some_and(|at| at < i),
                "{predecessor} of {}",
                version.name
            );
        }
        let checkouts = state
            .resources
            .iter()
            .filter(
                |r| matches!(r, CheckState::CheckedOut { version: v, .. } if *v == version.name),
            )
            .count()
            + state.working.iter().filter(|w| **w == version.name).count();
        assert_eq!(version.checkouts, checkouts, "{}", version.name);
        for label in &version.labels {
            assert_eq!(state.labels.get(label.as_str()), Some(&version.name));
        }
    }
    for label in LABELS {
        assert_eq!(
            history.select(label),
            state.labels.get(label).map(String::as_str)
        );
    }
    for resource in &state.resources {
        assert!(history.get(resource.version()).is_some(), "{resource:?}");
        if let CheckState::CheckedOut { predecessors, .. } = resource {
            assert!(predecessors.iter().all(|p| history.get(p).is_some()));
        }
    }
}

/// The ancestors of `name` (itself included), by a walk of the
/// predecessors.
fn ancestors(history: &VersionHistory, name: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![name.to_owned()];
    while let Some(name) = pending.pop() {
        if let Some(version) = history.get(&name)
            && seen.insert(name)
        {
            pending.extend(version.predecessors.iter().cloned());
        }
    }
    seen
}

/// The most recently created version in both sets.
fn latest(history: &VersionHistory, a: &BTreeSet<String>, b: &BTreeSet<String>) -> Option<String> {
    history
        .versions()
        .iter()
        .rev()
        .find(|v| a.contains(&v.name) && b.contains(&v.name))
        .map(|v| v.name.clone())
}

/// The graph queries agree with walks of the predecessors.
fn queries(history: &VersionHistory, input: &mut Input<'_>) {
    let (a, b) = (version(input, history), version(input, history));
    let (of_a, of_b) = (ancestors(history, &a), ancestors(history, &b));
    let both = history.get(&a).is_some() && history.get(&b).is_some();
    assert_eq!(history.is_ancestor(&b, &a), of_a.contains(&b));
    assert_eq!(history.is_ancestor(&a, &b), of_b.contains(&a));
    let common = latest(history, &of_a, &of_b);
    assert_eq!(history.common_ancestor(&a, &b), common.as_deref());
    // Every version descends from the root, so two always have one.
    assert_eq!(common.is_some(), both);
    let kind = history.merge_kind(&a, &b);
    if both {
        let expected = if of_a.contains(&b) {
            MergeKind::Ancestor
        } else if of_b.contains(&a) {
            MergeKind::Descendant
        } else {
            MergeKind::Conflict(common.unwrap())
        };
        assert_eq!(kind, Ok(expected));
    } else {
        assert!(kind.is_err());
    }
    let selected: Vec<String> = (0..input.choose(4))
        .map(|_| version(input, history))
        .collect();
    let latest_in = history.latest_in(&selected);
    let expected: Vec<&str> = history
        .versions()
        .iter()
        .map(|v| v.name.as_str())
        .filter(|name| selected.iter().any(|s| s == name))
        .filter(|name| {
            !selected
                .iter()
                .any(|s| s != name && ancestors(history, s).contains(*name))
        })
        .collect();
    assert_eq!(latest_in, expected, "{selected:?}");
}
