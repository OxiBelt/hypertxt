//! More random flows ([`random_flows`](super::random_flows)): the
//! organizer removes overrides, edits one instance, has its client strip
//! or forge the server's parameters, raise `SEQUENCE` itself or mark an
//! override `RANGE=THISANDFUTURE`; an attendee removes an override (to
//! take back its status) or marks one `RANGE=THISANDFUTURE` (refused);
//! and deliveries fail at a fixed rate. The parameters are fixed, the
//! runs few, so that the test stays fast.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::condition::ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE;
use super::super::itip::set_property;
use super::super::*;
use super::random_flows::{
    A, B, Config, ORG, Rng, World, has_att, is_master, master, override_pos, overrides, ranged,
    run_with, view,
};
use crate::icalendar::instances::{Source, expand};
use crate::icalendar::tz::Converter;
use crate::icalendar::{Budget, Component, Timezones};

/// The organizer's client raises the `SEQUENCE` of every component, one
/// time in two.
pub(super) fn bump(c: &mut Component, r: &mut Rng) {
    if r.below(2) != 0 {
        return;
    }
    for comp in c.components.iter_mut().filter(|c| c.name == "VEVENT") {
        let n = sequence_of(comp);
        set_property(comp, "SEQUENCE", format!("{}", n + 1));
    }
}

fn sequence_of(c: &Component) -> i64 {
    c.property("SEQUENCE")
        .map_or(0, |p| p.value.trim().parse().unwrap_or(0))
}

/// One random step of the operations 14 to 19; its label, or `None` when
/// it did nothing.
pub(super) fn step(
    w: &mut World,
    r: &mut Rng,
    op: u64,
    (n, _, _, who): (u64, &str, &str, &str),
) -> Result<Option<String>, String> {
    if matches!(op, 17 | 18) {
        return attendee_step(w, op, n, who);
    }
    let mut c = w.copies[ORG].clone();
    let label = match op {
        14 => {
            let before = c.components.len();
            c.components.retain(|x| !overrides(x, n));
            if before == c.components.len() {
                return Ok(None);
            }
            format!("org removes override {n}")
        }
        15 => {
            let forge = r.below(3);
            for comp in c.components.iter_mut() {
                for p in comp.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
                    p.parameters.retain(|q| !q.name.starts_with("X-"));
                    match forge {
                        1 => set_parameter(p, SENT_SEQUENCE, "-7"),
                        2 => set_parameter(p, "x-whitetext-sent-sequence", "999"),
                        _ => {}
                    }
                }
            }
            format!("org client strips X- parameters (forge {forge})")
        }
        16 => {
            let Some(at) = override_pos(&c, n) else {
                return Ok(None);
            };
            // Only an override that lists the master's attendees: one that
            // does not would take them from the instances after it, which
            // RFC 6638 §3.2.6 does not say, nor the server follow.
            let m = c.components.iter().find(|x| is_master(x));
            let same = m.is_some_and(|m| {
                [A, B]
                    .iter()
                    .all(|x| has_att(m, x) == has_att(&c.components[at], x))
            });
            if !w.config.ranges || !same {
                return Ok(None);
            }
            let comp = &mut c.components[at];
            for p in comp
                .properties
                .iter_mut()
                .filter(|p| p.name == "RECURRENCE-ID")
            {
                set_parameter(p, "RANGE", "THISANDFUTURE");
            }
            set_property(comp, "SUMMARY", "tf");
            format!("org marks override {n} THISANDFUTURE")
        }
        _ => {
            let summary = format!("x{}", r.below(1000));
            match override_pos(&c, n) {
                Some(at) => set_property(&mut c.components[at], "SUMMARY", summary),
                None => {
                    let Some(m) = master(&mut c) else {
                        return Ok(None);
                    };
                    set_property(m, "SUMMARY", summary);
                }
            }
            format!("org edits summary of {n} only")
        }
    };
    if w.config.bumps {
        bump(&mut c, r);
    }
    w.put(ORG, c)?;
    Ok(Some(label))
}

/// The attendee `who` removes its override of instance `n` (op 17), or
/// marks it `RANGE=THISANDFUTURE` (op 18, refused).
fn attendee_step(w: &mut World, op: u64, n: u64, who: &str) -> Result<Option<String>, String> {
    let Some(mut c) = w.copies.get(who).cloned() else {
        return Ok(None);
    };
    let label = if op == 17 {
        let before = c.components.len();
        c.components.retain(|x| !overrides(x, n));
        // Removing the last one removes the object, as a DELETE does.
        if before == c.components.len() || !c.components.iter().any(|x| x.name == "VEVENT") {
            return Ok(None);
        }
        format!("{who} removes override {n}")
    } else {
        if !w.config.ranges {
            return Ok(None);
        }
        let Some(at) = override_pos(&c, n) else {
            return Ok(None);
        };
        if ranged(&c.components[at]) {
            return Ok(None);
        }
        for p in c.components[at]
            .properties
            .iter_mut()
            .filter(|p| p.name == "RECURRENCE-ID")
        {
            set_parameter(p, "RANGE", "THISANDFUTURE");
        }
        format!("{who} marks override {n} THISANDFUTURE")
    };
    match w.try_put(who, c) {
        Ok(()) if op == 18 => Err(format!("{label}: accepted")),
        Ok(()) => Ok(Some(label)),
        Err((SchedulingError::Precondition(name), _))
            if op == 18 && name == ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE =>
        {
            Ok(Some(format!("{label}: refused")))
        }
        Err((e, text)) => Err(format!("{label}: {e:?}\n{text}")),
    }
}

/// The instant of the `RECURRENCE-ID` of `c`, in the zones of `cal`.
fn rid_instant(cal: &Component, c: &Component) -> Option<i64> {
    let zones = Timezones::from_calendar(cal).unwrap();
    let mut tz = Converter::new(&zones, 1_000_000);
    let v = c.property("RECURRENCE-ID")?.date_or_date_time().ok()?;
    tz.instant(&v).ok()
}

/// The server's parameter: at most one on an `ATTENDEE`, only in the
/// organizer's copy, below the component's `SEQUENCE`; and, when every
/// message is delivered, the revision that it notes is never above what
/// the attendee's copy holds (else the attendee's replies to what it
/// holds would be dropped).
pub(super) fn params(w: &World) -> Result<(), String> {
    for (who, c) in &w.copies {
        for comp in c.components.iter().filter(|c| c.name == "VEVENT") {
            for p in comp.properties_named("ATTENDEE") {
                let found = p
                    .parameters
                    .iter()
                    .filter(|q| q.name.eq_ignore_ascii_case(SENT_SEQUENCE))
                    .count();
                if found == 0 {
                    continue;
                }
                if who != ORG {
                    return Err(format!("{who}'s copy carries {SENT_SEQUENCE}"));
                }
                if found > 1 {
                    return Err(format!("{found} {SENT_SEQUENCE} on {}", p.value));
                }
                let v: i64 = p
                    .parameter_value(SENT_SEQUENCE)
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| String::from("a value that is not a number"))?;
                if v >= sequence_of(comp) {
                    return Err(format!("{SENT_SEQUENCE}={v} not below the SEQUENCE"));
                }
            }
        }
    }
    let Some(org) = w.copies.get(ORG).filter(|_| w.config.fail == 0) else {
        return Ok(());
    };
    for who in [A, B] {
        let Some(copy) = w.copies.get(who) else {
            continue;
        };
        let own_master = copy.components.iter().find(|c| is_master(c));
        let held_view = view(copy, who)?;
        for comp in org.components.iter().filter(|c| c.name == "VEVENT") {
            let Some(att) = comp
                .properties_named("ATTENDEE")
                .find(|p| same_address(&p.value, who))
            else {
                continue;
            };
            let held = att
                .parameter_value(SENT_SEQUENCE)
                .and_then(|v| v.parse::<i64>().ok())
                .map_or(sequence_of(comp), |h| h.min(sequence_of(comp)));
            let mine = match rid_instant(org, comp) {
                None => own_master,
                Some(k) if !held_view.contains_key(&k) => None,
                Some(k) => copy
                    .components
                    .iter()
                    .find(|c| c.name == "VEVENT" && rid_instant(copy, c) == Some(k))
                    .or(own_master),
            };
            let Some(mine) = mine.filter(|m| has_att(m, who)) else {
                continue;
            };
            if sequence_of(mine) < held {
                return Err(format!(
                    "{who} holds SEQUENCE {} of a component that the organizer's \
                     copy says it holds at {held}",
                    sequence_of(mine)
                ));
            }
        }
    }
    Ok(())
}

/// How each instance of `cal` is made, by the instant of its
/// `RECURRENCE-ID`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Made {
    Master,
    Override,
    Range,
}

fn made(cal: &Component) -> BTreeMap<i64, Made> {
    let zones = Timezones::from_calendar(cal).unwrap();
    let comps: Vec<&Component> = cal
        .components
        .iter()
        .filter(|c| c.name != "VTIMEZONE")
        .collect();
    let window = 1_200_000_000..1_300_000_000;
    let e = expand(&comps, &zones, window, Budget::DEFAULT).unwrap();
    let mut tz = Converter::new(&zones, 1_000_000);
    e.instances
        .iter()
        .map(|i| {
            let how = match i.source {
                Source::Master => Made::Master,
                Source::Override(_) => Made::Override,
                Source::Range(_) => Made::Range,
            };
            (tz.instant(&i.recurrence_id).unwrap(), how)
        })
        .collect()
}

/// With deliveries that fail: the organizer's copy never gives an
/// attendee a reply (`ACCEPTED`, `TENTATIVE`) for times that the
/// attendee's copy does not have, but where the organizer's copy alone
/// changed the instance's times without a reschedule of its component,
/// and the `REQUEST` that said so did not reach the attendee: an
/// override removed (its instance takes the master's times and status
/// again, which another attendee's reply may then write in an override)
/// or the instances after a `RANGE=THISANDFUTURE` override (which the
/// server does not follow).
pub(super) fn check_fail(w: &World) -> Result<(), String> {
    let Some(org) = w.copies.get(ORG) else {
        return Ok(());
    };
    let org_made = made(org);
    for who in [A, B] {
        let Some(copy) = w.copies.get(who) else {
            continue;
        };
        let copy_made = made(copy);
        let o = view(org, who)?;
        let c = view(copy, who)?;
        for (k, v) in &o {
            if v.2 != "ACCEPTED" && v.2 != "TENTATIVE" {
                continue;
            }
            // At the master's times in the organizer's copy (generated,
            // or an override that the server made from a reply), moved
            // in the attendee's.
            let reverted = v.0 == *k && copy_made.get(k).is_some_and(|m| *m != Made::Master);
            if reverted || org_made.get(k) == Some(&Made::Range) {
                continue;
            }
            if let Some(x) = c.get(k)
                && (x.0, x.1) != (v.0, v.1)
            {
                return Err(format!(
                    "{who} {} at {k} in the organizer's copy for {:?}, the \
                     attendee's copy holds {:?} ({})",
                    v.2,
                    (v.0, v.1),
                    (x.0, x.1),
                    x.2
                ));
            }
        }
    }
    Ok(())
}

/// Runs the seeds `seeds` of `steps` steps with `config`, and panics with
/// the steps of the first that diverges.
fn runs(seeds: impl Iterator<Item = u64>, steps: usize, config: Config) {
    for seed in seeds {
        if let Err((trail, e)) = run_with(seed, steps, config) {
            panic!("{config:?}\n{}\n{e}", trail.join("\n"));
        }
    }
}

#[test]
fn random_flows_with_more_steps_converge() {
    let more = Config {
        more: true,
        ..Config::default()
    };
    runs(1..=18, 40, more);
    runs(
        1..=10,
        40,
        Config {
            bumps: true,
            ranges: true,
            ..more
        },
    );
}

#[test]
fn random_flows_with_failed_deliveries_stay_apart() {
    let config = Config {
        fail: 20,
        more: true,
        ..Config::default()
    };
    runs(1..=12, 40, config);
    runs(
        1..=10,
        40,
        Config {
            fail: 50,
            bumps: true,
            ranges: true,
            ..config
        },
    );
}
