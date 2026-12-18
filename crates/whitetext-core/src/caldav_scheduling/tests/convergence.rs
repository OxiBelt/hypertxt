//! The copies of one object converge: an organizer and two attendees
//! change it, each writing `RECURRENCE-ID`s and `EXDATE`s in either form
//! (UTC, or with a `TZID`, RFC 5545 §3.8.4.4), and the messages that the
//! server makes reach every copy, until each attendee sees what the
//! organizer's copy says of them.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::fixtures::MONTREAL;
use super::super::itip::set_property;
use super::super::key::Zones;
use super::super::*;
use super::parse;
use crate::caldav::EvalBudget;
use crate::icalendar::instances::{Source, expand};
use crate::icalendar::tz::Converter;
use crate::icalendar::{Budget, Component, LocalDateTime, Property, Timezones};

const ORG: &str = "mailto:org@x.com";
const A: &str = "mailto:a@x.com";
const B: &str = "mailto:b@x.com";

fn all(_: &str, _: ItipMethod) -> Delivery {
    Delivery::Delivered
}

/// The copies of the calendar users, and a clock.
#[derive(Default)]
struct World {
    copies: BTreeMap<String, Component>,
    clock: i64,
}

impl World {
    fn now(&mut self) -> LocalDateTime {
        self.clock += 60;
        LocalDateTime::from_seconds(1_243_900_000 + self.clock).unwrap()
    }

    fn put(&mut self, who: &str, new: Component) -> Result<(), SchedulingError> {
        let owner = Addresses::new([who]);
        let now = self.now();
        let s = Scheduler::new(&owner, now, "p");
        let old = self.copies.get(who).cloned();
        let out = s.put(old.as_ref(), &new, &mut all, &mut EvalBudget::default())?;
        self.store(who, out.store);
        self.route(out.messages);
        Ok(())
    }

    fn delete(&mut self, who: &str) {
        let owner = Addresses::new([who]);
        let now = self.now();
        let s = Scheduler::new(&owner, now, "p");
        let old = self.copy(who);
        let out = s
            .delete(&old, true, &mut all, &mut EvalBudget::default())
            .unwrap();
        self.store(who, out.store);
        self.route(out.messages);
    }

    fn store(&mut self, who: &str, store: Store) {
        match store {
            Store::Keep => {}
            Store::Delete => {
                self.copies.remove(who);
            }
            Store::Write(c) => {
                self.copies.insert(String::from(who), c);
            }
        }
    }

    /// Delivers `messages`, and those that their delivery makes.
    fn route(&mut self, messages: Vec<SchedulingMessage>) {
        let mut queue: VecDeque<SchedulingMessage> = messages.into();
        let mut delivered = 0;
        while let Some(m) = queue.pop_front() {
            delivered += 1;
            assert!(delivered < 100, "messages without end");
            for r in &m.recipients {
                let owner = Addresses::new([r.as_str()]);
                let now = self.now();
                let s = Scheduler::new(&owner, now, "p");
                let copy = self.copies.get(r.as_str()).cloned();
                let out = s
                    .deliver(
                        copy.as_ref(),
                        &m.calendar,
                        &mut all,
                        &mut EvalBudget::default(),
                    )
                    .unwrap_or_else(|e| panic!("deliver {:?} to {r}: {e}", m.method));
                self.store(r, out.store);
                queue.extend(out.messages);
            }
        }
    }

    fn copy(&self, who: &str) -> Component {
        self.copies.get(who).cloned().unwrap()
    }
}

/// What `cal` says of `who`: by the instant of each instance that lists
/// them, its start, end and their `PARTSTAT`. Each instance once.
fn view(cal: &Component, who: &str) -> BTreeMap<i64, (i64, i64, String)> {
    let zones = Timezones::from_calendar(cal).unwrap();
    let comps: Vec<&Component> = cal
        .components
        .iter()
        .filter(|c| c.name != "VTIMEZONE")
        .collect();
    let e = expand(
        &comps,
        &zones,
        1_200_000_000..1_300_000_000,
        Budget::DEFAULT,
    )
    .unwrap_or_else(|e| panic!("expand: {e:?}\n{}", cal.to_text().unwrap()));
    let mut tz = Converter::new(&zones, 1_000_000);
    let mut out = BTreeMap::new();
    for i in &e.instances {
        let comp = match i.source {
            Source::Master | Source::Range(_) => comps[e.master.unwrap()],
            Source::Override(k) => comps[k],
        };
        let Some(att) = comp
            .properties_named("ATTENDEE")
            .find(|p| same_address(&p.value, who))
        else {
            continue;
        };
        let rid = tz.instant(&i.recurrence_id).unwrap();
        let prev = out.insert(rid, (i.start, i.end, partstat(att)));
        assert!(prev.is_none(), "two instances at {rid}");
    }
    out
}

/// Checks that each attendee's copy says what the organizer's does of
/// them: the same instances at the same times (but those they declined,
/// which their copy may exclude), with the same `PARTSTAT`s.
fn check(w: &World, step: &str) {
    let Some(org) = w.copies.get(ORG) else {
        for who in [A, B] {
            assert!(!w.copies.contains_key(who), "{step}: {who} keeps a copy");
        }
        return;
    };
    for who in [A, B] {
        let o = view(org, who);
        let c = w.copies.get(who).map(|c| view(c, who)).unwrap_or_default();
        let live = |m: &BTreeMap<i64, (i64, i64, String)>| -> BTreeMap<i64, (i64, i64)> {
            m.iter()
                .filter(|(_, v)| v.2 != "DECLINED")
                .map(|(k, v)| (*k, (v.0, v.1)))
                .collect()
        };
        assert_eq!(
            live(&o),
            live(&c),
            "{step}: {who} times diverge\norganizer:\n{}",
            org.to_text().unwrap()
        );
        for (k, v) in &c {
            let ov = o.get(k).map(|x| x.2.as_str());
            assert_eq!(ov, Some(v.2.as_str()), "{step}: {who} PARTSTAT at {k}");
        }
        for (k, v) in &o {
            assert!(
                c.contains_key(k) || v.2 == "DECLINED",
                "{step}: {who} lacks {k}, which the organizer has as {}",
                v.2
            );
        }
    }
}

fn set_partstat(c: &mut Component, rid: Option<&str>, who: &str, value: &str) {
    let comp = c
        .components
        .iter_mut()
        .find(|c| {
            c.name == "VEVENT" && c.property("RECURRENCE-ID").map(|p| p.value.as_str()) == rid
        })
        .unwrap();
    for p in comp.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
        if same_address(&p.value, who) {
            set_parameter(p, "PARTSTAT", value);
        }
    }
}

fn master(c: &mut Component) -> &mut Component {
    c.components
        .iter_mut()
        .find(|c| c.name == "VEVENT" && c.property("RECURRENCE-ID").is_none())
        .unwrap()
}

fn prop(text: &str) -> Property {
    let cal = parse(&format!(
        "BEGIN:VCALENDAR\r\nBEGIN:X\r\n{text}\r\nEND:X\r\nEND:VCALENDAR\r\n"
    ));
    cal.components[0].properties[0].clone()
}

/// The `RECURRENCE-ID` of instance `n` (from 0) of the daily event, in
/// the zone ("tz") or in UTC.
fn rid(form: &str, n: u32) -> String {
    match form {
        "tz" => format!(
            "RECURRENCE-ID;TZID=America/Montreal:2009060{}T150000",
            n + 1
        ),
        _ => format!("RECURRENCE-ID:2009060{}T190000Z", n + 1),
    }
}

/// A `DTSTART` on the day of instance `n` at `hour` in Montreal, in the
/// zone or in UTC.
fn start_line(form: &str, n: u32, hour: u32) -> String {
    match form {
        "tz" => format!(
            "DTSTART;TZID=America/Montreal:2009060{}T{hour:02}0000",
            n + 1
        ),
        _ => format!("DTSTART:2009060{}T{:02}0000Z", n + 1, hour + 4),
    }
}

/// A daily event of five instances at 15:00 in Montreal, its master in
/// the zone or in UTC, organized by `ORG` with `A` and `B`.
fn base(master_form: &str) -> String {
    let (start, end) = match master_form {
        "tz" => (
            "DTSTART;TZID=America/Montreal:20090601T150000",
            "DTEND;TZID=America/Montreal:20090601T160000",
        ),
        _ => ("DTSTART:20090601T190000Z", "DTEND:20090601T200000Z"),
    };
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{MONTREAL}BEGIN:VEVENT\r\nUID:e1\r\n\
         SEQUENCE:0\r\nDTSTAMP:20090601T000000Z\r\n{start}\r\n{end}\r\n\
         RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:s\r\nORGANIZER:{ORG}\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED:{ORG}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:{A}\r\n\
         ATTENDEE;PARTSTAT=NEEDS-ACTION:{B}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

/// An override of `c`'s master for instance `n`, its `RECURRENCE-ID` in
/// `form`, at `hour` (in `start_form`).
fn override_of(c: &mut Component, form: &str, n: u32, start_form: &str, hour: u32) -> Component {
    let mut ov = master(c).clone();
    ov.properties
        .retain(|p| !matches!(p.name.as_str(), "RRULE" | "DTSTART" | "DTEND" | "EXDATE"));
    ov.properties.push(prop(&rid(form, n)));
    ov.properties.push(prop(&start_line(start_form, n, hour)));
    let end = start_line(start_form, n, hour + 1).replace("DTSTART", "DTEND");
    ov.properties.push(prop(&end));
    ov
}

/// One run: the master in `master_form`; the organizer moves instance 2
/// with an override in `move_form`; `B` declines instance 3
/// (`decline_b`: "exdate:<form>" or "override:<form>"); `A` declines the
/// moved instance (`decline_a`: "partstat", by its `PARTSTAT` in the
/// override, "exdate:<form>", or "override:<form>", the override
/// written again in that form); the organizer edits everything, cancels
/// instance 4 with an `EXDATE` in the other form, moves instance 2
/// again, and deletes the event. The copies are checked after each step.
fn scenario(master_form: &str, move_form: &str, decline_b: &str, decline_a: &str) {
    let label = format!("[{master_form} {move_form} {decline_b} {decline_a}]");
    let mut w = World::default();
    w.put(ORG, parse(&base(master_form))).unwrap();
    check(&w, &format!("{label} create"));
    let mut c = w.copy(A);
    set_partstat(&mut c, None, A, "ACCEPTED");
    w.put(A, c).unwrap();
    check(&w, &format!("{label} A accepts"));
    // The organizer moves instance 2 by two hours.
    let mut c = w.copy(ORG);
    let ov = override_of(&mut c, move_form, 1, move_form, 17);
    c.components.push(ov);
    w.put(ORG, c).unwrap();
    check(&w, &format!("{label} organizer moves"));
    // B declines instance 3.
    let mut c = w.copy(B);
    let (how, form) = decline_b.split_once(':').unwrap();
    if how == "exdate" {
        let line = rid(form, 2).replace("RECURRENCE-ID", "EXDATE");
        master(&mut c).properties.push(prop(&line));
    } else {
        let mut ov = override_of(&mut c, form, 2, form, 15);
        for p in ov.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
            if same_address(&p.value, B) {
                set_parameter(p, "PARTSTAT", "DECLINED");
            }
        }
        c.components.push(ov);
    }
    w.put(B, c)
        .unwrap_or_else(|e| panic!("{label} B declines: {e}"));
    check(&w, &format!("{label} B declines"));
    // A declines the moved instance 2.
    let mut c = w.copy(A);
    if decline_a == "partstat" {
        let r = c
            .components
            .iter()
            .find_map(|x| x.property("RECURRENCE-ID"))
            .map(|p| p.value.clone())
            .unwrap();
        set_partstat(&mut c, Some(&r), A, "DECLINED");
    } else if let Some(form) = decline_a.strip_prefix("override:") {
        let at = c
            .components
            .iter()
            .position(|x| x.property("RECURRENCE-ID").is_some())
            .unwrap();
        let mut ov = c.components.remove(at);
        ov.properties.retain(|p| p.name != "RECURRENCE-ID");
        ov.properties.push(prop(&rid(form, 1)));
        // A raised SEQUENCE, which the server does not keep.
        set_property(&mut ov, "SEQUENCE", "9");
        for p in ov.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
            if same_address(&p.value, A) {
                set_parameter(p, "PARTSTAT", "DECLINED");
            }
        }
        c.components.push(ov);
    } else {
        let form = decline_a.split_once(':').unwrap().1;
        c.components
            .retain(|x| x.property("RECURRENCE-ID").is_none());
        let line = rid(form, 1).replace("RECURRENCE-ID", "EXDATE");
        master(&mut c).properties.push(prop(&line));
    }
    w.put(A, c)
        .unwrap_or_else(|e| panic!("{label} A declines: {e}"));
    check(&w, &format!("{label} A declines the moved instance"));
    if decline_a.starts_with("override:") {
        // The override keeps the organizer's SEQUENCE.
        let a = w.copy(A);
        let ov = a
            .components
            .iter()
            .find(|x| x.property("RECURRENCE-ID").is_some())
            .unwrap();
        assert_ne!(ov.property("SEQUENCE").unwrap().value, "9", "{label}");
    }
    // The organizer changes the SUMMARY of everything.
    let mut c = w.copy(ORG);
    for comp in c.components.iter_mut().filter(|c| c.name == "VEVENT") {
        set_property(comp, "SUMMARY", "s2");
    }
    w.put(ORG, c).unwrap();
    check(&w, &format!("{label} organizer edits"));
    // The organizer cancels instance 4 with an EXDATE in the other form.
    let mut c = w.copy(ORG);
    let other = if master_form == "tz" { "utc" } else { "tz" };
    let line = rid(other, 3).replace("RECURRENCE-ID", "EXDATE");
    master(&mut c).properties.push(prop(&line));
    w.put(ORG, c).unwrap();
    check(&w, &format!("{label} organizer cancels instance 4"));
    // The organizer moves instance 2 again.
    let mut c = w.copy(ORG);
    for comp in c.components.iter_mut().filter(|c| {
        c.property("RECURRENCE-ID")
            .is_some_and(|r| r.value.contains("0602"))
    }) {
        comp.properties
            .retain(|p| p.name != "DTSTART" && p.name != "DTEND");
        comp.properties.push(prop(&start_line(move_form, 1, 12)));
        let end = start_line(move_form, 1, 13).replace("DTSTART", "DTEND");
        comp.properties.push(prop(&end));
    }
    w.put(ORG, c).unwrap();
    check(&w, &format!("{label} organizer moves again"));
    w.delete(ORG);
    check(&w, &format!("{label} organizer deletes"));
}

#[test]
fn copies_converge_whatever_the_forms() {
    for master_form in ["tz", "utc"] {
        for move_form in ["tz", "utc"] {
            for decline_b in ["exdate:tz", "exdate:utc", "override:tz", "override:utc"] {
                for decline_a in [
                    "partstat",
                    "exdate:tz",
                    "exdate:utc",
                    "override:tz",
                    "override:utc",
                ] {
                    scenario(master_form, move_form, decline_b, decline_a);
                }
            }
        }
    }
}

#[test]
fn attendee_stamps_are_the_organizers() {
    let mut w = World::default();
    w.put(ORG, parse(&base("tz"))).unwrap();
    let mut c = w.copy(A);
    set_partstat(&mut c, None, A, "ACCEPTED");
    set_property(master(&mut c), "SEQUENCE", "5");
    set_property(master(&mut c), "DTSTAMP", "20300101T000000Z");
    w.put(A, c).unwrap();
    let mut stored = w.copy(A);
    assert_eq!(master(&mut stored).property("SEQUENCE").unwrap().value, "0");
    assert_ne!(
        master(&mut stored).property("DTSTAMP").unwrap().value,
        "20300101T000000Z"
    );
    check(&w, "accepts with its own stamps");
    // A new override in UTC, with a raised SEQUENCE, takes the master's.
    let mut c = w.copy(A);
    let mut ov = override_of(&mut c, "utc", 3, "utc", 15);
    set_property(&mut ov, "SEQUENCE", "9");
    for p in ov.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
        if same_address(&p.value, A) {
            set_parameter(p, "PARTSTAT", "DECLINED");
        }
    }
    c.components.push(ov);
    w.put(A, c).unwrap();
    let stored = w.copy(A);
    let ov = stored
        .components
        .iter()
        .find(|x| x.property("RECURRENCE-ID").is_some())
        .unwrap();
    assert_eq!(ov.property("SEQUENCE").unwrap().value, "0");
    check(&w, "declines with an override");
    // The organizer reschedules the series without the overrides.
    let mut c = w.copy(ORG);
    let m = master(&mut c);
    m.properties
        .retain(|p| p.name != "DTSTART" && p.name != "DTEND");
    m.properties
        .push(prop("DTSTART;TZID=America/Montreal:20090601T160000"));
    m.properties
        .push(prop("DTEND;TZID=America/Montreal:20090601T170000"));
    c.components
        .retain(|x| x.property("RECURRENCE-ID").is_none());
    w.put(ORG, c).unwrap();
    check(&w, "organizer reschedules");
}

#[test]
fn cancels_reach_overrides_in_another_form() {
    let mut w = World::default();
    w.put(ORG, parse(&base("tz"))).unwrap();
    // B accepts, then overrides instance 4 in UTC for its own TRANSP.
    let mut c = w.copy(B);
    set_partstat(&mut c, None, B, "ACCEPTED");
    w.put(B, c).unwrap();
    let mut c = w.copy(B);
    let mut ov = override_of(&mut c, "utc", 3, "utc", 15);
    set_property(&mut ov, "TRANSP", "TRANSPARENT");
    c.components.push(ov);
    w.put(B, c).unwrap();
    check(&w, "B's own override");
    // The organizer cancels instance 4 in the master's form.
    let mut c = w.copy(ORG);
    let line = rid("tz", 3).replace("RECURRENCE-ID", "EXDATE");
    master(&mut c).properties.push(prop(&line));
    w.put(ORG, c).unwrap();
    check(&w, "organizer cancels instance 4");
    let mut copy = w.copy(B);
    assert_eq!(copy.components.len(), 2, "B's override is gone");
    // The copy's master takes the CANCEL's SEQUENCE: the REQUEST before
    // it, delivered late, is ignored rather than bring the instance back.
    let mut org = w.copy(ORG);
    let seq = master(&mut org).property("SEQUENCE").unwrap().value.clone();
    assert_eq!(master(&mut copy).property("SEQUENCE").unwrap().value, seq);
    let stale = parse(&base("tz").replace("PRODID:x\r\n", "PRODID:x\r\nMETHOD:REQUEST\r\n"));
    let owner = Addresses::new([B]);
    let s = Scheduler::new(&owner, w.now(), "p");
    let out = s
        .deliver(Some(&copy), &stale, &mut all, &mut EvalBudget::default())
        .unwrap();
    assert_eq!(out.store, Store::Keep);
}

#[test]
fn cancelled_overrides_raise_the_masters_sequence() {
    // An override at SEQUENCE 5 cancelled by an EXDATE: the master goes
    // to 5 at least, so that the CANCEL (at 5) is not newer than the
    // organizer's next REQUEST.
    let mut w = World::default();
    w.put(ORG, parse(&base("tz"))).unwrap();
    let mut c = w.copy(ORG);
    let mut ov = override_of(&mut c, "tz", 1, "tz", 17);
    set_property(&mut ov, "SEQUENCE", "5");
    c.components.push(ov);
    w.put(ORG, c).unwrap();
    let mut c = w.copy(ORG);
    c.components
        .retain(|x| x.property("RECURRENCE-ID").is_none());
    let line = rid("tz", 1).replace("RECURRENCE-ID", "EXDATE");
    master(&mut c).properties.push(prop(&line));
    w.put(ORG, c).unwrap();
    let mut org = w.copy(ORG);
    let seq = &master(&mut org).property("SEQUENCE").unwrap().value;
    assert!(seq.parse::<i64>().unwrap() >= 5, "{seq}");
    check(&w, "organizer cancels the override");
    // The organizer's next change reaches the attendees.
    let mut c = w.copy(ORG);
    set_property(master(&mut c), "SUMMARY", "s2");
    w.put(ORG, c).unwrap();
    let mut a = w.copy(A);
    assert_eq!(master(&mut a).property("SUMMARY").unwrap().value, "s2");
    check(&w, "organizer edits");
}

/// The `RECURRENCE-ID`s, as the master (`master_lines` in Montreal's
/// calendar) generates them, of the instances that `candidates` name.
fn ids(master_lines: &str, candidates: &[&str]) -> Vec<Option<String>> {
    let cal = parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{MONTREAL}BEGIN:VEVENT\r\nUID:e\r\n\
         DTSTAMP:20090101T000000Z\r\n{master_lines}END:VEVENT\r\nEND:VCALENDAR\r\n"
    ));
    let props: Vec<Property> = candidates.iter().map(|c| prop(c)).collect();
    let mut b = EvalBudget::default();
    let zones = Zones::of(&cal, &mut b).unwrap();
    let mut reader = zones.reader(&b);
    let keys: Vec<_> = props
        .iter()
        .map(|p| reader.key_of(p).unwrap().unwrap())
        .collect();
    reader.done(&mut b).unwrap();
    let master = cal.components.iter().find(|c| c.name == "VEVENT").unwrap();
    let found = instance::instances_of(&zones, master, &keys, &mut b).unwrap();
    keys.iter()
        .map(|k| {
            found.get(k).map(|id| {
                let id = instance::id_property(id);
                let tzid = id.parameter_value("TZID").unwrap_or("");
                format!("{tzid}|{}", id.value)
            })
        })
        .collect()
}

fn some(values: &[&str]) -> Vec<Option<String>> {
    values
        .iter()
        .map(|v| (!v.is_empty()).then(|| String::from(*v)))
        .collect()
}

#[test]
fn instances_match_by_what_names_them() {
    const TZ: &str = "America/Montreal";
    // 02:30 on 2009-03-08 does not exist in Montreal: the instance is at
    // 07:30Z, which 03:30 local names too.
    let master = "DTSTART;TZID=America/Montreal:20090306T023000\r\nRRULE:FREQ=DAILY\r\n";
    let gap = format!("{TZ}|20090308T023000");
    assert_eq!(
        ids(
            master,
            &[
                "RECURRENCE-ID;TZID=America/Montreal:20090308T023000",
                "RECURRENCE-ID:20090308T073000Z",
                "RECURRENCE-ID:20090308T063000Z",
                "RECURRENCE-ID;TZID=America/Montreal:20090308T033000",
            ]
        ),
        some(&[&gap, &gap, "", &gap])
    );
    // 01:30 on 2009-11-01 happens twice: the first.
    let master = "DTSTART;TZID=America/Montreal:20091030T013000\r\nRRULE:FREQ=DAILY\r\n";
    let first = format!("{TZ}|20091101T013000");
    assert_eq!(
        ids(
            master,
            &[
                "RECURRENCE-ID;TZID=America/Montreal:20091101T013000",
                "RECURRENCE-ID:20091101T053000Z",
                "RECURRENCE-ID:20091101T063000Z",
            ]
        ),
        some(&[&first, &first, ""])
    );
    // RDATEs, periods too, in either form, read once for all windows.
    let master = "DTSTART:20090601T190000Z\r\n\
                  RDATE;VALUE=PERIOD:20090610T190000Z/PT1H,20090612T190000Z/20090612T200000Z\r\n\
                  RDATE;TZID=America/Montreal:20090615T150000\r\n";
    assert_eq!(
        ids(
            master,
            &[
                "RECURRENCE-ID;TZID=America/Montreal:20090610T150000",
                "RECURRENCE-ID:20090612T190000Z",
                "RECURRENCE-ID:20090615T190000Z",
                "RECURRENCE-ID:20090601T190000Z",
                "RECURRENCE-ID:20090611T190000Z",
            ]
        ),
        some(&[
            "|20090610T190000Z",
            "|20090612T190000Z",
            &format!("{TZ}|20090615T150000"),
            "|20090601T190000Z",
            "",
        ])
    );
    // A date only names a date, and an excluded one nothing.
    let master = "DTSTART;VALUE=DATE:20090601\r\nRRULE:FREQ=DAILY;COUNT=5\r\n\
                  EXDATE;VALUE=DATE:20090604\r\n";
    assert_eq!(
        ids(
            master,
            &[
                "RECURRENCE-ID;VALUE=DATE:20090603",
                "RECURRENCE-ID:20090603T000000Z",
                "RECURRENCE-ID:20090603T000000",
                "RECURRENCE-ID;VALUE=DATE:20090604",
                "RECURRENCE-ID;VALUE=DATE:20090606",
            ]
        ),
        some(&["|20090603", "", "", "", ""])
    );
    // A floating time only names a floating time.
    let master = "DTSTART:20090601T150000\r\nRRULE:FREQ=DAILY;COUNT=5\r\n";
    assert_eq!(
        ids(
            master,
            &[
                "RECURRENCE-ID:20090602T150000",
                "RECURRENCE-ID:20090602T150000Z",
                "RECURRENCE-ID;TZID=America/Montreal:20090602T150000",
            ]
        ),
        some(&["|20090602T150000", "", ""])
    );
    // An EXDATE date excludes the instance on that day of the master's
    // clock, in either form.
    let master = "DTSTART;TZID=America/Montreal:20090601T230000\r\n\
                  RRULE:FREQ=DAILY;COUNT=5\r\nEXDATE;VALUE=DATE:20090602\r\n";
    assert_eq!(
        ids(
            master,
            &[
                "RECURRENCE-ID;TZID=America/Montreal:20090602T230000",
                "RECURRENCE-ID:20090603T030000Z",
                "RECURRENCE-ID;TZID=America/Montreal:20090603T230000",
            ]
        ),
        some(&["", "", &format!("{TZ}|20090603T230000")])
    );
    // The ends of the range.
    let master = "DTSTART:20090601T190000Z\r\nRRULE:FREQ=YEARLY\r\n";
    assert_eq!(
        ids(
            master,
            &[
                "RECURRENCE-ID:99991231T235959Z",
                "RECURRENCE-ID:00010101T000000Z",
                "RECURRENCE-ID;VALUE=DATE:99991231",
                "RECURRENCE-ID:99990601T190000Z",
            ]
        ),
        some(&["", "", "", "|99990601T190000Z"])
    );
}
