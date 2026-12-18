//! Random flows: an organizer and two attendees change one recurring
//! object in random steps, seeded, every message delivered at once, and
//! after each step every attendee's copy says what the organizer's copy
//! says of them. The steps write `RECURRENCE-ID`s, `EXDATE`s and times in
//! UTC or with a `TZID`; the runs are few, so that the test stays fast,
//! with the seeds of runs that once diverged among them. The other tests
//! here are flows that once diverged, kept as they were found.
//! [`random_ops`](super::random_ops) adds steps and deliveries that fail.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::fixtures::MONTREAL;
use super::super::itip::set_property;
use super::super::*;
use super::parse;
use crate::caldav::EvalBudget;
use crate::caldav::condition::VALID_CALENDAR_OBJECT_RESOURCE;
use crate::icalendar::instances::{Source, expand};
use crate::icalendar::tz::Converter;
use crate::icalendar::{Budget, Component, LocalDateTime, Property, Timezones};

pub(super) const ORG: &str = "mailto:org@x.com";
pub(super) const A: &str = "mailto:a@x.com";
pub(super) const B: &str = "mailto:b@x.com";

fn all(_: &str, _: ItipMethod) -> Delivery {
    Delivery::Delivered
}

/// How a run goes beyond every message delivered at once
/// ([`random_ops`](super::random_ops)).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Config {
    /// The percentage of `REQUEST`s and `CANCEL`s not delivered
    /// ([`Delivery::Unavailable`]); a new object then starts above the
    /// `SEQUENCE` of any before it, as an organizer's client that reuses
    /// a `UID` does, rather than at 0.
    pub(super) fail: u64,
    /// The steps of [`random_ops`](super::random_ops) too.
    pub(super) more: bool,
    /// The organizer's client raises `SEQUENCE` itself, at random.
    pub(super) bumps: bool,
    /// Overrides with `RANGE=THISANDFUTURE`.
    pub(super) ranges: bool,
}

/// The deliveries of a run that fails `fail` percent of the `REQUEST`s
/// and `CANCEL`s, drawn from `state`.
fn deliveries(fail: u64, state: &mut u64) -> impl FnMut(&str, ItipMethod) -> Delivery + '_ {
    move |_: &str, method: ItipMethod| {
        let mut r = Rng(*state);
        let v = r.below(100);
        *state = r.0;
        if method != ItipMethod::Reply && v < fail {
            Delivery::Unavailable
        } else {
            Delivery::Delivered
        }
    }
}

/// A xorshift generator.
pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn below(&mut self, n: u64) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x % n
    }

    /// A form of date-time: with a `TZID` or in UTC.
    pub(super) fn form(&mut self) -> &'static str {
        if self.below(2) == 0 { "tz" } else { "utc" }
    }
}

/// The copies of the calendar users, a clock, the messages delivered by
/// the last step, and the hour (in Montreal) of the series as the copy
/// last changed sees it.
pub(super) struct World {
    pub(super) copies: BTreeMap<String, Component>,
    clock: i64,
    pub(super) log: Vec<String>,
    hour: u64,
    pub(super) config: Config,
    /// The state of the deliveries that fail.
    deliveries: u64,
    /// The objects that the organizer created.
    created: u64,
}

impl World {
    pub(super) fn new() -> Self {
        Self {
            copies: BTreeMap::new(),
            clock: 0,
            log: Vec::new(),
            hour: 15,
            config: Config::default(),
            deliveries: 0x1234_5678_9abc_def1,
            created: 0,
        }
    }

    fn scheduler<'a>(&mut self, owner: &'a Addresses) -> Scheduler<'a> {
        self.clock += 60;
        let now = LocalDateTime::from_seconds(1_243_900_000 + self.clock).unwrap();
        Scheduler::new(owner, now, "p")
    }

    pub(super) fn put(&mut self, who: &str, new: Component) -> Result<(), String> {
        self.try_put(who, new)
            .map_err(|(e, text)| format!("put {who}: {e:?}\n{text}"))
    }

    /// [`put`](Self::put), its error kept apart, with the text put.
    pub(super) fn try_put(
        &mut self,
        who: &str,
        new: Component,
    ) -> Result<(), (SchedulingError, String)> {
        let owner = Addresses::new([who]);
        let s = self.scheduler(&owner);
        let old = self.copies.get(who).cloned();
        let mut state = self.deliveries;
        let mut resolver = deliveries(self.config.fail, &mut state);
        let out = s
            .put(
                old.as_ref(),
                &new,
                &mut resolver,
                &mut EvalBudget::default(),
            )
            .map_err(|e| (e, new.to_text().unwrap()))?;
        drop(resolver);
        self.deliveries = state;
        self.store(who, out.store);
        self.route(out.messages)
            .map_err(|e| (SchedulingError::Exhausted, e))
    }

    fn delete(&mut self, who: &str) -> Result<(), String> {
        let owner = Addresses::new([who]);
        let s = self.scheduler(&owner);
        let old = self.copies.get(who).cloned().unwrap();
        let mut state = self.deliveries;
        let mut resolver = deliveries(self.config.fail, &mut state);
        let out = s
            .delete(&old, true, &mut resolver, &mut EvalBudget::default())
            .map_err(|e| format!("delete {who}: {e:?}"))?;
        drop(resolver);
        self.deliveries = state;
        self.store(who, out.store);
        self.route(out.messages)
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

    fn route(&mut self, messages: Vec<SchedulingMessage>) -> Result<(), String> {
        let mut queue: VecDeque<SchedulingMessage> = messages.into();
        let mut delivered = 0;
        while let Some(m) = queue.pop_front() {
            delivered += 1;
            if delivered > 100 {
                return Err(String::from("messages without end"));
            }
            for r in &m.recipients {
                // The parameters of the server's own stay with it.
                let text = m.calendar.to_text().unwrap();
                if text.contains(SENT_SEQUENCE) {
                    return Err(format!("a message carries {SENT_SEQUENCE}"));
                }
                let owner = Addresses::new([r.as_str()]);
                let s = self.scheduler(&owner);
                let copy = self.copies.get(r.as_str()).cloned();
                let mut state = self.deliveries;
                let mut resolver = deliveries(self.config.fail, &mut state);
                let out = s
                    .deliver(
                        copy.as_ref(),
                        &m.calendar,
                        &mut resolver,
                        &mut EvalBudget::default(),
                    )
                    .map_err(|e| format!("deliver {:?} to {r}: {e:?}\n{text}", m.method))?;
                drop(resolver);
                self.deliveries = state;
                self.log.push(format!("  {:?} -> {r}", m.method));
                self.store(r, out.store);
                queue.extend(out.messages);
            }
        }
        Ok(())
    }

    /// Sets the hour from the master of the copy of `who`, if any.
    pub(super) fn sync_hour(&mut self, who: &str) {
        let Some(m) = self
            .copies
            .get(who)
            .and_then(|c| c.components.iter().find(|c| is_master(c)))
        else {
            return;
        };
        let start = m.property("DTSTART").unwrap();
        let h: u64 = start.value[9..11].parse().unwrap();
        self.hour = if start.parameter_value("TZID").is_some() {
            h
        } else {
            h - 4
        };
    }

    /// The `RECURRENCE-ID` of instance `n` in `form`.
    pub(super) fn rid(&self, form: &str, n: u64) -> String {
        let h = self.hour;
        match form {
            "tz" => format!(
                "RECURRENCE-ID;TZID=America/Montreal:2009060{}T{h:02}0000",
                n + 1
            ),
            _ => format!("RECURRENCE-ID:2009060{}T{:02}0000Z", n + 1, h + 4),
        }
    }

    /// A new override of instance `n` of the master of `c`.
    pub(super) fn override_of(
        &self,
        c: &Component,
        form: &str,
        n: u64,
        start_form: &str,
        hour: u64,
    ) -> Option<Component> {
        let mut ov = c.components.iter().find(|c| is_master(c))?.clone();
        ov.properties.retain(|p| {
            !matches!(
                p.name.as_str(),
                "RRULE" | "DTSTART" | "DTEND" | "EXDATE" | "RDATE"
            )
        });
        ov.properties.push(prop(&self.rid(form, n)));
        ov.properties.push(prop(&start_line(start_form, n, hour)));
        ov.properties.push(prop(
            &start_line(start_form, n, hour + 1).replace("DTSTART", "DTEND"),
        ));
        Some(ov)
    }
}

/// What a copy says of `who`: by the instant of each instance's
/// `RECURRENCE-ID`, its start, end and `PARTSTAT`.
pub(super) type View = BTreeMap<i64, (i64, i64, String)>;

pub(super) fn view(cal: &Component, who: &str) -> Result<View, String> {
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
    .map_err(|e| format!("expand {who}: {e:?}\n{}", cal.to_text().unwrap()))?;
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
        if out.insert(rid, (i.start, i.end, partstat(att))).is_some() {
            return Err(format!("two instances at {rid} for {who}"));
        }
    }
    Ok(out)
}

/// Whether each attendee's copy says what the organizer's says of them:
/// the same instances at the same times (but those declined), and the
/// same `PARTSTAT`s.
pub(super) fn check(w: &World) -> Result<(), String> {
    let Some(org) = w.copies.get(ORG) else {
        for who in [A, B] {
            if w.copies.contains_key(who) {
                return Err(format!("{who} keeps a copy after the organizer's"));
            }
        }
        return Ok(());
    };
    for who in [A, B] {
        let o = view(org, who)?;
        let c = match w.copies.get(who) {
            Some(c) => view(c, who)?,
            None => BTreeMap::new(),
        };
        let live = |m: &View| -> BTreeMap<i64, (i64, i64)> {
            m.iter()
                .filter(|(_, v)| v.2 != "DECLINED")
                .map(|(k, v)| (*k, (v.0, v.1)))
                .collect()
        };
        if live(&o) != live(&c) {
            return Err(format!(
                "{who} times diverge\norg view {:?}\ncopy view {:?}",
                live(&o),
                live(&c)
            ));
        }
        for (k, v) in &c {
            let ov = o.get(k).map(|x| x.2.as_str());
            if ov != Some(v.2.as_str()) {
                return Err(format!("{who} PARTSTAT at {k}: org {ov:?} copy {}", v.2));
            }
        }
        for (k, v) in &o {
            if !c.contains_key(k) && v.2 != "DECLINED" {
                return Err(format!("{who} lacks {k}, organizer has {}", v.2));
            }
        }
    }
    Ok(())
}

pub(super) fn prop(text: &str) -> Property {
    let cal = parse(&format!(
        "BEGIN:VCALENDAR\r\nBEGIN:X\r\n{text}\r\nEND:X\r\nEND:VCALENDAR\r\n"
    ));
    cal.components[0].properties[0].clone()
}

pub(super) fn start_line(form: &str, n: u64, hour: u64) -> String {
    match form {
        "tz" => format!(
            "DTSTART;TZID=America/Montreal:2009060{}T{hour:02}0000",
            n + 1
        ),
        _ => format!("DTSTART:2009060{}T{:02}0000Z", n + 1, hour + 4),
    }
}

/// The organizer's object: a daily series of five at 15:00 in Montreal,
/// its `DTSTART` in `master_form`, inviting `attendees`.
pub(super) fn base(master_form: &str, attendees: &[&str]) -> Component {
    let (start, end) = match master_form {
        "tz" => (
            "DTSTART;TZID=America/Montreal:20090601T150000",
            "DTEND;TZID=America/Montreal:20090601T160000",
        ),
        _ => ("DTSTART:20090601T190000Z", "DTEND:20090601T200000Z"),
    };
    let mut atts = format!("ATTENDEE;PARTSTAT=ACCEPTED:{ORG}\r\n");
    for a in attendees {
        atts.push_str(&format!("ATTENDEE;PARTSTAT=NEEDS-ACTION:{a}\r\n"));
    }
    parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{MONTREAL}BEGIN:VEVENT\r\n\
         UID:e1\r\nSEQUENCE:0\r\nDTSTAMP:20090601T000000Z\r\n{start}\r\n{end}\r\n\
         RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:s\r\nORGANIZER:{ORG}\r\n\
         {atts}END:VEVENT\r\nEND:VCALENDAR\r\n"
    ))
}

pub(super) fn is_master(c: &Component) -> bool {
    c.name == "VEVENT" && c.property("RECURRENCE-ID").is_none()
}

pub(super) fn master(c: &mut Component) -> Option<&mut Component> {
    c.components.iter_mut().find(|c| is_master(c))
}

/// Whether `c` overrides instance `n`, by its date.
pub(super) fn overrides(c: &Component, n: u64) -> bool {
    c.property("RECURRENCE-ID")
        .is_some_and(|r| r.value.contains(&format!("2009060{}", n + 1)))
}

pub(super) fn override_pos(c: &Component, n: u64) -> Option<usize> {
    c.components.iter().position(|x| overrides(x, n))
}

pub(super) fn excluded(c: &Component, n: u64) -> bool {
    c.components.iter().filter(|x| is_master(x)).any(|m| {
        m.properties_named("EXDATE")
            .any(|p| p.value.contains(&format!("2009060{}", n + 1)))
    })
}

pub(super) fn set_att_partstat(comp: &mut Component, who: &str, value: &str) {
    for p in comp.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
        if same_address(&p.value, who) {
            set_parameter(p, "PARTSTAT", value);
        }
    }
}

pub(super) fn has_att(comp: &Component, who: &str) -> bool {
    comp.properties_named("ATTENDEE")
        .any(|p| same_address(&p.value, who))
}

pub(super) fn remove_att(comp: &mut Component, who: &str) {
    comp.properties
        .retain(|p| !(p.name == "ATTENDEE" && same_address(&p.value, who)));
}

pub(super) fn add_att(comp: &mut Component, who: &str) {
    comp.properties
        .push(prop(&format!("ATTENDEE;PARTSTAT=NEEDS-ACTION:{who}")));
}

/// One random step of the organizer; its label, or `None` when it did
/// nothing.
fn organizer_step(
    w: &mut World,
    r: &mut Rng,
    op: u64,
    (n, form, form2, who): (u64, &str, &str, &str),
) -> Result<Option<String>, String> {
    let mut c = w.copies[ORG].clone();
    let label = match op {
        0 => {
            let summary = format!("s{}", r.below(1000));
            for comp in c.components.iter_mut().filter(|c| c.name == "VEVENT") {
                set_property(comp, "SUMMARY", summary.clone());
            }
            String::from("org edits summary")
        }
        1 => {
            if excluded(&c, n) {
                return Ok(None);
            }
            let hour = 8 + r.below(10);
            match override_pos(&c, n) {
                Some(at) => {
                    let comp = &mut c.components[at];
                    comp.properties
                        .retain(|p| p.name != "DTSTART" && p.name != "DTEND");
                    comp.properties.push(prop(&start_line(form2, n, hour)));
                    comp.properties.push(prop(
                        &start_line(form2, n, hour + 1).replace("DTSTART", "DTEND"),
                    ));
                }
                None => {
                    let Some(ov) = w.override_of(&c, form, n, form2, hour) else {
                        return Ok(None);
                    };
                    c.components.push(ov);
                }
            }
            format!("org moves {n} rid={form} start={form2} to {hour}h")
        }
        2 => {
            if excluded(&c, n) {
                return Ok(None);
            }
            c.components.retain(|x| !overrides(x, n));
            let exdate = w.rid(form, n).replace("RECURRENCE-ID", "EXDATE");
            let Some(m) = master(&mut c) else {
                return Ok(None);
            };
            m.properties.push(prop(&exdate));
            format!("org cancels {n} exdate={form}")
        }
        3 => {
            let Some(m) = master(&mut c) else {
                return Ok(None);
            };
            let before = m.properties.len();
            let tag = format!("2009060{}", n + 1);
            m.properties
                .retain(|p| !(p.name == "EXDATE" && p.value.contains(&tag)));
            if m.properties.len() == before {
                return Ok(None);
            }
            format!("org un-cancels {n}")
        }
        4 => {
            let mut changed = false;
            for comp in c.components.iter_mut().filter(|c| c.name == "VEVENT") {
                if !has_att(comp, who) {
                    add_att(comp, who);
                    changed = true;
                }
            }
            if !changed {
                return Ok(None);
            }
            format!("org adds {who} everywhere")
        }
        5 => {
            for comp in c.components.iter_mut() {
                remove_att(comp, who);
            }
            format!("org removes {who} everywhere")
        }
        6 => {
            let at = match override_pos(&c, n) {
                Some(at) => at,
                None => {
                    if excluded(&c, n) {
                        return Ok(None);
                    }
                    let Some(ov) = w.override_of(&c, form, n, form, w.hour) else {
                        return Ok(None);
                    };
                    c.components.push(ov);
                    c.components.len() - 1
                }
            };
            // An attendee taken from a RANGE override would be taken from
            // the instances after it too, which RFC 6638 §3.2.6 leaves
            // them (as the server does not follow RANGE).
            if ranged(&c.components[at]) {
                return Ok(None);
            }
            let comp = &mut c.components[at];
            if has_att(comp, who) {
                remove_att(comp, who);
                format!("org removes {who} from instance {n} (rid={form})")
            } else {
                add_att(comp, who);
                format!("org adds {who} to instance {n} (rid={form})")
            }
        }
        _ if r.below(2) == 0 => {
            let hour = 9 + r.below(8);
            c.components
                .retain(|x| x.property("RECURRENCE-ID").is_none());
            let Some(m) = master(&mut c) else {
                return Ok(None);
            };
            m.properties
                .retain(|p| p.name != "DTSTART" && p.name != "DTEND" && p.name != "EXDATE");
            m.properties.push(prop(&start_line(form, 0, hour)));
            m.properties.push(prop(
                &start_line(form, 0, hour + 1).replace("DTSTART", "DTEND"),
            ));
            format!("org reschedules series to {hour}h form={form}")
        }
        _ => {
            if r.below(3) != 0 {
                return Ok(None);
            }
            w.delete(ORG)?;
            return Ok(Some(String::from("org deletes")));
        }
    };
    if w.config.bumps {
        super::random_ops::bump(&mut c, r);
    }
    w.put(ORG, c)?;
    Ok(Some(label))
}

/// One random step of the attendee `who`; its label, or `None` when it
/// did nothing.
fn attendee_step(
    w: &mut World,
    r: &mut Rng,
    op: u64,
    (n, form, form2, who): (u64, &str, &str, &str),
) -> Result<Option<String>, String> {
    if op == 12 {
        if !w.copies.contains_key(who) || r.below(3) != 0 {
            return Ok(None);
        }
        w.delete(who)?;
        return Ok(Some(format!("{who} deletes its copy")));
    }
    let Some(mut c) = w.copies.get(who).cloned() else {
        return Ok(None);
    };
    let label = match op {
        8 => {
            let value = ["ACCEPTED", "DECLINED", "TENTATIVE"][r.below(3) as usize];
            let Some(m) = master(&mut c) else {
                return Ok(None);
            };
            if !has_att(m, who) {
                return Ok(None);
            }
            set_att_partstat(m, who, value);
            format!("{who} sets master {value}")
        }
        9 | 10 => {
            let value = if op == 9 { "DECLINED" } else { "ACCEPTED" };
            match override_pos(&c, n) {
                Some(at) => {
                    if !has_att(&c.components[at], who) {
                        return Ok(None);
                    }
                    if r.below(2) == 0 {
                        // Its RECURRENCE-ID written again, maybe in the
                        // other form.
                        let id = prop(&w.rid(form, n));
                        let comp = &mut c.components[at];
                        comp.properties.retain(|p| p.name != "RECURRENCE-ID");
                        comp.properties.push(id);
                    }
                    set_att_partstat(&mut c.components[at], who, value);
                    format!("{who} sets override {n} {value} (rid maybe {form})")
                }
                None => {
                    // The times of an instance after a RANGE override are
                    // not the master's, which the new override takes.
                    if excluded(&c, n) || c.components.iter().any(ranged) {
                        return Ok(None);
                    }
                    let Some(mut ov) = w.override_of(&c, form, n, form2, w.hour) else {
                        return Ok(None);
                    };
                    if !has_att(&ov, who) {
                        return Ok(None);
                    }
                    set_att_partstat(&mut ov, who, value);
                    c.components.push(ov);
                    format!("{who} new override {n} {value} rid={form} start={form2}")
                }
            }
        }
        11 => {
            // A decline by EXDATE, its override (if any) removed: not
            // one with a RANGE, which is refused (random_ops).
            if excluded(&c, n) || c.components.iter().any(|x| overrides(x, n) && ranged(x)) {
                return Ok(None);
            }
            c.components.retain(|x| !overrides(x, n));
            let exdate = w.rid(form, n).replace("RECURRENCE-ID", "EXDATE");
            let Some(m) = master(&mut c) else {
                return Ok(None);
            };
            m.properties.push(prop(&exdate));
            format!("{who} exdates {n} form={form}")
        }
        _ => {
            let Some(m) = master(&mut c) else {
                return Ok(None);
            };
            set_property(m, "TRANSP", "TRANSPARENT");
            format!("{who} sets TRANSP")
        }
    };
    w.put(who, c)?;
    Ok(Some(label))
}

/// One random step; its label, or `None` when it did nothing.
fn step(w: &mut World, r: &mut Rng, master_form: &str) -> Result<Option<String>, String> {
    if !w.copies.contains_key(ORG) {
        if r.below(3) == 0 {
            return Ok(None);
        }
        let atts: Vec<&str> = match r.below(3) {
            0 => alloc::vec![A],
            1 => alloc::vec![B],
            _ => alloc::vec![A, B],
        };
        let mut object = base(master_form, &atts);
        w.created += 1;
        if w.config.fail != 0 {
            // Above the revisions of a copy that a CANCEL did not reach.
            let sequence = format!("{}", w.created * 100);
            for comp in object.components.iter_mut().filter(|c| c.name == "VEVENT") {
                set_property(comp, "SEQUENCE", sequence.clone());
            }
        }
        w.put(ORG, object)?;
        return Ok(Some(format!("org creates {atts:?}")));
    }
    let n = r.below(5);
    w.sync_hour(ORG);
    let form = r.form();
    let form2 = r.form();
    let who = if r.below(2) == 0 { A } else { B };
    let op = r.below(if w.config.more { 20 } else { 14 });
    let what = (n, form, form2, who);
    if op >= 14 {
        return super::random_ops::step(w, r, op, what);
    }
    if op < 8 {
        organizer_step(w, r, op, what)
    } else {
        w.sync_hour(who);
        attendee_step(w, r, op, what)
    }
}

/// Runs `steps` random steps from `seed`: the steps and messages, and
/// what diverged, if anything.
fn run(seed: u64, steps: usize) -> Result<(), (Vec<String>, String)> {
    run_with(seed, steps, Config::default())
}

/// Runs `steps` random steps from `seed` as `config` has it: with
/// deliveries that fail, the copies are checked as
/// [`check_fail`](super::random_ops::check_fail) has it, else as
/// [`check`]; and the server's parameters always
/// ([`params`](super::random_ops::params)).
pub(super) fn run_with(
    seed: u64,
    steps: usize,
    config: Config,
) -> Result<(), (Vec<String>, String)> {
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let master_form = r.form();
    let mut w = World::new();
    w.config = config;
    w.deliveries = seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1;
    let mut trail = alloc::vec![format!("seed {seed}, master={master_form}")];
    for _ in 0..steps {
        let label = match step(&mut w, &mut r, master_form) {
            Ok(Some(label)) => label,
            Ok(None) => continue,
            Err(e) => return Err((trail, e)),
        };
        trail.push(label);
        trail.append(&mut w.log);
        let checked = if config.fail == 0 {
            check(&w)
        } else {
            super::random_ops::check_fail(&w)
        };
        checked
            .and_then(|()| super::random_ops::params(&w))
            .map_err(|e| (trail.clone(), e))?;
    }
    Ok(())
}

/// Whether the `RECURRENCE-ID` of `c` has a `RANGE`.
pub(super) fn ranged(c: &Component) -> bool {
    c.property("RECURRENCE-ID")
        .is_some_and(|p| p.parameter("RANGE").is_some())
}

#[test]
fn random_flows_converge() {
    // Seeds of runs that diverged before the fixes they are kept for
    // (replies after a SEQUENCE raised for another attendee, attendee
    // overrides left out of a reply), and a range.
    const DIVERGED: [u64; 9] = [48, 182, 236, 544, 627, 666, 1129, 1702, 1977];
    for seed in (1..=40).chain(DIVERGED) {
        if let Err((trail, e)) = run(seed, 40) {
            panic!("{}\n{e}", trail.join("\n"));
        }
    }
}

fn master_sequence(c: &Component) -> &str {
    c.components
        .iter()
        .find(|c| is_master(c))
        .and_then(|m| m.property("SEQUENCE"))
        .map_or("", |p| p.value.as_str())
}

/// An attendee whom a change of the organizer sends nothing, while it
/// raises the `SEQUENCE` of the master (a `CANCEL` of an instance for
/// another attendee), keeps replying to the revision they hold: the
/// organizer applies the reply (RFC 5546 §2.1.5 orders replies against
/// the attendee's own, not the organizer's latest revision).
#[test]
fn replies_after_a_sequence_raised_for_another_attendee() {
    let mut w = World::new();
    w.put(ORG, base("tz", &[A, B])).unwrap();
    // The organizer removes B from instance 4, then A.
    let mut c = w.copies[ORG].clone();
    let mut ov = w.override_of(&c, "tz", 4, "tz", 15).unwrap();
    remove_att(&mut ov, B);
    c.components.push(ov);
    w.put(ORG, c).unwrap();
    let mut c = w.copies[ORG].clone();
    let at = override_pos(&c, 4).unwrap();
    remove_att(&mut c.components[at], A);
    w.log.clear();
    w.put(ORG, c).unwrap();
    // A gets a CANCEL, B nothing. The CANCEL that B got first raised its
    // master to 1, but left its other instances as at 0: the organizer's
    // copy notes that B holds revision 0.
    assert_eq!(w.log, ["  Cancel -> mailto:a@x.com"]);
    assert_eq!(master_sequence(&w.copies[ORG]), "2");
    assert_eq!(master_sequence(&w.copies[B]), "1");
    let org = w.copies[ORG].components.iter().find(|c| is_master(c));
    let held = org
        .unwrap()
        .properties_named("ATTENDEE")
        .find(|p| p.value == B)
        .and_then(|p| p.parameter_value(SENT_SEQUENCE));
    assert_eq!(held, Some("0"));
    check(&w).unwrap();
    // B accepts.
    let mut c = w.copies[B].clone();
    set_att_partstat(master(&mut c).unwrap(), B, "ACCEPTED");
    w.put(B, c).unwrap();
    check(&w).unwrap();
    // A client's value of the parameter is not the server's.
    let mut c = w.copies[ORG].clone();
    for p in master(&mut c).unwrap().properties.iter_mut() {
        if p.name == "ATTENDEE" && p.value == A {
            set_parameter(p, SENT_SEQUENCE, "9");
        }
    }
    w.put(ORG, c).unwrap();
    let org = w.copies[ORG].to_text().unwrap();
    assert_eq!(org.matches(SENT_SEQUENCE).count(), 1, "{org}");
}

/// An attendee's own override with the master's `PARTSTAT` sends no
/// reply; when the master's then changes, the reply carries the override
/// too, which the organizer's copy would otherwise give the new status.
#[test]
fn own_overrides_reply_when_the_master_changes() {
    let mut w = World::new();
    w.put(ORG, base("tz", &[A])).unwrap();
    let mut c = w.copies[A].clone();
    set_att_partstat(master(&mut c).unwrap(), A, "DECLINED");
    w.put(A, c).unwrap();
    let mut c = w.copies[A].clone();
    let mut ov = w.override_of(&c, "tz", 1, "tz", 15).unwrap();
    set_att_partstat(&mut ov, A, "DECLINED");
    c.components.push(ov);
    w.log.clear();
    w.put(A, c).unwrap();
    assert!(w.log.is_empty(), "{:?}", w.log);
    let mut c = w.copies[A].clone();
    set_att_partstat(master(&mut c).unwrap(), A, "ACCEPTED");
    w.put(A, c).unwrap();
    check(&w).unwrap();
    assert_eq!(view(&w.copies[ORG], A).unwrap().len(), 5);
}

/// The organizer's object of `body`: a floating daily series of five at
/// 15:00, inviting A, and the components `body`.
fn floating(body: &str) -> Component {
    let att = format!("ORGANIZER:{ORG}\r\nATTENDEE:{ORG}\r\nATTENDEE:{A}\r\n");
    parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{MONTREAL}BEGIN:VEVENT\r\n\
         UID:e1\r\nSEQUENCE:0\r\nDTSTAMP:20090601T000000Z\r\n\
         DTSTART:20090601T150000\r\nDTEND:20090601T160000\r\n\
         RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:s\r\n{att}END:VEVENT\r\n{}\
         END:VCALENDAR\r\n",
        body.replace("{att}", &att)
    ))
}

/// A floating master whose override is in UTC at the same reading (or
/// with a `TZID`) is refused: an expansion takes both for one instance,
/// so that a reply in the floating form, which the master generates,
/// would make a second override, and the object could not be expanded.
/// A reply in a form that the master does not generate names no
/// instance.
#[test]
fn overrides_take_the_form_of_the_master() {
    let owner = Addresses::new([ORG]);
    let now = LocalDateTime::from_seconds(1_243_900_000).unwrap();
    let s = Scheduler::new(&owner, now, "p");
    let refused = Err(SchedulingError::Precondition(
        VALID_CALENDAR_OBJECT_RESOURCE,
    ));
    for id in [
        "RECURRENCE-ID:20090602T150000Z",
        "RECURRENCE-ID;TZID=America/Montreal:20090602T110000",
        "RECURRENCE-ID;VALUE=DATE:20090602",
    ] {
        let org = floating(&format!(
            "BEGIN:VEVENT\r\nUID:e1\r\nSEQUENCE:0\r\n\
             DTSTAMP:20090601T000000Z\r\n{id}\r\nDTSTART:20090602T170000\r\n\
             DTEND:20090602T180000\r\nSUMMARY:s\r\n{{att}}END:VEVENT\r\n"
        ));
        let budget = &mut EvalBudget::default();
        assert_eq!(s.put(None, &org, &mut all, budget).map(|_| ()), refused);
        let limits = Limits::DEFAULT;
        let classified = classify(&org, &owner, &limits, budget);
        assert_eq!(classified.map(|_| ()), refused);
    }
    // In the master's form, the override takes the replies, and the
    // reply in UTC names no instance.
    let org = floating(
        "BEGIN:VEVENT\r\nUID:e1\r\nSEQUENCE:0\r\nDTSTAMP:20090601T000000Z\r\n\
         RECURRENCE-ID:20090602T150000\r\nDTSTART:20090602T170000\r\n\
         DTEND:20090602T180000\r\nSUMMARY:s\r\n{att}END:VEVENT\r\n",
    );
    let reply = |id: &str| {
        parse(&format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REPLY\r\n\
             BEGIN:VEVENT\r\nUID:e1\r\nSEQUENCE:0\r\nDTSTAMP:20090601T010000Z\r\n\
             {id}\r\nORGANIZER:{ORG}\r\nATTENDEE;PARTSTAT=DECLINED:{A}\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        ))
    };
    let budget = &mut EvalBudget::default();
    let utc = reply("RECURRENCE-ID:20090602T150000Z");
    let out = s.deliver(Some(&org), &utc, &mut all, budget).unwrap();
    assert_eq!(out.store, Store::Keep);
    let same = reply("RECURRENCE-ID:20090602T150000");
    let out = s.deliver(Some(&org), &same, &mut all, budget).unwrap();
    let Store::Write(stored) = out.store else {
        panic!("kept");
    };
    assert_eq!(stored.components.len(), org.components.len());
    let declined = view(&stored, A).unwrap();
    assert_eq!(declined.values().filter(|v| v.2 == "DECLINED").count(), 1);
}

/// A second override of one instance, in another form, is refused by
/// [`attendee_change_allowed`] as by a `PUT`, rather than left unchecked.
#[test]
fn duplicate_overrides_are_refused_everywhere() {
    let w = World::new();
    let old = base("tz", &[A]);
    let mut new = old.clone();
    let mut ov1 = w.override_of(&new, "tz", 1, "tz", 15).unwrap();
    set_att_partstat(&mut ov1, A, "DECLINED");
    let mut ov2 = w.override_of(&new, "utc", 1, "utc", 3).unwrap();
    set_property(&mut ov2, "SUMMARY", "attendee rewrote this");
    new.components.push(ov1);
    new.components.push(ov2);
    let owner = Addresses::new([A]);
    let refused = Err(SchedulingError::Precondition(
        VALID_CALENDAR_OBJECT_RESOURCE,
    ));
    let budget = &mut EvalBudget::default();
    assert_eq!(attendee_change_allowed(&old, &new, &owner, budget), refused);
    let merged = merge_attendee_changes(&old, &new, &owner, budget);
    assert_eq!(merged.map(|_| ()), refused);
    let now = LocalDateTime::from_seconds(1_243_900_000).unwrap();
    let s = Scheduler::new(&owner, now, "p");
    let put = s.put(Some(&old), &new, &mut all, budget).map(|_| ());
    assert_eq!(put, refused);
}
