//! How common a network is on this PC — rarity triage for UNKNOWN
//! (DETECTION_BATCH1_PLAN §7 "rarity / prevalence").
//!
//! A program's own habits (`behavior.rs`) say nothing about a program that is
//! new — which is exactly where UNKNOWN rows pile up. This keeps the PC-wide
//! view: for each network (AS number), which programs used it and on how many
//! days. The evidence ledger then states one of two facts:
//!
//! - **new here** — no program on this PC used the network before this
//!   connection (−10: it sorts up, it isn't an accusation);
//! - **common here** — several programs, or many days (weight 0: common is
//!   not safe, so it never makes anything more trusted).
//!
//! Nothing is claimed until the store has watched `LEARN_DAYS` days: on a
//! fresh install every network would read as "new". Bounded: at most
//! `MAX_NETS` networks, `MAX_PROGRAMS` names and `MAX_DAYS` days each.
//! Persisted to `data/prevalence.json` (atomic writes; a damaged file is
//! quarantined, not wiped).
//!
//! **Publishers' networks (BATCH4 I-1, the learning half of C4).** For each
//! publisher of signed, long-known programs: the networks its programs use,
//! and on how many days. A signature is not a pass, and a hijacked signed
//! program that beacons daily would teach itself a "usual" network — so this
//! never weighs *for* a connection. "Usual for the publisher" is a stated
//! fact (weight 0); a network none of a mature publisher's programs used before
//! is what it is for (see `PubNet::NewToPublisher`). Bounded: `MAX_PUBLISHERS`
//! × `MAX_PUB_NETS`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::process_resolver::is_placeholder_name;

/// Days the store must have watched (days the app ran, not calendar days)
/// before "new here" is said.
pub const LEARN_DAYS: usize = 3;
/// A first sighting this close before the connection counts as "this one".
const NEW_SLACK_SECS: f64 = 120.0;
const MAX_NETS: usize = 8192;
const MAX_PROGRAMS: usize = 8;
const MAX_DAYS: usize = 30;
/// "Common here": this many programs, or this many days.
const COMMON_PROGRAMS: usize = 3;
const COMMON_DAYS: usize = 7;
const SAVE_THROTTLE_SECS: f64 = 30.0;
const MAX_PUBLISHERS: usize = 512;
const MAX_PUB_NETS: usize = 64;
/// A publisher's set is "mature" after this many days with this many networks.
pub const PUB_MATURE_DAYS: u16 = 7;
pub const PUB_MATURE_NETS: usize = 3;
/// A network is "usual" for a publisher after this many earlier days.
pub const PUB_USUAL_DAYS: u16 = 3;

/// What one publisher's history says about a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PubNet {
    /// Its programs used it on `days` days.
    Usual { days: u16 },
    /// A mature publisher (`nets` networks over `days` days) never used it.
    NewToPublisher { nets: usize, days: u16 },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PubSeen {
    /// Distinct days any of its programs connected, and the last one.
    days:     u16,
    last_day: u32,
    /// AS number → (days used, last day used).
    #[serde(default)]
    nets:     HashMap<u32, (u16, u32)>,
    /// Networks first used after this publisher's history matured: they stay
    /// "new to the publisher" for good — a hijacked program beaconing daily
    /// can't make its own network usual.
    #[serde(default)]
    late:     std::collections::HashSet<u32>,
}

/// What this PC's history says about one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spread {
    /// No program used it before this connection.
    New,
    /// Used by `programs` programs (capped) on `days` days (capped).
    Common { programs: usize, days: usize },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NetSeen {
    first:    f64,
    last:     f64,
    /// Distinct UTC day numbers, newest last.
    #[serde(default)]
    days:     Vec<u32>,
    /// Lower-case program names, first seen first.
    #[serde(default)]
    programs: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct PrevalenceFile {
    /// When the store began (UNIX seconds).
    #[serde(default)]
    since: f64,
    /// The first `LEARN_DAYS` UTC days it saw any connection.
    #[serde(default)]
    watched: Vec<u32>,
    #[serde(default)]
    nets:  HashMap<u32, NetSeen>,
    /// Publisher (as signed) → its programs' networks.
    #[serde(default)]
    publishers: HashMap<String, PubSeen>,
}

pub struct Prevalence {
    path:      PathBuf,
    since:     f64,
    watched:   Vec<u32>,
    nets:      HashMap<u32, NetSeen>,
    publishers: HashMap<String, PubSeen>,
    dirty:     bool,
    last_save: f64,
    /// The file exists but couldn't be read: never overwrite it this session.
    keep_file: bool,
}

fn day_of(t: f64) -> u32 { (t.max(0.0) / 86_400.0) as u32 }

impl PubSeen {
    /// Days its programs connected before `today` (today's own use never
    /// counts). The one maturity day test, for learning and judging alike.
    fn days_before(&self, today: u32) -> u16 {
        if self.last_day == today { self.days.saturating_sub(1) } else { self.days }
    }

    /// The network to drop when the table is full: late networks first, then
    /// ones not yet usual, and a usual one only when nothing else is left —
    /// a hijacked program flooding new networks can't push out the
    /// publisher's history (BATCH4 audit #23). Oldest, then least used, then
    /// lowest number (deterministic).
    fn evictee(&self) -> Option<u32> {
        self.nets.iter()
            .min_by_key(|(a, v)| {
                let tier = if self.late.contains(*a) { 0 } else if v.0 < PUB_USUAL_DAYS { 1 } else { 2 };
                (tier, v.1, v.0, **a)
            })
            .map(|(a, _)| *a)
    }
}

/// The AS number in a GeoIP ASN string ("AS15169 Google LLC" → 15169).
pub fn as_number(asn: &str) -> Option<u32> {
    let t = asn.trim();
    let t = t.strip_prefix("AS").or_else(|| t.strip_prefix("as")).unwrap_or(t);
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok().filter(|&n| n != 0)
}

impl Prevalence {
    pub fn new(data_dir: &Path, now: f64) -> Self {
        let path = data_dir.join("prevalence.json");
        let mut keep_file = false;
        let file = match fs::read(&path) {
            Ok(b) => serde_json::from_slice::<PrevalenceFile>(&b).unwrap_or_else(|_| {
                // Damaged: set aside (not wiped), then start again.
                if crate::utils::fsx::quarantine(&path).is_none() { keep_file = true; }
                PrevalenceFile::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PrevalenceFile::default(),
            // Locked or unreadable (an antivirus scan…): work in memory, keep the file.
            Err(_) => { keep_file = true; PrevalenceFile::default() }
        };
        let fresh = file.since <= 0.0;
        Self { path, since: if fresh { now } else { file.since }, watched: file.watched, nets: file.nets,
               publishers: file.publishers, dirty: fresh, last_save: 0.0, keep_file }
    }

    /// A signed, long-known program of `publisher` used network `asn` at `now`.
    pub fn observe_publisher(&mut self, publisher: &str, asn: u32, now: f64) {
        let key = publisher.trim().to_ascii_lowercase();
        if asn == 0 || key.is_empty() { return; }
        if !self.publishers.contains_key(&key) && self.publishers.len() >= MAX_PUBLISHERS {
            if let Some(old) = self.publishers.iter().min_by_key(|(_, p)| p.last_day).map(|(k, _)| k.clone()) {
                self.publishers.remove(&old);
            }
        }
        let day = day_of(now);
        let p = self.publishers.entry(key).or_default();
        // Days only move forward (a clock set back doesn't recount a day).
        if day > p.last_day { p.days = p.days.saturating_add(1); p.last_day = day; self.dirty = true; }
        if !p.nets.contains_key(&asn) && p.nets.len() >= MAX_PUB_NETS {
            if let Some(old) = p.evictee() { p.nets.remove(&old); p.late.remove(&old); }
        }
        if !p.nets.contains_key(&asn) {
            // Late networks count toward maturity here (more get marked late:
            // the safe direction); `publisher_net` leaves them out of its count.
            let mature = p.days_before(day) >= PUB_MATURE_DAYS
                && p.nets.values().filter(|v| v.0 >= PUB_USUAL_DAYS).count() >= PUB_MATURE_NETS;
            if mature { p.late.insert(asn); }
        }
        let n = p.nets.entry(asn).or_insert((0, 0));
        if day > n.1 { n.0 = n.0.saturating_add(1); n.1 = day; self.dirty = true; }
        let nets = &p.nets;
        p.late.retain(|a| nets.contains_key(a));
    }

    /// What `publisher`'s history says about `asn` (None: nothing yet).
    /// Judged against the history *before* today, so the connection being
    /// judged never vouches for itself.
    pub fn publisher_net(&self, publisher: &str, asn: u32, now: f64) -> Option<PubNet> {
        let p = self.publishers.get(&publisher.trim().to_ascii_lowercase())?;
        let today = day_of(now);
        match p.nets.get(&asn) {
            Some(&(days, last)) => {
                // Days before today: a network a program only just started
                // using (a hijacked one beaconing daily) stays "new" for its
                // first `PUB_USUAL_DAYS` days rather than vouching for itself.
                let before = if last == today { days.saturating_sub(1) } else { days };
                if before >= PUB_USUAL_DAYS && !p.late.contains(&asn) { return Some(PubNet::Usual { days: before }); }
            }
            None => {}
        }
        let nets = p.nets.iter().filter(|(a, v)| **a != asn && v.0 >= PUB_USUAL_DAYS && !p.late.contains(a)).count();
        let days = p.days_before(today);
        (days >= PUB_MATURE_DAYS && nets >= PUB_MATURE_NETS).then_some(PubNet::NewToPublisher { nets, days })
    }

    /// `program` used network `asn` at `now`.
    pub fn observe(&mut self, asn: u32, program: &str, now: f64) {
        if asn == 0 || is_placeholder_name(program) { return; }
        if !self.nets.contains_key(&asn) && self.nets.len() >= MAX_NETS {
            // Full: forget the network nobody has used for longest.
            if let Some(old) = self.nets.iter().min_by(|a, b| a.1.last.total_cmp(&b.1.last)).map(|(k, _)| *k) {
                self.nets.remove(&old);
            }
        }
        let day = day_of(now);
        if self.watched.len() < LEARN_DAYS && !self.watched.contains(&day) { self.watched.push(day); self.dirty = true; }
        let mut added = !self.nets.contains_key(&asn);
        let n = self.nets.entry(asn).or_insert_with(|| NetSeen { first: now, last: now, ..Default::default() });
        // `last` alone (every connection) doesn't make the store worth saving.
        n.last = n.last.max(now);
        if n.days.last() != Some(&day) && !n.days.contains(&day) {
            n.days.push(day);
            if n.days.len() > MAX_DAYS { n.days.remove(0); }
            added = true;
        }
        let p = program.to_ascii_lowercase();
        if n.programs.len() < MAX_PROGRAMS && !n.programs.contains(&p) { n.programs.push(p); added = true; }
        if added { self.dirty = true; }
    }

    /// The fact for a connection to `asn` first seen at `conn_first_seen`.
    /// None: nothing worth saying, or still learning.
    pub fn spread(&self, asn: u32, conn_first_seen: f64) -> Option<Spread> {
        let n = self.nets.get(&asn)?;
        if n.programs.len() >= COMMON_PROGRAMS || n.days.len() >= COMMON_DAYS {
            return Some(Spread::Common { programs: n.programs.len(), days: n.days.len() });
        }
        let learned = self.watched.len() >= LEARN_DAYS;
        (learned && n.first >= conn_first_seen - NEW_SLACK_SECS && n.programs.len() <= 1).then_some(Spread::New)
    }

    pub fn save_if_dirty(&mut self, now: f64) {
        if !self.dirty || now - self.last_save < SAVE_THROTTLE_SECS { return; }
        self.flush();
        self.last_save = now;
    }

    pub fn flush(&mut self) {
        if !self.dirty || self.keep_file { return; }
        let file = PrevalenceFile { since: self.since, watched: self.watched.clone(), nets: self.nets.clone(),
                                    publishers: self.publishers.clone() };
        if let Ok(json) = serde_json::to_string(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
        self.dirty = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: f64 = 86_400.0;

    fn store(tag: &str) -> (PathBuf, Prevalence) {
        let dir = std::env::temp_dir().join(format!("ts_prev_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let p = Prevalence::new(&dir, 1_000.0 * DAY);
        (dir, p)
    }

    #[test]
    fn a_network_new_to_the_pc_is_said_only_once_the_store_has_learned() {
        let (dir, mut p) = store("new");
        let t0 = 1_000.0 * DAY;
        // Day one: every network is new to ThoughtSlayer — nothing is claimed.
        p.observe(64512, "x.exe", t0 + 10.0);
        assert_eq!(p.spread(64512, t0 + 10.0), None, "still learning");
        // It learns from days the app ran, not calendar days: a week off
        // doesn't make every network "new".
        p.observe(15169, "a.exe", t0 + 7.0 * DAY);
        let t = t0 + 7.0 * DAY + 100.0;
        p.observe(64514, "w.exe", t);
        assert_eq!(p.spread(64514, t), None, "two days watched: still learning");
        p.observe(15169, "a.exe", t0 + 9.0 * DAY);
        // Learned: a first sighting is "new here"…
        let t = t0 + 9.0 * DAY + 100.0;
        p.observe(64513, "y.exe", t);
        assert_eq!(p.spread(64513, t), Some(Spread::New));
        // …but not for a later connection, nor once another program used it.
        assert_eq!(p.spread(64513, t + 3600.0), None);
        p.observe(64513, "z.exe", t + 5.0);
        assert_eq!(p.spread(64513, t), None, "two programs: not new");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn common_means_several_programs_or_many_days() {
        let (dir, mut p) = store("common");
        let t0 = 1_000.0 * DAY;
        for prog in ["a.exe", "b.exe", "c.exe"] { p.observe(15169, prog, t0); }
        assert_eq!(p.spread(15169, t0), Some(Spread::Common { programs: 3, days: 1 }));
        for d in 0..COMMON_DAYS { p.observe(13335, "only.exe", t0 + d as f64 * DAY); }
        assert_eq!(p.spread(13335, t0), Some(Spread::Common { programs: 1, days: COMMON_DAYS }));
        // Placeholders and AS 0 never count.
        p.observe(9, "<exited>", t0);
        p.observe(0, "a.exe", t0);
        assert_eq!(p.spread(9, t0), None);
        assert_eq!(p.spread(0, t0), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_publishers_networks_are_learned_and_never_vouch_for_themselves() {
        let (dir, mut p) = store("pub");
        let t0 = 1_000.0 * DAY;
        // A week of a vendor's programs using three networks.
        for d in 0..PUB_MATURE_DAYS as u32 {
            for asn in [15169u32, 13335, 8075] { p.observe_publisher("Vendor Inc.", asn, t0 + d as f64 * DAY); }
        }
        let t = t0 + PUB_MATURE_DAYS as f64 * DAY + 60.0;
        assert_eq!(p.publisher_net("vendor inc.", 15169, t), Some(PubNet::Usual { days: PUB_MATURE_DAYS }));
        // A rented server none of its programs used: the fact that matters.
        p.observe_publisher("Vendor Inc.", 64500, t);
        assert_eq!(p.publisher_net("Vendor Inc.", 64500, t),
                   Some(PubNet::NewToPublisher { nets: 3, days: PUB_MATURE_DAYS }),
                   "today's first use doesn't make it usual");
        // First used after the publisher's history matured: it stays "new to
        // the publisher" however many days a hijacked program beacons to it.
        for d in 1..10 { p.observe_publisher("Vendor Inc.", 64500, t + d as f64 * DAY); }
        assert!(matches!(p.publisher_net("Vendor Inc.", 64500, t + 11.0 * DAY), Some(PubNet::NewToPublisher { .. })));
        // A network learned while the publisher was still young becomes usual.
        let t1 = t0 + DAY;
        p.observe_publisher("Young LLC", 13335, t1);
        p.observe_publisher("Young LLC", 13335, t1 + DAY);
        p.observe_publisher("Young LLC", 13335, t1 + 2.0 * DAY);
        assert_eq!(p.publisher_net("Young LLC", 13335, t1 + 3.0 * DAY), Some(PubNet::Usual { days: 3 }), "stated, weight 0");
        // An immature publisher says nothing about new networks.
        p.observe_publisher("Young LLC", 15169, t0);
        assert_eq!(p.publisher_net("Young LLC", 64501, t0 + DAY), None);
        // Bounded.
        for asn in 1000..(1000 + MAX_PUB_NETS as u32 + 5) { p.observe_publisher("Vendor Inc.", asn, t + 2.0 * DAY); }
        assert!(p.publishers["vendor inc."].nets.len() <= MAX_PUB_NETS);
        p.flush();
        assert_eq!(Prevalence::new(&dir, t).publishers.len(), 2, "survives a restart");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_flood_of_new_networks_never_evicts_the_publishers_usual_ones() {
        let (dir, mut p) = store("pub_flood");
        let t0 = 1_000.0 * DAY;
        for d in 0..PUB_MATURE_DAYS as u32 {
            for asn in [15169u32, 13335, 8075] { p.observe_publisher("Vendor Inc.", asn, t0 + d as f64 * DAY); }
        }
        // Mature; then a hijacked program touches more networks in one day
        // than the table holds.
        let t = t0 + PUB_MATURE_DAYS as f64 * DAY + 60.0;
        for asn in 2000..(2000 + MAX_PUB_NETS as u32 + 10) { p.observe_publisher("Vendor Inc.", asn, t); }
        for asn in [15169u32, 13335, 8075] { assert!(p.publishers["vendor inc."].nets.contains_key(&asn), "AS{asn} kept"); }
        assert_eq!(p.publisher_net("Vendor Inc.", 64500, t + DAY),
                   Some(PubNet::NewToPublisher { nets: 3, days: PUB_MATURE_DAYS + 1 }), "still mature");
        // Before maturity (no late networks): new ones go before usual ones.
        let t1 = t0 + DAY;
        for d in 0..PUB_USUAL_DAYS as u32 { p.observe_publisher("Young LLC", 13335, t1 + d as f64 * DAY); }
        let t2 = t1 + PUB_USUAL_DAYS as f64 * DAY;
        for asn in 3000..(3000 + MAX_PUB_NETS as u32 + 10) { p.observe_publisher("Young LLC", asn, t2); }
        assert!(p.publishers["young llc"].nets.contains_key(&13335));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn it_stays_bounded_and_survives_a_restart() {
        let (dir, mut p) = store("bound");
        let t0 = 1_000.0 * DAY;
        for i in 0..20u32 { p.observe(7, &format!("p{i}.exe"), t0); }
        for d in 0..(MAX_DAYS as u32 + 5) { p.observe(8, "a.exe", t0 + d as f64 * DAY); }
        assert_eq!(p.nets[&7].programs.len(), MAX_PROGRAMS);
        assert_eq!(p.nets[&8].days.len(), MAX_DAYS);
        for asn in 100..(100 + MAX_NETS as u32 + 3) { p.observe(asn, "a.exe", t0 + asn as f64); }
        assert!(p.nets.len() <= MAX_NETS);
        p.flush();
        let again = Prevalence::new(&dir, t0 + 99.0 * DAY);
        assert_eq!(again.since, p.since, "the learning clock survives a restart");
        assert_eq!(again.nets.len(), p.nets.len());
        // A damaged file is set aside, not trusted or wiped silently.
        fs::write(dir.join("prevalence.json"), "{ not json").unwrap();
        let fresh = Prevalence::new(&dir, t0);
        assert!(fresh.nets.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
