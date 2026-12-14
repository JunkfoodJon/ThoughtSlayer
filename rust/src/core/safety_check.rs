//! "Is my computer OK?" (INTELLIGENCE_BATCH3_PLAN U1).
//!
//! One question, one earned answer, five plain lines. The check reads only
//! state ThoughtSlayer already has — nothing is scanned or sent — and answers
//! the way the dashboard's verdict does (the same inputs, the same order), so
//! the two can never disagree:
//!
//! - FOE connections or a multi-stage incident → **No — act now**;
//! - any incident or open detection → **Take a look**;
//! - otherwise **Yes** — and when a sensor is off, **"yes, as far as it can
//!   see"**: never an unearned green (tenet 2).
//!
//! The five lines always come in the same order, so they are learned once:
//! THREATS, VIEW (coverage), CHANGES (since your last check), OPEN DOORS
//! (exposure), CONTROL (frozen programs, remote sessions). The last check is
//! remembered in `data/last_check.json` so "since your last check" means
//! something.

#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// What the previous check saw (persisted).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LastCheck {
    pub at:    f64,
    /// Stable keys of the doors open to other machines then.
    #[serde(default)]
    pub doors: Vec<String>,
}

/// An open port reachable from outside this computer.
#[derive(Debug, Clone, PartialEq)]
pub struct Door {
    /// Stable key ("TCP 445 System").
    pub key:   String,
    /// Plain words ("file sharing (SMB), TCP 445 — System").
    pub label: String,
    /// Lets another computer log in, control this one or read its files.
    pub remote_access: bool,
    /// One of ThoughtSlayer's own DECEPTION decoys (a tripwire, not a risk).
    pub decoy: bool,
}

/// Everything the check reads, gathered by the app.
#[derive(Debug, Clone, Default)]
pub struct CheckInputs {
    pub now:  f64,
    pub last: Option<LastCheck>,
    // Coverage — the dashboard's sensor chips.
    pub elevated:    bool,
    /// ETW name lookups (DNS-Client) are arriving.
    pub etw:         bool,
    /// ETW bytes per connection (Kernel-Network, Administrator) are arriving.
    pub etw_bytes:   bool,
    pub file_watch:  bool,
    pub intel_lists: usize,
    /// The oldest threat list is over a month old.
    pub intel_stale: bool,
    // Posture — the dashboard verdict's own numbers.
    pub foes:            usize,
    pub incidents:       usize,
    pub incidents_multi: usize,
    pub threat_alerts:   usize,
    /// Titles of the most serious open cases, most serious first (≤ 3 used).
    pub top_concerns:    Vec<String>,
    // Changes since the last check (or today, on a first check).
    /// (when, program) went online for the first time.
    pub new_programs:    Vec<(f64, String)>,
    /// Roads-out changes (hosts file, proxy, DNS servers, router).
    pub roads_changes:   Vec<String>,
    /// Programs set to start with Windows (P5).
    pub new_startups:    Vec<String>,
    // Exposure.
    pub doors:           Vec<Door>,
    // Control.
    /// "anydesk.exe (until you thaw it)".
    pub frozen:          Vec<String>,
    /// (tool, when) remote-control sessions since the last check.
    pub remote_sessions: Vec<(String, f64)>,
}

/// How one line reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mark {
    /// Fine.
    Good,
    /// Worth knowing; nothing wrong.
    Note,
    /// Can't be seen right now (a sensor is off).
    Blind,
    /// Needs a look.
    Look,
    /// Needs you now.
    Act,
}

/// Where a line's "go" link leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Go {
    /// ACTIONS → NEEDS YOU.
    Queue,
    Exposure,
    NewToday,
    RestartAdmin,
    UpdateLists,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub mark:  Mark,
    pub topic: &'static str,
    pub text:  String,
    pub go:    Option<Go>,
}

/// The answer to "is my computer OK?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    /// Yes as far as ThoughtSlayer can see, with a sensor off.
    YesPartial,
    Look,
    ActNow,
}

impl Answer {
    pub fn word(self) -> &'static str {
        match self {
            Answer::Yes        => "YES",
            Answer::YesPartial => "YES, AS FAR AS I CAN SEE",
            Answer::Look       => "TAKE A LOOK",
            Answer::ActNow     => "NO \u{2014} ACT NOW",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub at:       f64,
    /// The previous check this one compares with.
    pub since:    Option<f64>,
    pub answer:   Answer,
    pub headline: String,
    pub lines:    Vec<Line>,
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", n, if n == 1 { one } else { many })
}

/// "a, b and c" / "a, b, c and 4 more" (at most `show` named).
fn list(items: &[String], show: usize) -> String {
    let n = items.len();
    match n {
        0 => String::new(),
        1 => items[0].clone(),
        _ if n <= show => format!("{} and {}", items[..n - 1].join(", "), items[n - 1]),
        _ => format!("{} and {} more", items[..show].join(", "), n - show),
    }
}

/// "Sep 25, 14:02" for times on another day; "14:02" today.
pub fn when(ts: f64, now: f64) -> String {
    use chrono::{Local, TimeZone};
    let (Some(t), Some(n)) = (Local.timestamp_opt(ts as i64, 0).single(), Local.timestamp_opt(now as i64, 0).single())
        else { return String::new() };
    if t.date_naive() == n.date_naive() { t.format("%H:%M").to_string() } else { t.format("%b %-d, %H:%M").to_string() }
}

/// The partial-view rule the dashboard uses for PARTIAL VIEW.
pub fn partial_view(i: &CheckInputs) -> bool {
    !i.elevated || !i.etw || !i.etw_bytes || i.intel_lists == 0 || !i.file_watch
}

pub fn safety_check(i: &CheckInputs) -> Report {
    let since = i.last.as_ref().map(|l| l.at);
    let answer = if i.foes > 0 || i.incidents_multi > 0 { Answer::ActNow }
        else if i.incidents > 0 || i.threat_alerts > 0 { Answer::Look }
        else if partial_view(i) { Answer::YesPartial }
        else { Answer::Yes };
    let concerns = list(&i.top_concerns.iter().take(3).cloned().collect::<Vec<_>>(), 3);

    // 1. THREATS
    let threats = if i.foes > 0 || i.incidents_multi > 0 {
        let mut parts = Vec::new();
        if i.foes > 0 { parts.push(format!("{} right now", plural(i.foes, "dangerous connection", "dangerous connections"))); }
        if i.incidents_multi > 0 { parts.push(plural(i.incidents_multi, "multi-stage incident", "multi-stage incidents")); }
        Line { mark: Mark::Act, topic: "THREATS",
               text: format!("{}{}.", parts.join(" and "), if concerns.is_empty() { String::new() } else { format!(": {}", concerns) }),
               go: Some(Go::Queue) }
    } else if i.incidents > 0 || i.threat_alerts > 0 {
        let mut parts = Vec::new();
        if i.threat_alerts > 0 { parts.push(plural(i.threat_alerts, "detection", "detections")); }
        if i.incidents > 0 { parts.push(plural(i.incidents, "incident", "incidents")); }
        Line { mark: Mark::Look, topic: "THREATS",
               text: format!("{} waiting for a decision{}.", parts.join(" and "),
                             if concerns.is_empty() { String::new() } else { format!(": {}", concerns) }),
               go: Some(Go::Queue) }
    } else {
        Line { mark: Mark::Good, topic: "THREATS", text: "No dangerous connections, incidents or open detections.".into(), go: None }
    };

    // 2. VIEW (coverage)
    let mut off: Vec<String> = Vec::new();
    if !i.elevated { off.push("not running as Administrator (blocking, cutting connections and the browser-password watch are off)".into()); }
    if !i.etw { off.push("no event tracing (which program looked up what, and bytes per program, are unseen)".into()); }
    else if !i.etw_bytes { off.push("bytes per program are unseen (Windows shares them only with Administrator)".into()); }
    if i.elevated && !i.file_watch { off.push("the browser-password watch couldn't start".into()); }
    if i.intel_lists == 0 { off.push("no threat lists are loaded".into()); }
    let view = if off.is_empty() {
        if i.intel_stale {
            Line { mark: Mark::Note, topic: "VIEW",
                   text: "Full view, but the threat lists are over a month old.".into(), go: Some(Go::UpdateLists) }
        } else {
            Line { mark: Mark::Good, topic: "VIEW",
                   text: "Full view: Administrator, event tracing, the browser-password watch and the threat lists are all on.".into(), go: None }
        }
    } else {
        let go = if !i.elevated { Some(Go::RestartAdmin) } else if i.intel_lists == 0 { Some(Go::UpdateLists) } else { None };
        Line { mark: Mark::Blind, topic: "VIEW", text: format!("Partial view: {}.", list(&off, 4)), go }
    };

    // 3. CHANGES
    let span = match since { Some(t) => format!("since your last check ({})", when(t, i.now)), None => "today".to_string() };
    let startup_note = if i.new_startups.is_empty() { String::new() } else {
        format!(" {} set to start with Windows: {}.", plural(i.new_startups.len(), "program was", "programs were"), list(&i.new_startups, 3))
    };
    let changes = if !i.roads_changes.is_empty() {
        Line { mark: Mark::Look, topic: "CHANGES",
               text: format!("Where your traffic goes changed {}: {}.{}", span, list(&i.roads_changes, 2), startup_note),
               go: Some(Go::NewToday) }
    } else if !i.new_programs.is_empty() {
        let names: Vec<String> = i.new_programs.iter().map(|(_, p)| p.clone()).collect();
        Line { mark: Mark::Note, topic: "CHANGES",
               text: format!("{} went online for the first time {}: {}.{}",
                             plural(names.len(), "program", "programs"), span, list(&names, 3), startup_note),
               go: Some(Go::NewToday) }
    } else if !i.new_startups.is_empty() {
        Line { mark: Mark::Note, topic: "CHANGES", text: format!("No new programs went online {}.{}", span, startup_note), go: Some(Go::NewToday) }
    } else {
        Line { mark: Mark::Good, topic: "CHANGES", text: format!("No new programs went online {}.", span), go: None }
    };

    // 4. OPEN DOORS
    let prev: Option<&Vec<String>> = i.last.as_ref().map(|l| &l.doors);
    // Decoys you armed are open on purpose: counted, never "new" or "remote access".
    let fresh: Vec<String> = match prev {
        Some(p) => i.doors.iter().filter(|d| !d.decoy && !p.contains(&d.key)).map(|d| d.label.clone()).collect(),
        None => Vec::new(),
    };
    let remote: Vec<String> = i.doors.iter().filter(|d| d.remote_access && !d.decoy).map(|d| d.label.clone()).collect();
    let decoys = i.doors.iter().filter(|d| d.decoy).count();
    let decoy_note = match decoys {
        0 => String::new(),
        1 => " (one of them is ThoughtSlayer's own decoy)".to_string(),
        n => format!(" ({} of them are ThoughtSlayer's own decoys)", n),
    };
    let none_left = if decoys > 0 { "none of the others" } else { "none of them" };
    let doors = if i.doors.is_empty() {
        Line { mark: Mark::Good, topic: "OPEN DOORS", text: "Nothing on this computer is waiting for connections from other machines.".into(), go: None }
    } else if !fresh.is_empty() {
        Line { mark: Mark::Look, topic: "OPEN DOORS",
               text: format!("{} open to other machines{} \u{2014} new since your last check: {}.",
                             plural(i.doors.len(), "door is", "doors are"), decoy_note, list(&fresh, 2)),
               go: Some(Go::Exposure) }
    } else if !remote.is_empty() {
        Line { mark: Mark::Note, topic: "OPEN DOORS",
               text: format!("{} open to other machines{}, including remote access: {} \u{2014} right-click one in EXPOSURE to close it.",
                             plural(i.doors.len(), "door is", "doors are"), decoy_note, list(&remote, 2)),
               go: Some(Go::Exposure) }
    } else {
        Line { mark: Mark::Note, topic: "OPEN DOORS",
               text: format!("{} open to other machines{}; {} is remote access.",
                             plural(i.doors.len(), "door is", "doors are"), decoy_note, none_left),
               go: Some(Go::Exposure) }
    };

    // 5. CONTROL
    let mut bits: Vec<String> = Vec::new();
    let mut mark = Mark::Good;
    if !i.remote_sessions.is_empty() {
        let s: Vec<String> = i.remote_sessions.iter().map(|(t, at)| format!("{} ({})", t, when(*at, i.now))).collect();
        bits.push(format!("remote-control sessions {}: {}", span, list(&s, 2)));
        mark = Mark::Look;
    }
    if !i.frozen.is_empty() {
        bits.push(format!("{} by you: {}", plural(i.frozen.len(), "program frozen", "programs frozen"), list(&i.frozen, 2)));
        if mark == Mark::Good { mark = Mark::Note; }
    }
    let control = if bits.is_empty() {
        Line { mark: Mark::Good, topic: "CONTROL",
               text: format!("Nothing is frozen, and no one used a remote-control program on this computer {}.", span), go: None }
    } else {
        let mut t = list(&bits, 2);
        if let Some(c) = t.get_mut(0..1) { c.make_ascii_uppercase(); }
        Line { mark, topic: "CONTROL", text: format!("{}.", t), go: Some(Go::Queue) }
    };

    let headline = match answer {
        Answer::ActNow => "Something needs you now \u{2014} open the first item and act on it.".to_string(),
        Answer::Look => {
            let n = i.threat_alerts + i.incidents;
            format!("Probably, but {} a look.", plural(n, "thing needs", "things need"))
        }
        Answer::YesPartial => "Nothing needs you \u{2014} but ThoughtSlayer can only see part of the picture right now.".to_string(),
        Answer::Yes => "Nothing needs you, and ThoughtSlayer can see everything it watches for.".to_string(),
    };

    Report { at: i.now, since, answer, headline, lines: vec![threats, view, changes, doors, control] }
}

/// The record this check leaves for the next one.
pub fn remember(i: &CheckInputs) -> LastCheck {
    LastCheck { at: i.now, doors: i.doors.iter().map(|d| d.key.clone()).collect() }
}

// ── Store (data/last_check.json) ───────────────────────────────────

pub struct LastCheckStore {
    path: PathBuf,
    pub last: Option<LastCheck>,
}

impl LastCheckStore {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("last_check.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let last = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<LastCheck>(&t) {
                Ok(l) => Some(l),
                Err(_) => { crate::utils::fsx::quarantine(&path); None }
            },
            Err(_) => None,
        };
        Self { path, last }
    }

    pub fn save(&mut self, l: LastCheck) {
        let mut l = l;
        l.doors.truncate(512); // bounded
        if let Ok(t) = serde_json::to_string_pretty(&l) { let _ = crate::utils::fsx::write_atomic(&self.path, t); }
        self.last = Some(l);
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> CheckInputs {
        CheckInputs { now: 1_000_000.0, elevated: true, etw: true, etw_bytes: true, file_watch: true, intel_lists: 500_000, ..Default::default() }
    }

    fn door(key: &str, remote: bool) -> Door { Door { key: key.into(), label: key.to_lowercase(), remote_access: remote, decoy: false } }

    #[test]
    fn a_quiet_fully_watched_machine_is_a_plain_yes() {
        let r = safety_check(&full());
        assert_eq!(r.answer, Answer::Yes);
        assert_eq!(r.lines.len(), 5);
        assert_eq!(r.lines.iter().map(|l| l.topic).collect::<Vec<_>>(), ["THREATS", "VIEW", "CHANGES", "OPEN DOORS", "CONTROL"]);
        assert!(r.lines.iter().all(|l| l.mark == Mark::Good), "{:?}", r.lines);
        assert!(r.lines[2].text.ends_with("today."), "first check says today: {}", r.lines[2].text);
    }

    #[test]
    fn unelevated_is_never_an_unearned_green() {
        let mut i = full();
        i.elevated = false;
        i.file_watch = false;
        let r = safety_check(&i);
        assert_eq!(r.answer, Answer::YesPartial);
        assert_eq!(r.answer.word(), "YES, AS FAR AS I CAN SEE");
        assert_eq!(r.lines[1].mark, Mark::Blind);
        assert!(r.lines[1].text.starts_with("Partial view: not running as Administrator"), "{}", r.lines[1].text);
        assert!(!r.lines[1].text.contains("couldn't start"), "the file watch is covered by 'not Administrator'");
        assert_eq!(r.lines[1].go, Some(Go::RestartAdmin));
        let mut i = full();
        i.intel_lists = 0;
        let r = safety_check(&i);
        assert_eq!((r.answer, r.lines[1].go), (Answer::YesPartial, Some(Go::UpdateLists)));
    }

    #[test]
    fn the_answer_follows_the_dashboard_order() {
        let mut i = full();
        i.threat_alerts = 2;
        i.top_concerns = vec!["Someone can see and use this computer: anydesk.exe".into()];
        let r = safety_check(&i);
        assert_eq!(r.answer, Answer::Look);
        assert_eq!(r.headline, "Probably, but 2 things need a look.");
        assert_eq!(r.lines[0].text, "2 detections waiting for a decision: Someone can see and use this computer: anydesk.exe.");
        i.foes = 1;
        let r = safety_check(&i);
        assert_eq!((r.answer, r.lines[0].mark), (Answer::ActNow, Mark::Act));
        assert!(r.lines[0].text.starts_with("1 dangerous connection right now"));
        // A threat outranks a partial view.
        i.elevated = false;
        assert_eq!(safety_check(&i).answer, Answer::ActNow);
        let mut j = full();
        j.incidents = 1;
        j.incidents_multi = 1;
        assert_eq!(safety_check(&j).answer, Answer::ActNow);
    }

    #[test]
    fn changes_and_doors_compare_with_the_last_check() {
        let mut i = full();
        i.last = Some(LastCheck { at: i.now - 3600.0, doors: vec!["TCP 445 System".into()] });
        i.new_programs = vec![(i.now - 60.0, "a.exe".into()), (i.now - 50.0, "b.exe".into())];
        i.doors = vec![door("TCP 445 System", true), door("TCP 3389 svchost", true)];
        let r = safety_check(&i);
        assert_eq!(r.since, Some(i.now - 3600.0));
        assert_eq!(r.lines[2].mark, Mark::Note);
        assert!(r.lines[2].text.starts_with("2 programs went online for the first time since your last check ("), "{}", r.lines[2].text);
        assert!(r.lines[2].text.ends_with("a.exe and b.exe."));
        assert_eq!(r.lines[3].mark, Mark::Look, "a door opened since the last check");
        assert!(r.lines[3].text.contains("new since your last check: tcp 3389 svchost"), "{}", r.lines[3].text);
        // Same doors as last time: a note naming the remote-access ones.
        i.last = Some(LastCheck { at: i.now - 3600.0, doors: vec!["TCP 445 System".into(), "TCP 3389 svchost".into()] });
        let r = safety_check(&i);
        assert_eq!(r.lines[3].mark, Mark::Note);
        assert!(r.lines[3].text.contains("including remote access"));
        // Your own decoys are counted but never "remote access" or "new".
        let mut d = door("TCP 3389 thoughtslayer.exe", true);
        d.decoy = true;
        let mut k = full();
        k.last = Some(LastCheck { at: k.now - 60.0, doors: vec![] });
        k.doors = vec![d];
        let r = safety_check(&k);
        assert_eq!(r.lines[3].mark, Mark::Note, "{:?}", r.lines[3]);
        assert_eq!(r.lines[3].text, "1 door is open to other machines (one of them is ThoughtSlayer's own decoy); none of the others is remote access.");
        // Roads-out outranks new programs.
        i.roads_changes = vec!["DNS servers changed".into()];
        assert_eq!(safety_check(&i).lines[2].mark, Mark::Look);
    }

    #[test]
    fn new_startup_entries_join_the_changes_line() {
        let mut i = full();
        i.new_startups = vec!["updater32.exe".into()];
        let r = safety_check(&i);
        assert_eq!(r.lines[2].mark, Mark::Note);
        assert_eq!(r.lines[2].text, "No new programs went online today. 1 program was set to start with Windows: updater32.exe.");
    }

    #[test]
    fn control_lists_remote_sessions_and_frozen_programs() {
        let mut i = full();
        i.remote_sessions = vec![("AnyDesk".into(), i.now - 120.0)];
        i.frozen = vec!["x.exe (until you thaw it)".into()];
        let r = safety_check(&i);
        assert_eq!(r.lines[4].mark, Mark::Look);
        assert!(r.lines[4].text.starts_with("Remote-control sessions today: AnyDesk ("), "{}", r.lines[4].text);
        assert!(r.lines[4].text.contains("1 program frozen by you: x.exe (until you thaw it)"));
        let mut j = full();
        j.frozen = vec!["x.exe".into()];
        assert_eq!(safety_check(&j).lines[4].mark, Mark::Note);
    }

    #[test]
    fn lists_are_capped_in_words() {
        let names: Vec<String> = (1..=6).map(|n| format!("p{n}")).collect();
        assert_eq!(list(&names, 3), "p1, p2, p3 and 3 more");
        assert_eq!(list(&names[..3], 3), "p1, p2 and p3");
        assert_eq!(list(&names[..1], 3), "p1");
    }

    #[test]
    fn last_check_persists_and_quarantines() {
        let dir = std::env::temp_dir().join(format!("ts_check_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut s = LastCheckStore::new(&dir);
        assert!(s.last.is_none());
        let mut i = full();
        i.doors = vec![door("TCP 445 System", true)];
        s.save(remember(&i));
        let s2 = LastCheckStore::new(&dir);
        assert_eq!(s2.last, Some(LastCheck { at: i.now, doors: vec!["TCP 445 System".into()] }));
        fs::write(dir.join("last_check.json"), b"{ nope").unwrap();
        assert!(LastCheckStore::new(&dir).last.is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
