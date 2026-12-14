//! New-program probation digest (INTELLIGENCE_BATCH3_PLAN P9).
//!
//! A brand-new program is the moment worth watching — but alerting on every
//! new program is exactly the noise this batch forbids. So: when the identity
//! ledger meets a program for the first time and it is **unsigned or a fresh
//! download**, a 10-minute probation window opens. Nothing is raised. The app
//! gathers what the program did — where it went (host, network kind,
//! country), ports, bytes, programs it started, and any detections — and when
//! the window closes writes **one** Action Center card: "New program X —
//! everything it did in its first 10 minutes", with Keep watching,
//! Zero-Trust from this, Freeze and Save a case file. Real detections during
//! probation still alert normally; the card lists them.
//!
//! Bounded: ≤ 32 open probations; only finished cards are persisted
//! (`data/probation.json`, ≤ 100).

use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const WINDOW_SECS: f64 = 600.0;
const MAX_OPEN: usize = 32;
const MAX_CARDS: usize = 100;

/// One place a program on probation talked to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Dest {
    pub host:    String,
    /// "Cloudflare, Inc."
    pub org:     String,
    /// Network kind from `infra` ("CDN", "hosting", "home connection"…), "" if unknown.
    pub kind:    String,
    pub country: String,
    pub ports:   BTreeSet<u16>,
}

/// An open window.
#[derive(Debug, Clone)]
pub struct Probation {
    pub name:      String,
    pub path:      String,
    pub publisher: String,
    pub signed:    bool,
    /// "downloaded from files.example" when it came from the internet.
    pub download:  String,
    pub started:   f64,
    pub pids:      BTreeSet<u32>,
    pub dests:     BTreeMap<String, Dest>,
    pub sent:      u64,
    pub received:  u64,
    pub children:  BTreeSet<String>,
    pub detections: Vec<String>,
}

/// The finished digest (persisted).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Card {
    pub id:        u64,
    pub name:      String,
    pub path:      String,
    pub started:   f64,
    pub ended:     f64,
    /// Plain lines, in order: who it is, where it went, how much, what it started, detections.
    pub lines:     Vec<String>,
    /// Detections happened during probation (the card asks for more attention).
    pub flagged:   bool,
    /// You looked at it and chose "keep watching".
    #[serde(default)]
    pub reviewed:  bool,
}

fn plural(n: usize, one: &str, many: &str) -> String { format!("{} {}", n, if n == 1 { one } else { many }) }

/// The card's plain lines (pure).
pub fn summarize(p: &Probation) -> Vec<String> {
    let mut out = Vec::new();
    let who = if p.signed {
        format!("Signed by {}", if p.publisher.is_empty() { "a publisher" } else { &p.publisher })
    } else { "Not signed by anyone".to_string() };
    let from = if p.download.is_empty() { String::new() } else { format!("; {}", p.download) };
    out.push(format!("{}{}. File: {}", who, from, p.path));
    if p.dests.is_empty() {
        out.push("It didn't talk to anything outside this computer.".to_string());
    } else {
        let mut parts: Vec<String> = p.dests.iter().take(5).map(|(ip, d)| {
            let name = if d.host.is_empty() { ip.clone() } else { d.host.clone() };
            let mut tags: Vec<String> = Vec::new();
            if !d.org.is_empty() { tags.push(d.org.clone()); }
            if !d.kind.is_empty() { tags.push(d.kind.clone()); }
            if !d.country.is_empty() { tags.push(d.country.clone()); }
            let ports: Vec<String> = d.ports.iter().map(|x| x.to_string()).collect();
            format!("{}{} on {}", name, if tags.is_empty() { String::new() } else { format!(" ({})", tags.join(" \u{00B7} ")) },
                    if ports.is_empty() { "?".into() } else { ports.join("/") })
        }).collect();
        if p.dests.len() > 5 { parts.push(format!("and {} more", p.dests.len() - 5)); }
        out.push(format!("Talked to {}: {}.", plural(p.dests.len(), "place", "places"), parts.join("; ")));
    }
    if p.sent > 0 || p.received > 0 {
        out.push(format!("Sent {}, received {}.", crate::utils::net::format_bytes(p.sent as f64),
                         crate::utils::net::format_bytes(p.received as f64)));
    }
    if !p.children.is_empty() {
        let c: Vec<&str> = p.children.iter().take(6).map(String::as_str).collect();
        out.push(format!("Started: {}.", c.join(", ")));
    }
    out.push(if p.detections.is_empty() { "No detections.".to_string() }
             else { format!("Detections during that time: {}.", p.detections.join("; ")) });
    out
}

#[derive(Serialize, Deserialize, Default)]
struct CardsFile {
    #[serde(default)]
    cards:   Vec<Card>,
    #[serde(default)]
    next_id: u64,
}

pub struct ProbationBook {
    path:     PathBuf,
    file:     CardsFile,
    open:     Vec<Probation>,
    dirty:    bool,
}

impl ProbationBook {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("probation.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let file = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<CardsFile>(&t) {
                Ok(f) => f,
                Err(_) => { crate::utils::fsx::quarantine(&path); CardsFile::default() }
            },
            Err(_) => CardsFile::default(),
        };
        Self { path, file, open: Vec::new(), dirty: false }
    }

    /// Start watching a new program (once per path; ≤ 32 at a time).
    pub fn open(&mut self, p: Probation) -> bool {
        if self.open.iter().any(|o| o.path.eq_ignore_ascii_case(&p.path)) || self.open.len() >= MAX_OPEN { return false; }
        self.open.push(p);
        true
    }

    pub fn is_open(&self) -> bool { !self.open.is_empty() }
    pub fn open_mut(&mut self) -> &mut [Probation] { &mut self.open }

    /// Is this PID one being watched? (index into the open list)
    pub fn watching(&self, pid: u32) -> Option<usize> {
        self.open.iter().position(|p| p.pids.contains(&pid))
    }

    pub fn add_bytes(&mut self, i: usize, tx: u64, rx: u64) {
        if let Some(p) = self.open.get_mut(i) {
            p.sent = p.sent.saturating_add(tx);
            p.received = p.received.saturating_add(rx);
        }
    }

    /// Windows that have run their course, turned into cards. `finish` fills
    /// in what is gathered at the end (destinations, detections).
    pub fn close_due(&mut self, now: f64, mut finish: impl FnMut(&mut Probation)) -> Vec<Card> {
        let (done, keep): (Vec<Probation>, Vec<Probation>) =
            std::mem::take(&mut self.open).into_iter().partition(|p| now - p.started >= WINDOW_SECS);
        self.open = keep;
        let mut out = Vec::new();
        for mut p in done {
            finish(&mut p);
            self.file.next_id += 1;
            let card = Card { id: self.file.next_id, name: p.name.clone(), path: p.path.clone(), started: p.started,
                              ended: now, lines: summarize(&p), flagged: !p.detections.is_empty(), reviewed: false };
            self.file.cards.push(card.clone());
            while self.file.cards.len() > MAX_CARDS { self.file.cards.remove(0); }
            self.dirty = true;
            out.push(card);
        }
        out
    }

    /// Cards not yet reviewed, newest first.
    pub fn pending_cards(&self) -> Vec<&Card> {
        self.file.cards.iter().rev().filter(|c| !c.reviewed).collect()
    }

    pub fn mark_reviewed(&mut self, id: u64, reviewed: bool) {
        if let Some(c) = self.file.cards.iter_mut().find(|c| c.id == id) { c.reviewed = reviewed; self.dirty = true; }
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        if let Ok(t) = serde_json::to_string_pretty(&self.file) {
            if crate::utils::fsx::write_atomic(&self.path, t).is_ok() { self.dirty = false; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prob(path: &str, started: f64) -> Probation {
        Probation { name: crate::core::identity::exe_name(path), path: path.into(), publisher: String::new(), signed: false,
                    download: "downloaded from files.example 3 min before it started".into(), started,
                    pids: [42].into_iter().collect(), dests: BTreeMap::new(), sent: 0, received: 0,
                    children: BTreeSet::new(), detections: Vec::new() }
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ts_prob_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_window_opens_once_closes_after_ten_minutes_and_persists() {
        let d = dir("life");
        let mut b = ProbationBook::new(&d);
        assert!(b.open(prob(r"C:\Users\a\Downloads\tool.exe", 100.0)));
        assert!(!b.open(prob(r"C:\users\a\downloads\TOOL.exe", 120.0)), "once per path");
        assert_eq!(b.watching(42), Some(0));
        b.add_bytes(0, 1500, 300);
        assert!(b.close_due(100.0 + WINDOW_SECS - 1.0, |_| {}).is_empty(), "still open");
        let cards = b.close_due(100.0 + WINDOW_SECS, |p| { p.children.insert("cmd.exe".into()); });
        assert_eq!(cards.len(), 1);
        assert!(!b.is_open());
        assert!(cards[0].lines.iter().any(|l| l == "Started: cmd.exe."));
        assert!(cards[0].lines.iter().any(|l| l.starts_with("Sent 1.5 KB")), "{:?}", cards[0].lines);
        b.save_if_dirty();
        let mut b2 = ProbationBook::new(&d);
        assert_eq!(b2.pending_cards().len(), 1);
        let id = b2.pending_cards()[0].id;
        b2.mark_reviewed(id, true);
        assert!(b2.pending_cards().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn open_windows_and_cards_are_bounded() {
        let d = dir("bounds");
        let mut b = ProbationBook::new(&d);
        for i in 0..50 { b.open(prob(&format!(r"C:\T\p{i}.exe"), 0.0)); }
        assert_eq!(b.open.len(), MAX_OPEN);
        for round in 0..5 {
            for i in 0..40 { b.open(prob(&format!(r"C:\T\r{round}_{i}.exe"), round as f64 * 1000.0)); }
            b.close_due(round as f64 * 1000.0 + WINDOW_SECS, |_| {});
        }
        assert!(b.file.cards.len() <= MAX_CARDS);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_summary_reads_plainly() {
        let mut p = prob(r"C:\Users\a\Downloads\tool.exe", 0.0);
        assert_eq!(summarize(&p), vec![
            r"Not signed by anyone; downloaded from files.example 3 min before it started. File: C:\Users\a\Downloads\tool.exe".to_string(),
            "It didn't talk to anything outside this computer.".to_string(),
            "No detections.".to_string(),
        ]);
        p.dests.insert("203.0.113.9".into(), Dest { host: "api.example.com".into(), org: "Example Hosting".into(),
            kind: "hosting".into(), country: "NL".into(), ports: [443, 8443].into_iter().collect() });
        p.dests.insert("198.51.100.1".into(), Dest { ports: [80].into_iter().collect(), ..Default::default() });
        p.detections.push("DIRECT-IP: connected to an address nobody looked up".into());
        let s = summarize(&p);
        assert_eq!(s[1], "Talked to 2 places: 198.51.100.1 on 80; api.example.com (Example Hosting \u{00B7} hosting \u{00B7} NL) on 443/8443.");
        assert_eq!(s.last().unwrap(), "Detections during that time: DIRECT-IP: connected to an address nobody looked up.");
    }
}
