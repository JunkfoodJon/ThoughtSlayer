//! NEW TODAY — what changed on this machine today (INTELLIGENCE_BATCH2_PLAN G3).
//!
//! Security is mostly change detection. Detections say what looks *bad*; this
//! says what is *new*: a program online for the first time, a program
//! reaching a network it never used, a new device, a new network, a changed
//! road out, a download going online. Each is noted once per day (by key),
//! persisted (`data/new_today.json`, bounded) so "today" survives a restart,
//! and shown newest first on the dashboard. An empty day reads as calm.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_ITEMS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirstKind {
    Program,
    Destination,
    Device,
    Network,
    RoadsOut,
    Download,
    /// Something was set to start with Windows (P5).
    Startup,
}

impl FirstKind {
    /// Short tag for the feed.
    pub fn tag(self) -> &'static str {
        match self {
            FirstKind::Program     => "PROGRAM",
            FirstKind::Destination => "DEST",
            FirstKind::Device      => "DEVICE",
            FirstKind::Network     => "NETWORK",
            FirstKind::RoadsOut    => "ROADS",
            FirstKind::Download    => "DOWNLOAD",
            FirstKind::Startup     => "STARTUP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct First {
    /// UNIX seconds.
    pub ts:   f64,
    pub kind: FirstKind,
    /// Dedup key (one note per key per day).
    pub key:  String,
    pub text: String,
}

#[derive(Serialize, Deserialize, Default)]
struct FirstsFile {
    #[serde(default)]
    items: Vec<First>,
}

pub struct FirstsLog {
    path:  PathBuf,
    items: VecDeque<First>,
    dirty: bool,
}

/// Local calendar day of a UNIX time (for "today").
pub fn day_of(ts: f64) -> i64 {
    use chrono::{Datelike, Local, TimeZone};
    Local.timestamp_opt(ts as i64, 0).single().map_or(0, |d| d.num_days_from_ce() as i64)
}

impl FirstsLog {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("new_today.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let items = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<FirstsFile>(&t) {
                Ok(f) => f.items.into_iter().collect(),
                Err(_) => { let _ = crate::utils::fsx::quarantine(&path); VecDeque::new() }
            },
            Err(_) => VecDeque::new(),
        };
        Self { path, items, dirty: false }
    }

    /// Note something new. Returns false if `key` was already noted today.
    pub fn note(&mut self, kind: FirstKind, key: impl Into<String>, text: impl Into<String>, now: f64) -> bool {
        let key = key.into();
        let today = day_of(now);
        if self.items.iter().any(|f| f.key == key && day_of(f.ts) == today) { return false; }
        self.items.push_back(First { ts: now, kind, key, text: text.into() });
        while self.items.len() > MAX_ITEMS { self.items.pop_front(); }
        self.dirty = true;
        true
    }

    /// Today's notes, newest first.
    pub fn today(&self, now: f64) -> Vec<&First> {
        let d = day_of(now);
        self.items.iter().rev().filter(|f| day_of(f.ts) == d).collect()
    }

    /// Notes after `t` (UNIX), oldest first.
    pub fn since(&self, t: f64) -> Vec<&First> {
        self.items.iter().filter(|f| f.ts > t).collect()
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        self.dirty = false;
        if let Some(parent) = self.path.parent() { let _ = fs::create_dir_all(parent); }
        let file = FirstsFile { items: self.items.iter().cloned().collect() };
        if let Ok(json) = serde_json::to_string(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }

    #[cfg(test)]
    fn mem() -> Self { Self { path: std::env::temp_dir().join("ts_firsts_unused.json"), items: VecDeque::new(), dirty: false } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_note_per_key_per_day_newest_first() {
        let mut f = FirstsLog::mem();
        let t = 1_790_000_000.0;
        assert!(f.note(FirstKind::Program, "prog|a.exe", "a.exe went online for the first time", t));
        assert!(!f.note(FirstKind::Program, "prog|a.exe", "again", t + 60.0), "same day: once");
        assert!(f.note(FirstKind::Device, "dev|aa", "new device", t + 120.0));
        let today = f.today(t + 130.0);
        assert_eq!(today.len(), 2);
        assert_eq!(today[0].kind, FirstKind::Device, "newest first");
        assert!(f.today(t + 3.0 * 86_400.0).is_empty(), "a later day starts empty");
        assert!(f.note(FirstKind::Program, "prog|a.exe", "a new day", t + 3.0 * 86_400.0), "noted again on a new day");
        for i in 0..400 { f.note(FirstKind::Destination, format!("k{i}"), "x", t + 7.0 * 86_400.0); }
        assert!(f.items.len() <= MAX_ITEMS);
    }

    #[test]
    fn persists_and_quarantines() {
        let dir = std::env::temp_dir().join(format!("ts_firsts_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let t = 1_790_000_000.0;
        {
            let mut f = FirstsLog::new(&dir);
            f.note(FirstKind::Network, "net|x", "joined a new network", t);
            f.save_if_dirty();
        }
        assert_eq!(FirstsLog::new(&dir).today(t).len(), 1);
        fs::write(dir.join("new_today.json"), b"{ nope").unwrap();
        assert!(FirstsLog::new(&dir).today(t).is_empty());
        assert!(!dir.join("new_today.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
