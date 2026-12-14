//! Tuning rules from feedback (INTELLIGENCE_BATCH2_PLAN A6).
//!
//! A false alarm is a bug (tenet 3). When you mark the same *shape* of case
//! reviewed again and again — the same detection, for the same program, from
//! the same publisher — ThoughtSlayer offers to stop raising it. A rule is:
//!
//! - **scoped**: one detection tag + one program (+ its publisher, so an
//!   impostor of that program is never covered);
//! - **visible**: listed in ACTIONS → TOOLS → TUNING with what it silenced;
//! - **temporary**: it expires (90 days by default) and can be removed;
//! - **quiet, not blind**: it silences the *alert and case* only — the signal
//!   still reaches correlation, so a real multi-stage incident still surfaces.
//!
//! Persisted to `data/tuning.json` (bounded).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Dismissals of one shape before a rule is suggested.
pub const SUGGEST_AFTER: u32 = 3;
pub const DEFAULT_DAYS: f64 = 90.0;
const MAX_RULES: usize = 200;
const MAX_SHAPES: usize = 1000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TuneRule {
    pub id:        u64,
    /// Signal tag ("ANOMALY", "BASELINE", …).
    pub tag:       String,
    /// Program name, lower-case.
    pub process:   String,
    /// Normalised publisher ("" = unsigned / unknown).
    pub publisher: String,
    pub created:   f64,
    pub expires:   f64,
    #[serde(default)]
    pub hits:      u32,
}

/// A shape dismissed often enough to offer a rule.
#[derive(Debug, Clone, PartialEq)]
pub struct Suggestion {
    pub tag:       String,
    pub process:   String,
    pub publisher: String,
    pub count:     u32,
}

#[derive(Serialize, Deserialize, Default)]
struct TuningFile {
    #[serde(default)]
    rules:   Vec<TuneRule>,
    /// shape → dismissals
    #[serde(default)]
    counts:  HashMap<String, u32>,
    #[serde(default)]
    next_id: u64,
}

pub struct Tuning {
    path:  PathBuf,
    file:  TuningFile,
    dirty: bool,
}

fn norm_pub(p: &str) -> String { p.trim().to_ascii_lowercase() }

fn shape(tag: &str, process: &str, publisher: &str) -> String {
    format!("{}|{}|{}", tag.trim().to_ascii_uppercase(), process.trim().to_ascii_lowercase(), norm_pub(publisher))
}

impl Tuning {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("tuning.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let file = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<TuningFile>(&t) {
                Ok(f) => f,
                Err(_) => { let _ = crate::utils::fsx::quarantine(&path); TuningFile::default() }
            },
            Err(_) => TuningFile::default(),
        };
        Self { path, file, dirty: false }
    }

    pub fn rules(&self) -> &[TuneRule] { &self.file.rules }

    /// Detections no rule may silence. They fire only on what no legitimate
    /// program does — code running from no file inside another process, a
    /// decoy touched — so a match *is* the hijack, whoever signed the process
    /// it happened in. A rule keyed on that process would hide its next one.
    pub const NEVER_TUNED: &'static [&'static str] = &["GHOST-THREAD", "CANARY"];

    pub fn tunable(tag: &str) -> bool {
        !Self::NEVER_TUNED.iter().any(|t| t.eq_ignore_ascii_case(tag.trim()))
    }

    /// Count one "reviewed — dismiss" of this shape.
    pub fn note_dismiss(&mut self, tag: &str, process: &str, publisher: &str) {
        if tag.is_empty() || process.trim().is_empty() || !Self::tunable(tag) { return; }
        if self.file.counts.len() >= MAX_SHAPES && !self.file.counts.contains_key(&shape(tag, process, publisher)) { return; }
        *self.file.counts.entry(shape(tag, process, publisher)).or_insert(0) += 1;
        self.dirty = true;
    }

    /// Shapes dismissed ≥ `SUGGEST_AFTER` times that have no rule yet.
    pub fn suggestions(&self) -> Vec<Suggestion> {
        let mut v: Vec<Suggestion> = self.file.counts.iter()
            .filter(|(_, &n)| n >= SUGGEST_AFTER)
            .filter_map(|(k, &n)| {
                let mut it = k.splitn(3, '|');
                let (tag, process, publisher) = (it.next()?, it.next()?, it.next().unwrap_or(""));
                (!self.file.rules.iter().any(|r| shape(&r.tag, &r.process, &r.publisher) == *k))
                    .then(|| Suggestion { tag: tag.into(), process: process.into(), publisher: publisher.into(), count: n })
            })
            .collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then(a.process.cmp(&b.process)));
        v
    }

    /// Adds a rule (0 = refused: the detection can't be silenced, see `tunable`).
    pub fn add_rule(&mut self, tag: &str, process: &str, publisher: &str, now: f64) -> u64 {
        if !Self::tunable(tag) { return 0; }
        let s = shape(tag, process, publisher);
        if let Some(r) = self.file.rules.iter().find(|r| shape(&r.tag, &r.process, &r.publisher) == s) { return r.id; }
        if self.file.rules.len() >= MAX_RULES { self.file.rules.remove(0); }
        self.file.next_id += 1;
        let id = self.file.next_id;
        self.file.rules.push(TuneRule {
            id, tag: tag.trim().to_ascii_uppercase(), process: process.trim().to_ascii_lowercase(),
            publisher: norm_pub(publisher), created: now, expires: now + DEFAULT_DAYS * 86_400.0, hits: 0,
        });
        self.dirty = true;
        id
    }

    /// Remove a rule; returns it (for undo).
    pub fn remove(&mut self, id: u64) -> Option<TuneRule> {
        let i = self.file.rules.iter().position(|r| r.id == id)?;
        self.dirty = true;
        Some(self.file.rules.remove(i))
    }

    /// Does a live rule silence this alert? Counts the hit.
    pub fn suppresses(&mut self, tag: &str, process: &str, publisher: &str, now: f64) -> bool {
        if !Self::tunable(tag) { return false; } // even a rule stored before this changed
        let s = shape(tag, process, publisher);
        match self.file.rules.iter_mut().find(|r| now < r.expires && shape(&r.tag, &r.process, &r.publisher) == s) {
            Some(r) => { r.hits = r.hits.saturating_add(1); self.dirty = true; true }
            None => false,
        }
    }

    /// The live rule for this shape, if any — read-only (counts no hit).
    pub fn rule_for(&self, tag: &str, process: &str, publisher: &str, now: f64) -> Option<&TuneRule> {
        let s = shape(tag, process, publisher);
        self.file.rules.iter().find(|r| now < r.expires && shape(&r.tag, &r.process, &r.publisher) == s)
    }

    /// Drop expired rules.
    pub fn prune(&mut self, now: f64) {
        let before = self.file.rules.len();
        self.file.rules.retain(|r| now < r.expires);
        if self.file.rules.len() != before { self.dirty = true; }
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        self.dirty = false;
        if let Some(parent) = self.path.parent() { let _ = fs::create_dir_all(parent); }
        if let Ok(json) = serde_json::to_string_pretty(&self.file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }

    #[cfg(test)]
    fn mem() -> Self { Self { path: std::env::temp_dir().join("ts_tuning_unused.json"), file: TuningFile::default(), dirty: false } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_dismissals_suggest_a_scoped_expiring_rule() {
        let mut t = Tuning::mem();
        for _ in 0..2 { t.note_dismiss("ANOMALY", "vctip.exe", "Microsoft Corporation"); }
        assert!(t.suggestions().is_empty());
        t.note_dismiss("anomaly", "VCTIP.EXE", "microsoft corporation");
        let s = t.suggestions();
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].tag.as_str(), s[0].process.as_str(), s[0].count), ("ANOMALY", "vctip.exe", 3));
        let id = t.add_rule(&s[0].tag, &s[0].process, &s[0].publisher, 0.0);
        assert!(t.suggestions().is_empty(), "a rule replaces its suggestion");
        assert!(t.suppresses("ANOMALY", "vctip.exe", "Microsoft Corporation", 10.0));
        assert!(!t.suppresses("ANOMALY", "vctip.exe", "", 10.0), "an unsigned copy isn't covered");
        assert!(!t.suppresses("BASELINE", "vctip.exe", "Microsoft Corporation", 10.0), "other detections aren't");
        assert_eq!(t.rules()[0].hits, 1);
        assert!(!t.suppresses("ANOMALY", "vctip.exe", "Microsoft Corporation", DEFAULT_DAYS * 86_400.0 + 1.0), "expired");
        t.prune(DEFAULT_DAYS * 86_400.0 + 1.0);
        assert!(t.rules().is_empty());
        assert_eq!(t.remove(id), None);
    }

    #[test]
    fn hijack_detections_can_never_be_silenced() {
        let mut t = Tuning::mem();
        assert_eq!(t.add_rule("GHOST-THREAD", "svchost.exe", "Microsoft Windows", 0.0), 0, "refused");
        assert!(!t.suppresses("ghost-thread", "svchost.exe", "Microsoft Windows", 1.0));
        for _ in 0..5 { t.note_dismiss("CANARY", "x.exe", ""); }
        assert!(t.suggestions().is_empty(), "never suggested either");
        assert!(Tuning::tunable("REMOTE-CONTROL"));
    }

    #[test]
    fn rule_for_reads_without_counting() {
        let mut t = Tuning::mem();
        t.add_rule("REMOTE-CONTROL", "AnyDesk.exe", "AnyDesk Software GmbH", 100.0);
        let r = t.rule_for("remote-control", "anydesk.exe", "anydesk software gmbh", 200.0).expect("rule");
        assert_eq!((r.created, r.hits), (100.0, 0));
        assert!(t.rule_for("REMOTE-CONTROL", "anydesk.exe", "", 200.0).is_none(), "unsigned copy not covered");
        assert!(t.rule_for("REMOTE-CONTROL", "anydesk.exe", "AnyDesk Software GmbH", 100.0 + DEFAULT_DAYS * 86_400.0).is_none(), "expired");
        assert_eq!(t.rules()[0].hits, 0);
    }

    #[test]
    fn persists_and_quarantines() {
        let dir = std::env::temp_dir().join(format!("ts_tuning_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        {
            let mut t = Tuning::new(&dir);
            t.add_rule("BASELINE", "app.exe", "", 0.0);
            t.save_if_dirty();
        }
        assert_eq!(Tuning::new(&dir).rules().len(), 1);
        fs::write(dir.join("tuning.json"), b"{ bad").unwrap();
        assert!(Tuning::new(&dir).rules().is_empty());
        assert!(!dir.join("tuning.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
