//! Signer continuity ledger (DETECTION_BATCH1 #2, T1554).
//!
//! Remembers, per executable **path**, the binary's SHA-256 and who signed it,
//! across sessions (`data/signer_ledger.json`). When the file at a known path
//! changes:
//!
//! - new hash, **same publisher** → a normal update, recorded silently;
//! - new hash, **different publisher or no longer signed** → the program at a
//!   trusted path was replaced (hijack / supply-chain tamper) → `Swapped`;
//! - unsigned → unsigned with a new hash only alerts under Program Files /
//!   Windows: unsigned user-land tools and dev builds change constantly.
//!
//! This covers every program that talks to the network, where the masquerade
//! check only covers a fixed list of system names. Publisher comparison
//! ignores legal suffixes and allows one name to extend the other ("Google
//! Inc" → "Google LLC", "Microsoft Corporation" / "Microsoft Windows"), so a
//! vendor's routine certificate renewal doesn't read as tampering; the alert
//! always names both signers so a borderline case is easy to judge.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_ENTRIES: usize = 20_000;
/// Paths not seen for this long are forgotten (versioned install folders
/// leave a trail of dead paths behind every update).
const FORGET_AFTER_SECS: f64 = 180.0 * 86_400.0;
const SAVE_THROTTLE_SECS: f64 = 15.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerEntry {
    sha256:       String,
    signed:       bool,
    #[serde(default)]
    signer:       String,
    first_seen:   f64,
    last_changed: f64,
    #[serde(default)]
    last_seen:    f64,
    #[serde(default)]
    changes:      u32,
}

fn yes() -> bool { true }

#[derive(Serialize, Deserialize)]
struct LedgerFile {
    /// Hash every first-seen binary for the ledger (costs one SHA-256 per
    /// executable per session, on the background worker). `false` disables it.
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    entries: HashMap<String, LedgerEntry>,
}

/// What an observation meant for its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerVerdict {
    /// First time this path is seen.
    New,
    /// Same bytes as before.
    Unchanged,
    /// Different bytes from the same publisher (or newly signed) — an update.
    Updated,
    /// An update whose publisher name changed to a related one ("Google LLC"
    /// to "Google Update Tools Ltd": one name's words begin the other's).
    /// Real publishers do rename like this, so it is not a swap, but it is
    /// not nothing either: recorded and said once, never alarmed.
    Renamed {
        old_signer: String,
        new_signer: String,
    },
    /// Different bytes that lost the old signature or changed publisher.
    Swapped {
        old_signer:   String,
        new_signer:   String,
        now_unsigned: bool,
        severity:     u8,
        old_sha256:   String,
        new_sha256:   String,
    },
}

pub struct SignerLedger {
    path:            PathBuf,
    enabled:         bool,
    entries:         HashMap<String, LedgerEntry>,
    protected_roots: Vec<String>,
    dirty:           bool,
    last_save:       f64,
}

impl SignerLedger {
    pub fn new(data_dir: &Path) -> Self {
        let mut l = Self {
            path:            data_dir.join("signer_ledger.json"),
            enabled:         true,
            entries:         HashMap::new(),
            protected_roots: protected_roots_from_env(),
            dirty:           false,
            last_save:       0.0,
        };
        l.load();
        l
    }

    /// Whether binaries should be hashed for the ledger.
    pub fn is_enabled(&self) -> bool { self.enabled }
    pub fn len(&self) -> usize { self.entries.len() }

    /// Record one verified binary. `sha256` must be the real file hash — a
    /// file too large or unreadable to hash is skipped by the caller, never
    /// judged.
    pub fn observe(&mut self, path: &str, sha256: &str, signed: bool, signer: &str, now: f64) -> LedgerVerdict {
        if !self.enabled || path.is_empty() || sha256.is_empty() { return LedgerVerdict::Unchanged; }
        let key = path.to_ascii_lowercase();
        let signer = if signed { signer.trim().to_string() } else { String::new() };
        let protected = self.is_protected(&key);
        self.dirty = true;

        let Some(e) = self.entries.get_mut(&key) else {
            if self.entries.len() >= MAX_ENTRIES { self.evict_oldest(); }
            self.entries.insert(key, LedgerEntry {
                sha256: sha256.to_ascii_lowercase(), signed, signer,
                first_seen: now, last_changed: now, last_seen: now, changes: 0,
            });
            return LedgerVerdict::New;
        };
        e.last_seen = now;

        if e.sha256.eq_ignore_ascii_case(sha256) {
            // Identical bytes: a different verdict is the verifier, not the
            // file (e.g. a catalog not yet registered). Keep the best one so a
            // transient "unsigned" can't weaken the next comparison.
            if signed && !e.signed {
                e.signed = true;
                e.signer = signer;
            }
            return LedgerVerdict::Unchanged;
        }

        let verdict = judge_change(e.signed, &e.signer, signed, &signer, protected);
        let renamed = verdict.is_none() && e.signed && signed
            && publisher_relation(&e.signer, &signer) == Relation::Related;
        let (first_seen, changes) = (e.first_seen, e.changes.saturating_add(1));
        let old = std::mem::replace(e, LedgerEntry {
            sha256: sha256.to_ascii_lowercase(), signed, signer: signer.clone(),
            first_seen, last_changed: now, last_seen: now, changes,
        });
        match verdict {
            Some(severity) => LedgerVerdict::Swapped {
                old_signer: old.signer, new_signer: signer, now_unsigned: !signed,
                severity, old_sha256: old.sha256, new_sha256: sha256.to_ascii_lowercase(),
            },
            None if renamed => LedgerVerdict::Renamed { old_signer: old.signer, new_signer: signer },
            None => LedgerVerdict::Updated,
        }
    }

    fn is_protected(&self, lower_path: &str) -> bool {
        self.protected_roots.iter().any(|r| lower_path.starts_with(r.as_str()))
    }

    fn evict_oldest(&mut self) {
        if let Some(k) = self.entries.iter()
            .min_by(|a, b| a.1.last_seen.partial_cmp(&b.1.last_seen).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(k, _)| k.clone())
        {
            self.entries.remove(&k);
        }
    }

    /// Forget paths unseen for `FORGET_AFTER_SECS`.
    pub fn prune(&mut self, now: f64) {
        let before = self.entries.len();
        self.entries.retain(|_, e| now - e.last_seen.max(e.last_changed) <= FORGET_AFTER_SECS);
        if self.entries.len() != before { self.dirty = true; }
    }

    // ── Persistence ────────────────────────────────────────────────

    fn load(&mut self) {
        let Some(text) = crate::utils::fsx::read_store(&self.path) else { return };
        match serde_json::from_str::<LedgerFile>(&text) {
            Ok(f) => {
                self.enabled = f.enabled;
                self.entries = f.entries.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect();
            }
            // Never overwrite a history we can't read — move it aside.
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); }
        }
    }

    pub fn save_if_dirty(&mut self, now: f64) {
        if !self.dirty || now - self.last_save < SAVE_THROTTLE_SECS { return; }
        self.persist();
        self.last_save = now;
        self.dirty = false;
    }

    pub fn flush(&self) { self.persist(); }

    fn persist(&self) {
        if let Some(parent) = self.path.parent() { let _ = fs::create_dir_all(parent); }
        let file = LedgerFile { enabled: self.enabled, entries: self.entries.clone() };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

/// Severity of a content change at one path, or None when it's an ordinary
/// update. Pure, so the rules are testable on their own.
fn judge_change(old_signed: bool, old_signer: &str, new_signed: bool, new_signer: &str, protected: bool) -> Option<u8> {
    match (old_signed, new_signed) {
        (true, false) => Some(85),                              // lost its signature
        (true, true) if !same_publisher(old_signer, new_signer) => Some(80),
        (true, true) => None,                                   // vendor update
        (false, true) => None,                                  // started signing
        (false, false) if protected => Some(60),                // unsigned swap in a system dir
        (false, false) => None,                                 // dev build / portable tool
    }
}

/// Legal-form tokens ignored when comparing publisher names.
const LEGAL_SUFFIXES: &[&str] = &[
    "inc", "incorporated", "llc", "ltd", "limited", "corp", "corporation", "co",
    "company", "gmbh", "ag", "sa", "sas", "bv", "nv", "plc", "pty", "srl", "spa",
    "oy", "ab", "as", "kk", "lp", "llp",
];

fn publisher_tokens(s: &str) -> Vec<String> {
    s.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty() && !LEGAL_SUFFIXES.contains(t))
        .map(str::to_string)
        .collect()
}

/// How two publisher names relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The same name once legal suffixes are dropped ("Google Inc" / "Google LLC").
    Same,
    /// One name's words begin the other's ("Microsoft" / "Microsoft Windows",
    /// "Adobe" / "Adobe Systems"). Usually the same company; not proof of it.
    Related,
    Different,
}

pub fn publisher_relation(a: &str, b: &str) -> Relation {
    let (ta, tb) = (publisher_tokens(a), publisher_tokens(b));
    if ta.is_empty() || tb.is_empty() {
        return if ta == tb && a.trim().eq_ignore_ascii_case(b.trim()) { Relation::Same } else { Relation::Different };
    }
    if ta == tb { return Relation::Same; }
    let (short, long) = if ta.len() <= tb.len() { (&ta, &tb) } else { (&tb, &ta) };
    if long.starts_with(short) { Relation::Related } else { Relation::Different }
}

/// Same publisher if the names match after dropping legal suffixes, or one
/// name's words start the other's ("microsoft" / "microsoft windows").
pub fn same_publisher(a: &str, b: &str) -> bool {
    publisher_relation(a, b) != Relation::Different
}

/// Lower-case `Program Files`, `Program Files (x86)` and Windows roots, each
/// with a trailing backslash so `C:\Windows2\` doesn't match `C:\Windows`.
fn protected_roots_from_env() -> Vec<String> {
    let mut roots: Vec<String> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .filter(|p| !p.trim().is_empty())
        .map(|p| {
            let mut p = p.trim().to_ascii_lowercase();
            if !p.ends_with('\\') { p.push('\\'); }
            p
        })
        .collect();
    roots.sort();
    roots.dedup();
    roots
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(tag: &str) -> SignerLedger {
        let dir = std::env::temp_dir().join(format!("ts_ledger_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let mut l = SignerLedger::new(&dir);
        l.protected_roots = vec![r"c:\program files\".into(), r"c:\windows\".into()];
        l
    }

    const APP: &str = r"C:\Users\u\AppData\Local\Tool\app.exe";
    const SYS: &str = r"C:\Program Files\Vendor\svc.exe";

    #[test]
    fn lifecycle_new_unchanged_updated_swapped() {
        let mut l = ledger("life");
        assert_eq!(l.observe(APP, "aa", true, "Contoso Ltd", 1.0), LedgerVerdict::New);
        assert_eq!(l.observe(&APP.to_uppercase(), "AA", true, "Contoso Ltd", 2.0), LedgerVerdict::Unchanged,
            "path and hash compare case-insensitively");
        assert_eq!(l.observe(APP, "bb", true, "Contoso Limited", 3.0), LedgerVerdict::Updated);
        match l.observe(APP, "cc", false, "", 4.0) {
            LedgerVerdict::Swapped { severity, now_unsigned, old_signer, .. } => {
                assert_eq!((severity, now_unsigned), (85, true));
                assert_eq!(old_signer, "Contoso Limited");
            }
            v => panic!("expected swap, got {v:?}"),
        }
        // Adopted: the same unsigned bytes again are not a second alert.
        assert_eq!(l.observe(APP, "cc", false, "", 5.0), LedgerVerdict::Unchanged);
        assert_eq!(l.observe(APP, "dd", true, "Contoso Ltd", 6.0), LedgerVerdict::Updated, "re-signed");
        match l.observe(APP, "ee", true, "Fabrikam Inc", 7.0) {
            LedgerVerdict::Swapped { severity, new_signer, old_sha256, new_sha256, .. } => {
                assert_eq!(severity, 80);
                assert_eq!(new_signer, "Fabrikam Inc");
                assert_eq!((old_sha256.as_str(), new_sha256.as_str()), ("dd", "ee"));
            }
            v => panic!("expected swap, got {v:?}"),
        }
    }

    #[test]
    fn unsigned_changes_only_alert_in_protected_dirs() {
        let mut l = ledger("protected");
        l.observe(APP, "01", false, "", 1.0);
        assert_eq!(l.observe(APP, "02", false, "", 2.0), LedgerVerdict::Updated, "dev build churn");
        l.observe(SYS, "01", false, "", 1.0);
        assert!(matches!(l.observe(SYS, "02", false, "", 2.0), LedgerVerdict::Swapped { severity: 60, .. }));
    }

    #[test]
    fn same_hash_keeps_best_verdict() {
        let mut l = ledger("best");
        l.observe(SYS, "ff", true, "Vendor Corp", 1.0);
        // A transient verification failure on identical bytes...
        assert_eq!(l.observe(SYS, "ff", false, "", 2.0), LedgerVerdict::Unchanged);
        // ...must not turn a later genuine unsigned swap into a mere 60.
        assert!(matches!(l.observe(SYS, "fe", false, "", 3.0), LedgerVerdict::Swapped { severity: 85, .. }));
    }

    #[test]
    fn a_related_publisher_name_is_an_update_that_gets_said() {
        assert_eq!(publisher_relation("Google Inc", "Google LLC"), Relation::Same);
        assert_eq!(publisher_relation("Google LLC", "Google Update Tools Ltd"), Relation::Related);
        assert_eq!(publisher_relation("Adobe Inc.", "Adobe Systems Incorporated"), Relation::Related);
        assert_eq!(publisher_relation("Google LLC", "Goggle LLC"), Relation::Different);
        let mut l = ledger("renamed");
        const P: &str = r"C:\Program Files\App\app.exe";
        assert_eq!(l.observe(P, "aa", true, "Google LLC", 1.0), LedgerVerdict::New);
        // The same name in another legal form: an ordinary update, silent.
        assert_eq!(l.observe(P, "bb", true, "Google Inc", 2.0), LedgerVerdict::Updated);
        // A longer name that starts the same: an update, but recorded.
        assert_eq!(l.observe(P, "cc", true, "Google Update Tools Ltd", 3.0),
            LedgerVerdict::Renamed { old_signer: "Google Inc".into(), new_signer: "Google Update Tools Ltd".into() });
        // An unrelated name is still a swap.
        assert!(matches!(l.observe(P, "dd", true, "Fabrikam Inc", 4.0), LedgerVerdict::Swapped { severity: 80, .. }));
    }

    #[test]
    fn publisher_matching() {
        assert!(same_publisher("Google Inc", "Google LLC"));
        assert!(same_publisher("Microsoft Corporation", "Microsoft Windows"));
        assert!(same_publisher("Mozilla Corporation", "Mozilla Corporation"));
        assert!(!same_publisher("Microsoft Corporation", "Fabrikam Inc"));
        assert!(!same_publisher("Google LLC", "Goggle LLC"));
        assert!(!same_publisher("Contoso", ""));
    }

    #[test]
    fn empty_hash_or_path_is_never_judged() {
        let mut l = ledger("empty");
        assert_eq!(l.observe(APP, "", true, "x", 1.0), LedgerVerdict::Unchanged);
        assert_eq!(l.observe("", "aa", true, "x", 1.0), LedgerVerdict::Unchanged);
        assert_eq!(l.len(), 0);
    }

    #[test]
    fn prune_and_cap() {
        let mut l = ledger("prune");
        l.observe(APP, "aa", true, "x", 0.0);
        l.observe(SYS, "bb", true, "x", FORGET_AFTER_SECS);
        l.prune(FORGET_AFTER_SECS + 10.0);
        assert_eq!(l.len(), 1);
        for i in 0..(MAX_ENTRIES + 5) {
            l.observe(&format!(r"C:\bulk\{i}.exe"), "aa", false, "", FORGET_AFTER_SECS + i as f64);
        }
        assert!(l.len() <= MAX_ENTRIES);
    }

    #[test]
    fn persists_disable_flag_and_quarantines_corrupt_store() {
        let dir = std::env::temp_dir().join(format!("ts_ledger_persist_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        {
            let mut l = SignerLedger::new(&dir);
            l.observe(APP, "aa", true, "Contoso", 1.0);
            l.flush();
        }
        let mut l2 = SignerLedger::new(&dir);
        assert!(l2.is_enabled());
        assert!(matches!(l2.observe(APP, "bb", false, "", 2.0), LedgerVerdict::Swapped { .. }),
            "history survives a restart");
        // A user can switch hashing off; an old file without the flag stays on.
        fs::write(dir.join("signer_ledger.json"), br#"{"enabled": false}"#).unwrap();
        assert!(!SignerLedger::new(&dir).is_enabled());
        fs::write(dir.join("signer_ledger.json"), br#"{"entries": {}}"#).unwrap();
        assert!(SignerLedger::new(&dir).is_enabled());
        fs::write(dir.join("signer_ledger.json"), b"{ torn").unwrap();
        assert_eq!(SignerLedger::new(&dir).len(), 0);
        assert!(!dir.join("signer_ledger.json").exists(), "moved aside, not overwritten");
        let _ = fs::remove_dir_all(&dir);
    }
}
