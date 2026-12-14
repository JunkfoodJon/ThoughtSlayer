//! SOAR-lite — automated response playbooks.
//!
//! A playbook is a simple IF→THEN rule: *if* a `SecuritySignal` matches (by kind
//! and minimum severity), *then* run a list of response actions (firewall-block
//! the peer, kill the process, toast the operator). The engine only **decides**
//! what to do — it returns `PlannedAction`s; the app performs the side effects,
//! applying the safety guards (dry-run, protected-process allowlist, elevation).
//!
//! ## Safety model (this feature can break the host — treat with care)
//! - **Global kill-switch** `armed`: when false the engine evaluates nothing.
//! - **Per-playbook `dry_run`** (default `true`): a matching playbook produces
//!   actions flagged dry-run; the app logs "WOULD do X" and executes nothing.
//!   The user flips `dry_run:false` in `data/playbooks.json` only once they trust
//!   what a playbook does.
//! - **Throttle**: a playbook fires at most once per `throttle_secs` so a signal
//!   storm cannot spawn hundreds of blocks.
//! - The destructive `KillProcess` action ships in a playbook that is **disabled
//!   by default**, and the app additionally refuses to kill protected system
//!   processes.
//! - `ContainTree` (BATCH4 I-3) acts only on a **multi-stage** incident (≥ 2
//!   ATT&CK techniques): its programs, and programs they start, are held for
//!   `CONTAIN_SECS` to the addresses they used *before* the incident began.
//!   Its playbook ships disabled and dry-run; the hold is in memory only (it
//!   lifts itself, and on restart), never touches a protected process, and is
//!   listed with Undo in the Action Center.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::signal::SecuritySignal;

const DEFAULT_THROTTLE_SECS: f64 = 30.0;
/// How long a ContainTree hold lasts.
pub const CONTAIN_SECS: f64 = 3600.0;
/// Default playbooks added after the first release, introduced into an
/// existing file once (`PlaybookFile::introduced` remembers it).
const ADDED_LATER: &[&str] = &["contain-multi-stage"];

/// A response action a playbook can request. The app maps these to real effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    FirewallBlock,
    KillProcess,
    Toast,
    /// Hold a multi-stage incident's process tree to its own pre-incident
    /// destinations for `CONTAIN_SECS`.
    ContainTree,
}

impl ActionKind {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "firewallblock" | "block" | "firewall_block" => Some(ActionKind::FirewallBlock),
            "killprocess" | "kill" | "kill_process" => Some(ActionKind::KillProcess),
            "toast" | "notify" => Some(ActionKind::Toast),
            "containtree" | "contain" | "contain_tree" => Some(ActionKind::ContainTree),
            _ => None,
        }
    }
}

/// A concrete action the app should carry out (or simulate, if `dry_run`).
#[derive(Debug, Clone)]
pub struct PlannedAction {
    pub playbook:   String,
    pub kind:       ActionKind,
    pub dry_run:    bool,
    pub target_ip:  Option<String>,
    pub target_pid: u32,
    pub process:    String,
    pub reason:     String,
}

// ── Persisted config ───────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlaybookRaw {
    name: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_true")]
    dry_run: bool,
    #[serde(default)]
    min_severity: u8,
    #[serde(default)]
    kinds: Vec<String>, // SignalKind tags (e.g. "TRIPWIRE"); empty = any
    #[serde(default)]
    actions: Vec<String>, // "FirewallBlock" | "KillProcess" | "Toast"
    #[serde(default = "default_throttle")]
    throttle_secs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlaybookFile {
    #[serde(default = "default_true")]
    armed: bool,
    #[serde(default)]
    playbooks: Vec<PlaybookRaw>,
    /// `ADDED_LATER` playbooks already introduced to this file (deleting one
    /// afterwards keeps it deleted).
    #[serde(default)]
    introduced: Vec<String>,
}

fn all_introduced() -> Vec<String> { ADDED_LATER.iter().map(|s| s.to_string()).collect() }

fn default_true() -> bool { true }
fn default_throttle() -> f64 { DEFAULT_THROTTLE_SECS }

/// Safe default playbook set. All `dry_run` so nothing executes out of the box;
/// the destructive kill playbook is additionally disabled.
fn default_playbooks() -> Vec<PlaybookRaw> {
    vec![
        PlaybookRaw {
            name: "auto-contain-tripwire".into(),
            enabled: true,
            dry_run: true,
            min_severity: 80,
            kinds: vec!["TRIPWIRE".into()],
            actions: vec!["FirewallBlock".into(), "Toast".into()],
            throttle_secs: 30.0,
        },
        PlaybookRaw {
            name: "auto-block-known-bad".into(),
            enabled: true,
            dry_run: true,
            min_severity: 90,
            kinds: vec!["INTEL".into(), "ASN-DROP".into(), "IOC-HASH".into()],
            actions: vec!["FirewallBlock".into(), "Toast".into()],
            throttle_secs: 30.0,
        },
        PlaybookRaw {
            name: "kill-office-spawned-shell".into(),
            enabled: false, // OFF by default — killing a process is destructive
            dry_run: true,
            min_severity: 85,
            kinds: vec!["SPAWN-CHAIN".into(), "MASQUERADE".into()],
            actions: vec!["KillProcess".into(), "FirewallBlock".into(), "Toast".into()],
            throttle_secs: 60.0,
        },
        PlaybookRaw {
            name: "contain-multi-stage".into(),
            enabled: false, // OFF by default — it blocks a program's new destinations
            dry_run: true,
            min_severity: 70,
            kinds: Vec::new(), // any detection; the app acts only on multi-stage incidents
            actions: vec!["ContainTree".into(), "Toast".into()],
            throttle_secs: 300.0,
        },
    ]
}

// ── Runtime form ───────────────────────────────────────────────────

struct Playbook {
    name:          String,
    enabled:       bool,
    dry_run:       bool,
    min_severity:  u8,
    kinds:         Vec<String>,
    actions:       Vec<ActionKind>,
    throttle_secs: f64,
}

impl Playbook {
    fn from_raw(r: &PlaybookRaw) -> Self {
        Self {
            name:          r.name.clone(),
            enabled:       r.enabled,
            dry_run:       r.dry_run,
            min_severity:  r.min_severity,
            kinds:         r.kinds.clone(),
            actions:       r.actions.iter().filter_map(|a| ActionKind::parse(a)).collect(),
            throttle_secs: r.throttle_secs,
        }
    }

    /// Does this playbook's trigger match `sig`?
    fn matches(&self, sig: &SecuritySignal) -> bool {
        if !self.enabled {
            return false;
        }
        if sig.severity < self.min_severity {
            return false;
        }
        if !self.kinds.is_empty() {
            let tag = sig.kind.tag();
            if !self.kinds.iter().any(|k| k.eq_ignore_ascii_case(tag)) {
                return false;
            }
        }
        true
    }
}

pub struct PlaybookEngine {
    path:      PathBuf,
    armed:     bool,
    playbooks: Vec<Playbook>,
    raws:      Vec<PlaybookRaw>, // kept for round-trip persistence
    last_fire: HashMap<String, f64>,
    introduced: Vec<String>,
    save_blocked: Option<String>,
}

impl PlaybookEngine {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("playbooks.json");
        let (mut file, save_blocked) = load_or_template(&path);
        // Playbooks added in later versions appear in an existing file too —
        // as shipped (off / dry-run), once: a file that already names one (or
        // the original three, which a user may have deleted on purpose) is
        // left as it is.
        let missing: Vec<PlaybookRaw> = default_playbooks().into_iter()
            .filter(|d| ADDED_LATER.contains(&d.name.as_str()))
            .filter(|d| !file.playbooks.iter().any(|p| p.name.eq_ignore_ascii_case(&d.name))
                && !file.introduced.iter().any(|n| n.eq_ignore_ascii_case(&d.name))).collect();
        file.introduced.extend(missing.iter().map(|d| d.name.clone()));
        let added = !missing.is_empty();
        file.playbooks.extend(missing);
        let engine = Self {
            path,
            armed:     file.armed,
            playbooks: file.playbooks.iter().map(Playbook::from_raw).collect(),
            raws:      file.playbooks,
            last_fire: HashMap::new(),
            introduced: file.introduced,
            save_blocked,
        };
        if added && engine.path.is_file() { engine.persist(); }
        engine
    }

    pub fn is_armed(&self) -> bool { self.armed }
    /// Why changes aren't saved this session (the user's file couldn't be
    /// loaded, so the safe defaults run and the file is left as it is).
    pub fn save_blocked(&self) -> Option<&str> { self.save_blocked.as_deref() }
    pub fn playbook_count(&self) -> usize { self.playbooks.len() }
    pub fn enabled_count(&self) -> usize {
        self.playbooks.iter().filter(|p| p.enabled).count()
    }

    /// Toggle the global kill-switch and persist it.
    pub fn set_armed(&mut self, on: bool) {
        self.armed = on;
        self.persist();
    }

    /// Evaluate `sig` against every enabled playbook, returning the actions to
    /// perform (empty if disarmed, no match, or throttled). Pure decision logic:
    /// the caller performs the effects and applies dry-run / safety guards.
    pub fn evaluate(&mut self, sig: &SecuritySignal, now: f64) -> Vec<PlannedAction> {
        if !self.armed {
            return Vec::new();
        }
        let mut out: Vec<PlannedAction> = Vec::new();
        let mut fired: Vec<String> = Vec::new();

        for pb in &self.playbooks {
            if !pb.matches(sig) {
                continue;
            }
            // Throttle per playbook.
            let last = self.last_fire.get(&pb.name).copied().unwrap_or(f64::NEG_INFINITY);
            if now - last < pb.throttle_secs {
                continue;
            }
            for &act in &pb.actions {
                out.push(PlannedAction {
                    playbook:   pb.name.clone(),
                    kind:       act,
                    dry_run:    pb.dry_run,
                    target_ip:  sig.remote.clone(),
                    target_pid: sig.pid,
                    process:    sig.process.clone(),
                    reason:     format!("{} [{}] {}", sig.kind.tag(), sig.technique(), sig.detail),
                });
            }
            fired.push(pb.name.clone());
        }

        for name in fired {
            self.last_fire.insert(name, now);
        }
        out
    }

    fn persist(&self) {
        // The user's file couldn't be loaded: what's in memory is the defaults,
        // never written over it.
        if self.save_blocked.is_some() { return; }
        let file = PlaybookFile { armed: self.armed, playbooks: self.raws.clone(), introduced: self.introduced.clone() };
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

/// The file, or the defaults plus why the user's file must be left alone
/// (`Some`): only a file that doesn't exist, or one moved aside, may get the
/// defaults written in its place.
fn load_or_template(path: &Path) -> (PlaybookFile, Option<String>) {
    let defaults = || PlaybookFile { armed: true, playbooks: default_playbooks(), introduced: all_introduced() };
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(file) => (file, None),
            // Preserve the user's (unparsable) playbooks before the defaults
            // get persisted over them by the next SOAR toggle.
            Err(_) => match crate::utils::fsx::quarantine(path) {
                Some(_) => (defaults(), None),
                None => (defaults(), Some("playbooks.json isn't valid and couldn't be moved aside".into())),
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let file = defaults();
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(&file) {
                let _ = crate::utils::fsx::write_atomic(path, json);
            }
            (file, None)
        }
        // Locked by another program, no permission, a disk error.
        Err(e) => (defaults(), Some(format!("playbooks.json couldn't be read ({})", short_io_reason(&e)))),
    }
}

/// A read error in a few words, for a one-line alert (Windows' own text runs
/// past the window's edge): the cause, and the error number to look up.
fn short_io_reason(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(32) | Some(33) => "another program has it open".into(),
        Some(5) => "access denied".into(),
        Some(n) => format!("{}, error {}", e.kind(), n),
        None => e.kind().to_string(),
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::signal::SignalKind;

    fn engine(tag: &str, json: &str) -> PlaybookEngine {
        let dir = std::env::temp_dir().join(format!("ts_soar_{tag}"));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("playbooks.json");
        fs::write(&p, json).unwrap();
        PlaybookEngine::new(&dir)
    }

    fn sig(kind: SignalKind, sev: u8, remote: Option<&str>, pid: u32) -> SecuritySignal {
        SecuritySignal::new(1000.0, pid, "evil.exe", remote.map(|s| s.into()), kind, sev, "d")
    }

    const CFG: &str = r#"{
        "armed": true,
        "playbooks": [
            { "name": "block-intel", "enabled": true, "dry_run": true, "min_severity": 90,
              "kinds": ["INTEL","ASN-DROP"], "actions": ["FirewallBlock","Toast"], "throttle_secs": 30.0 }
        ]
    }"#;

    #[test]
    fn a_new_playbook_arrives_once_off_and_dry_run() {
        let dir = std::env::temp_dir().join("ts_soar_added_later");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("playbooks.json");
        fs::write(&p, CFG).unwrap();
        let e = PlaybookEngine::new(&dir);
        let c = e.raws.iter().find(|r| r.name == "contain-multi-stage").expect("introduced to an existing file");
        assert!(!c.enabled && c.dry_run, "shipped off and dry-run");
        assert_eq!(e.raws.len(), 2, "the original defaults the user removed don't come back");
        assert!(e.playbooks.iter().any(|pb| pb.actions.contains(&ActionKind::ContainTree)));
        // Deleted by the user: it stays deleted.
        fs::write(&p, r#"{"armed":true,"playbooks":[],"introduced":["contain-multi-stage"]}"#).unwrap();
        assert!(PlaybookEngine::new(&dir).raws.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn matching_signal_plans_actions_dry_run() {
        let mut e = engine("match", CFG);
        let acts = e.evaluate(&sig(SignalKind::IntelHit, 95, Some("1.2.3.4"), 10), 1000.0);
        assert_eq!(acts.len(), 2, "FirewallBlock + Toast");
        assert!(acts.iter().all(|a| a.dry_run), "default config is dry-run");
        assert!(acts.iter().any(|a| a.kind == ActionKind::FirewallBlock));
        assert_eq!(acts[0].target_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(acts[0].target_pid, 10);
    }

    #[test]
    fn below_min_severity_does_not_fire() {
        let mut e = engine("sev", CFG);
        let acts = e.evaluate(&sig(SignalKind::IntelHit, 80, Some("1.2.3.4"), 10), 1000.0);
        assert!(acts.is_empty(), "severity 80 < min 90");
    }

    #[test]
    fn wrong_kind_does_not_fire() {
        let mut e = engine("kind", CFG);
        let acts = e.evaluate(&sig(SignalKind::ScanDetected, 95, None, 10), 1000.0);
        assert!(acts.is_empty(), "SCAN not in the playbook's kinds");
    }

    #[test]
    fn disarmed_engine_fires_nothing() {
        let cfg = CFG.replace("\"armed\": true", "\"armed\": false");
        let mut e = engine("disarmed", &cfg);
        assert!(!e.is_armed());
        let acts = e.evaluate(&sig(SignalKind::IntelHit, 95, Some("1.2.3.4"), 10), 1000.0);
        assert!(acts.is_empty(), "disarmed = no evaluation");
    }

    #[test]
    fn throttle_suppresses_rapid_refire() {
        let mut e = engine("throttle", CFG);
        assert!(!e.evaluate(&sig(SignalKind::IntelHit, 95, Some("1.1.1.1"), 1), 1000.0).is_empty());
        // Within the 30s throttle window -> suppressed.
        assert!(e.evaluate(&sig(SignalKind::IntelHit, 95, Some("2.2.2.2"), 2), 1010.0).is_empty());
        // After the window -> fires again.
        assert!(!e.evaluate(&sig(SignalKind::IntelHit, 95, Some("3.3.3.3"), 3), 1040.0).is_empty());
    }

    #[test]
    fn empty_kinds_matches_any_kind() {
        let cfg = r#"{ "armed": true, "playbooks": [
            { "name": "any", "enabled": true, "dry_run": true, "min_severity": 50,
              "kinds": [], "actions": ["Toast"], "throttle_secs": 0.0 } ] }"#;
        let mut e = engine("anykind", cfg);
        assert!(!e.evaluate(&sig(SignalKind::LateralMovement, 75, None, 1), 1.0).is_empty());
        assert!(!e.evaluate(&sig(SignalKind::BaselineDeviation, 50, None, 1), 2.0).is_empty());
    }

    #[test]
    fn disabled_playbook_does_not_fire() {
        let cfg = r#"{ "armed": true, "playbooks": [
            { "name": "off", "enabled": false, "dry_run": true, "min_severity": 0,
              "kinds": [], "actions": ["Toast"], "throttle_secs": 0.0 } ] }"#;
        let mut e = engine("disabled", cfg);
        assert_eq!(e.enabled_count(), 0);
        assert!(e.evaluate(&sig(SignalKind::IntelHit, 99, None, 1), 1.0).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_file_that_couldnt_be_read_is_never_overwritten_by_defaults() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join("ts_soar_locked");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("playbooks.json");
        fs::write(&p, CFG).unwrap();
        // Another program holds the file open with no sharing (a sync client, an editor).
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&p).unwrap();
        let mut e = PlaybookEngine::new(&dir);
        drop(lock);
        // The lock is gone: a later toggle still must not write the defaults over it.
        e.set_armed(false);
        assert_eq!(fs::read_to_string(&p).unwrap(), CFG, "the user's playbooks are untouched");
        assert!(!e.is_armed(), "the toggle still applies this session");
        assert!(e.save_blocked().is_some(), "and the app can say why it isn't saved");
        // Round 4: in a few words, so the one-line alert shows all of it.
        assert_eq!(e.save_blocked(), Some("playbooks.json couldn't be read (another program has it open)"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_template_written_and_all_dry_run() {
        let dir = std::env::temp_dir().join("ts_soar_template");
        let _ = fs::remove_file(dir.join("playbooks.json"));
        let _ = fs::create_dir_all(&dir);
        let e = PlaybookEngine::new(&dir);
        assert!(dir.join("playbooks.json").is_file(), "template written on first run");
        assert!(e.playbook_count() >= 3);
        // The kill playbook must ship disabled.
        assert!(e.enabled_count() < e.playbook_count(), "at least the kill playbook is off");
    }
}
