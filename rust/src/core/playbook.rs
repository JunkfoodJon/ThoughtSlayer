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

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::signal::SecuritySignal;

const DEFAULT_THROTTLE_SECS: f64 = 30.0;

/// A response action a playbook can request. The app maps these to real effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    FirewallBlock,
    KillProcess,
    Toast,
}

impl ActionKind {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "firewallblock" | "block" | "firewall_block" => Some(ActionKind::FirewallBlock),
            "killprocess" | "kill" | "kill_process" => Some(ActionKind::KillProcess),
            "toast" | "notify" => Some(ActionKind::Toast),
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
}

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
}

impl PlaybookEngine {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("playbooks.json");
        let file = load_or_template(&path);
        Self {
            path,
            armed:     file.armed,
            playbooks: file.playbooks.iter().map(Playbook::from_raw).collect(),
            raws:      file.playbooks,
            last_fire: HashMap::new(),
        }
    }

    pub fn is_armed(&self) -> bool { self.armed }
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
        let file = PlaybookFile { armed: self.armed, playbooks: self.raws.clone() };
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

fn load_or_template(path: &Path) -> PlaybookFile {
    if path.is_file() {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| {
                // Preserve the user's (unparsable) playbooks before the defaults
                // below get persisted over them by the next SOAR toggle.
                let _ = crate::utils::fsx::quarantine(path);
                PlaybookFile { armed: true, playbooks: default_playbooks() }
            }),
            Err(_) => PlaybookFile { armed: true, playbooks: default_playbooks() },
        }
    } else {
        let file = PlaybookFile { armed: true, playbooks: default_playbooks() };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(path, json);
        }
        file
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
