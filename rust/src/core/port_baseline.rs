//! Learned per-process remote-port baseline.
//!
//! Each process accumulates the set of *remote* ports it connects to. After a
//! short learning phase (the first `MIN_OBS` observations) the baseline is
//! considered trained; a subsequent connection to a port outside that set is
//! reported as a behavioural deviation (e.g. `chrome.exe` suddenly reaching
//! `:4444`). The new port is then adopted into the baseline so it alerts once,
//! and the profile adapts over time.
//!
//! Baselines persist to `data/port_baselines.json` so training carries across
//! sessions — a loaded profile is treated as already trained.
//!
//! This complements the *static* `process_policy` engine: policies are declared
//! up-front; this baseline is learned from observed behaviour.
//!
//! Unidentified processes (the resolver's "<exited>" / "PID:n" stand-ins) are
//! never profiled: one "<exited>" profile would pool every process we couldn't
//! open and could then alert under a name that isn't a program.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::process_resolver::is_placeholder_name;

/// Observations required before a process is considered trained.
const MIN_OBS: u32 = 12;
/// Minimum seconds between throttled autosaves.
const SAVE_THROTTLE_SECS: f64 = 15.0;

struct ProcBaseline {
    ports:     HashSet<u16>,
    obs_count: u32,
    learned:   bool,
}

impl ProcBaseline {
    fn new() -> Self {
        Self { ports: HashSet::new(), obs_count: 0, learned: false }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct BaselineFile {
    #[serde(default)]
    profiles: HashMap<String, Vec<u16>>,
    /// Observations per process, so a profile loads as trained only if it
    /// was. Absent in files written before this field (those load trained,
    /// as they always did).
    #[serde(default)]
    obs: HashMap<String, u32>,
}

pub struct PortBaselineDetector {
    path:      PathBuf,
    profiles:  HashMap<String, ProcBaseline>,
    dirty:     bool,
    last_save: f64,
}

impl PortBaselineDetector {
    pub fn new(data_dir: &Path) -> Self {
        let mut det = Self {
            path:      data_dir.join("port_baselines.json"),
            profiles:  HashMap::new(),
            dirty:     false,
            last_save: 0.0,
        };
        det.load();
        det
    }

    /// Observe a connection from `process` to `remote_port`.
    /// Returns an alert string the first time a *trained* process reaches a port
    /// outside its baseline; None while still learning or for known ports.
    pub fn observe(&mut self, process: &str, remote_port: u16, _now: f64) -> Option<String> {
        if is_placeholder_name(process) || remote_port == 0 {
            return None;
        }
        let key = process.to_lowercase();
        let p = self.profiles.entry(key).or_insert_with(ProcBaseline::new);
        p.obs_count = p.obs_count.saturating_add(1);

        if p.ports.contains(&remote_port) {
            return None; // already part of this process's normal profile
        }

        let learned = p.learned || p.obs_count > MIN_OBS;
        p.ports.insert(remote_port);
        self.dirty = true;

        if !learned {
            return None; // still learning — record the port silently
        }
        p.learned = true;
        Some(format!(
            "BASELINE: {} \u{2192} new remote port {} (outside its {}-port profile)",
            process, remote_port, p.ports.len().saturating_sub(1),
        ))
    }

    /// Number of processes with a baseline (for diagnostics).
    pub fn profile_count(&self) -> usize { self.profiles.len() }

    // ── Persistence ────────────────────────────────────────────────

    fn load(&mut self) {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            // There, but unreadable as text (saved in another encoding, say):
            // set it aside, or the next save would replace it with an empty one.
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); return; }
        };
        let file: BaselineFile = match serde_json::from_str(&text) {
            Ok(f) => f,
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); return; }
        };
        let mut dropped = 0usize;
        let obs = file.obs;
        for (proc, ports) in file.profiles {
            // A pooled profile from before placeholders were excluded: it
            // describes no single program. Dropped (and the store rewritten
            // on the next save) rather than kept as dead weight.
            if is_placeholder_name(&proc) { dropped += 1; continue; }
            let mut b = ProcBaseline::new();
            b.ports = ports.into_iter().collect();
            match obs.get(&proc) {
                // As trained as it was when saved (a program seen once used
                // to alert on its next new port after any restart).
                Some(&n) => { b.obs_count = n; b.learned = n > MIN_OBS; }
                None => { b.learned = true; b.obs_count = MIN_OBS + 1; }
            }
            self.profiles.insert(proc.to_lowercase(), b);
        }
        if dropped > 0 {
            self.dirty = true;
            log::info!("port baseline: dropped {dropped} profile(s) for unidentified processes");
        }
    }

    /// Persist if changed, throttled to avoid frequent disk writes.
    pub fn save_if_dirty(&mut self, now: f64) {
        if !self.dirty || now - self.last_save < SAVE_THROTTLE_SECS {
            return;
        }
        self.persist();
        self.last_save = now;
        self.dirty = false;
    }

    /// Force a persist (call on shutdown).
    pub fn flush(&self) {
        self.persist();
    }

    fn persist(&self) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let profiles = self.profiles.iter()
            .map(|(k, v)| {
                let mut ports: Vec<u16> = v.ports.iter().copied().collect();
                ports.sort_unstable();
                (k.clone(), ports)
            })
            .collect();
        let obs = self.profiles.iter()
            .map(|(k, v)| (k.clone(), if v.learned { v.obs_count.max(MIN_OBS + 1) } else { v.obs_count }))
            .collect();
        let file = BaselineFile { profiles, obs };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn detector(tag: &str) -> PortBaselineDetector {
        let dir = std::env::temp_dir().join(format!("ts_baseline_{tag}"));
        let _ = fs::create_dir_all(&dir);
        let _ = fs::remove_file(dir.join("port_baselines.json"));
        PortBaselineDetector::new(&dir)
    }

    #[test]
    fn learns_then_flags_deviation() {
        let mut d = detector("learn");
        // Train on port 443 past the learning threshold — no alerts.
        for _ in 0..(MIN_OBS + 2) {
            assert!(d.observe("chrome.exe", 443, 0.0).is_none());
        }
        // A brand-new port on a trained process is flagged exactly once.
        assert!(d.observe("chrome.exe", 4444, 0.0).is_some());
        assert!(d.observe("chrome.exe", 4444, 0.0).is_none(), "should not re-alert");
        // A known baseline port stays quiet.
        assert!(d.observe("chrome.exe", 443, 0.0).is_none());
    }

    #[test]
    fn multi_port_learning_no_false_positive() {
        let mut d = detector("multi");
        // A process that legitimately uses several ports during learning.
        for p in [80u16, 443, 8080] {
            for _ in 0..5 {
                assert!(d.observe("svc.exe", p, 0.0).is_none());
            }
        }
        // All three learned ports remain quiet after training.
        for p in [80u16, 443, 8080] {
            assert!(d.observe("svc.exe", p, 0.0).is_none());
        }
    }

    #[test]
    fn empty_inputs_ignored() {
        let mut d = detector("empty");
        assert!(d.observe("", 443, 0.0).is_none());
        assert!(d.observe("x.exe", 0, 0.0).is_none());
        assert_eq!(d.profile_count(), 0);
    }

    #[test]
    fn unidentified_processes_are_never_profiled() {
        let mut d = detector("placeholder");
        // Enough traffic that a real process would train and then alert.
        for name in ["<exited>", "PID:4242"] {
            for p in 0..(MIN_OBS as u16 + 5) {
                assert!(d.observe(name, 1000 + p, 0.0).is_none(), "{name} must never alert");
            }
        }
        assert_eq!(d.profile_count(), 0);
    }

    #[test]
    fn placeholder_profiles_are_dropped_on_load() {
        let dir = std::env::temp_dir().join(format!("ts_baseline_phload_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("port_baselines.json");
        fs::write(&path, r#"{"profiles": {"<exited>": [443, 8080], "pid:4242": [53], "chrome.exe": [443]}}"#).unwrap();
        let mut d = PortBaselineDetector::new(&dir);
        assert_eq!(d.profile_count(), 1, "only the real program survives");
        assert!(d.observe("chrome.exe", 4444, 0.0).is_some(), "real profile kept and still trained");
        // The cleanup is persisted on the next save (the store was marked dirty).
        d.save_if_dirty(1_000.0);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("<exited>") && !text.contains("pid:4242") && text.contains("chrome.exe"));
        let _ = fs::remove_dir_all(&dir);
    }
}
