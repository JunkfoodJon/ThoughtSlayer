//! Lateral movement / internal subnet sweep detection.
//!
//! Tracks per-process distinct private LAN IP addresses contacted within a
//! rolling time window.  When a single process contacts 10+ distinct private
//! hosts within 60 seconds the detector fires a lateral-movement alert.
//!
//! This catches reconnaissance / ARP-sweep / worm propagation patterns that
//! the existing port-sweep detector (`scan_detector`) cannot — it targets the
//! *across-IP* pattern instead of the *per-IP multi-port* pattern.
//!
//! Unidentified processes (the resolver's "<exited>" / "PID:n" stand-ins) are
//! not tracked: every process we couldn't open shares the "<exited>" name, so
//! ten of them each reaching one LAN host would read as one process sweeping
//! the subnet.

use std::collections::{HashMap, HashSet};

use crate::core::process_resolver::is_placeholder_name;

// ── Detector ───────────────────────────────────────────────────────

pub struct LateralMovementDetector {
    /// process_name_lower → Vec<(remote_ip, timestamp)>
    proc_log:    HashMap<String, Vec<(String, f64)>>,

    /// Processes that have already triggered an alert this window.
    /// Suppresses duplicate alerts until the count drops back below threshold.
    alerted:     HashSet<String>,

    /// Rolling window duration in seconds (default: 60).
    pub window_secs: f64,

    /// Number of distinct private IPs that must be contacted within the window
    /// before an alert fires (default: 10).
    pub threshold:   usize,
}

impl Default for LateralMovementDetector {
    fn default() -> Self { Self::new() }
}

impl LateralMovementDetector {
    pub fn new() -> Self {
        Self {
            proc_log:    HashMap::new(),
            alerted:     HashSet::new(),
            window_secs: 60.0,
            threshold:   10,
        }
    }

    /// Record a private-IP connection from the given process.
    ///
    /// Only call this when `remote_ip` is a private/LAN address — the caller
    /// must pre-filter using `is_private_ip()`.
    ///
    /// Returns `Some(alert_message)` the **first** time the threshold is
    /// crossed for a given process.  Further calls while the count stays above
    /// the threshold return `None` to avoid flooding the alert panel.
    /// Unidentified processes are ignored (see the module docs).
    pub fn observe(&mut self, process_name: &str, remote_ip: &str, ts: f64) -> Option<String> {
        if is_placeholder_name(process_name) { return None; }
        let key    = process_name.to_lowercase();
        let cutoff = ts - self.window_secs;

        let entries = self.proc_log.entry(key.clone()).or_default();

        // Drop entries that have aged out of the window.
        entries.retain(|(_, t)| *t >= cutoff);

        // Only add this IP if it is not already tracked in the current window.
        let already_tracked = entries.iter().any(|(ip, _)| ip == remote_ip);
        if !already_tracked {
            entries.push((remote_ip.to_string(), ts));
        }

        let distinct: HashSet<&str> = entries.iter().map(|(ip, _)| ip.as_str()).collect();
        let count = distinct.len();

        if count >= self.threshold && !self.alerted.contains(&key) {
            self.alerted.insert(key);
            Some(format!(
                "{} contacted {} distinct LAN hosts in {:.0}s \u{2014} possible lateral movement",
                process_name, count, self.window_secs,
            ))
        } else {
            None
        }
    }

    /// Prune stale entries and reset alert-suppression for processes whose
    /// distinct-IP count has fallen back below the threshold.
    ///
    /// Call this on the same periodic tick as `ScanDetector::prune_all`.
    pub fn prune_all(&mut self, now: f64) {
        let cutoff    = now - self.window_secs;
        let threshold = self.threshold;

        // Prune stale entries from every tracked process.
        for entries in self.proc_log.values_mut() {
            entries.retain(|(_, t)| *t >= cutoff);
        }
        self.proc_log.retain(|_, v| !v.is_empty());

        // Reset alert suppression for processes that are no longer above the
        // threshold — allows re-alerting if they spike again later.
        self.alerted.retain(|key| {
            if let Some(entries) = self.proc_log.get(key) {
                let distinct: HashSet<&str> = entries.iter()
                    .filter(|(_, t)| *t >= cutoff)
                    .map(|(ip, _)| ip.as_str())
                    .collect();
                distinct.len() >= threshold
            } else {
                false
            }
        });
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sweep(d: &mut LateralMovementDetector, process: &str, hosts: usize, t0: f64) -> Vec<String> {
        (0..hosts)
            .filter_map(|i| d.observe(process, &format!("192.168.1.{}", i + 10), t0 + i as f64))
            .collect()
    }

    #[test]
    fn a_real_process_sweeping_the_lan_alerts_once() {
        let mut d = LateralMovementDetector::new();
        let alerts = sweep(&mut d, "scanner.exe", 15, 1000.0);
        assert_eq!(alerts.len(), 1, "one alert while above threshold: {alerts:?}");
        assert!(alerts[0].contains("scanner.exe") && alerts[0].contains("10 distinct"));
        // Repeat contacts to hosts already counted don't add up.
        let mut again = LateralMovementDetector::new();
        for _ in 0..30 { assert!(again.observe("app.exe", "192.168.1.5", 1000.0).is_none()); }
    }

    #[test]
    fn unidentified_processes_are_never_tracked() {
        let mut d = LateralMovementDetector::new();
        // Many unopenable processes each reaching LAN hosts — pooled under
        // "<exited>" this used to read as one process sweeping the subnet.
        for name in ["<exited>", "PID:4242", "pid:4242", ""] {
            assert!(sweep(&mut d, name, 20, 1000.0).is_empty(), "{name:?} must never alert");
        }
        assert!(d.proc_log.is_empty() && d.alerted.is_empty(), "nothing kept for them");
    }

    #[test]
    fn suppression_resets_after_the_window() {
        let mut d = LateralMovementDetector::new();
        assert_eq!(sweep(&mut d, "worm.exe", 12, 1000.0).len(), 1);
        d.prune_all(1000.0 + d.window_secs + 20.0);
        assert!(d.proc_log.is_empty());
        assert_eq!(sweep(&mut d, "worm.exe", 12, 2000.0).len(), 1, "a later sweep alerts again");
    }
}
