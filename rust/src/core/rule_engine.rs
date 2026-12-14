//! Temporal and statistical behavioural rule engine.
//!
//! Rules are loaded from `data/behavior_rules.json` and evaluated against
//! every new connection event.  Each rule specifies:
//!
//! - a process filter (`"*"` = any, or exact name case-insensitive)
//! - a metric (`conn_rate` | `country_diversity`)
//! - a numeric threshold
//! - a rolling time window in seconds
//! - an action tag (currently `"alert"`)
//!
//! Example JSON:
//! ```json
//! {
//!   "rules": [
//!     { "id": "svchost_burst",
//!       "process": "svchost.exe", "metric": "conn_rate",
//!       "threshold": 10, "window_secs": 10,
//!       "action": "alert", "description": "svchost connection burst" },
//!     { "id": "multi_country",
//!       "process": "*", "metric": "country_diversity",
//!       "threshold": 5, "window_secs": 60,
//!       "action": "alert", "description": "process contacting many countries" }
//!   ]
//! }
//! ```
//!
//! Supported metrics
//! -----------------
//! | Metric              | What it counts                                     |
//! |---------------------|----------------------------------------------------|
//! | `conn_rate`         | Total new connections for the process in window    |
//! | `country_diversity` | Distinct destination country codes in window       |

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Deserialize;

use crate::core::process_resolver::is_shared_placeholder;

// ── Rule definition ────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct BehaviorRule {
    /// Unique identifier for this rule.
    pub id:          String,
    /// Exact process name (case-insensitive) or `"*"` to match any process.
    pub process:     String,
    /// `"conn_rate"` or `"country_diversity"`.
    pub metric:      String,
    pub threshold:   f64,
    pub window_secs: f64,
    /// Currently `"alert"` — reserved for future `"block"` support.
    #[allow(dead_code)] // reserved: parsed from config, not yet acted on
    pub action:      String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize)]
struct RulesFile {
    rules: Vec<BehaviorRule>,
}

// ── Rule engine ────────────────────────────────────────────────────

pub struct RuleEngine {
    pub rules: Vec<BehaviorRule>,

    /// (rule_id, process_lower) → rolling observation window.
    ///
    /// For `conn_rate`:         each entry is `(".", timestamp)`.
    /// For `country_diversity`: each entry is `(country_code, timestamp)`.
    windows: HashMap<(String, String), Vec<(String, f64)>>,

    /// (rule_id, process_lower) pairs that have already fired this window.
    /// Cleared in `prune_all` once the metric drops back below threshold.
    alerted: HashSet<(String, String)>,
}

impl RuleEngine {
    /// Load rules from `data/behavior_rules.json`.  Falls back to an
    /// opinionated built-in default set when the file is missing or malformed.
    pub fn new(data_dir: &Path) -> Self {
        let rules = Self::load_rules(data_dir);
        Self {
            rules,
            windows: HashMap::new(),
            alerted: HashSet::new(),
        }
    }

    fn load_rules(data_dir: &Path) -> Vec<BehaviorRule> {
        let path = data_dir.join("behavior_rules.json");
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Ok(file) = serde_json::from_str::<RulesFile>(&content) {
                return file.rules;
            }
        }
        default_rules()
    }

    /// Number of rules currently loaded.
    #[allow(dead_code)] // public API — rule-count for status/diagnostics
    pub fn rule_count(&self) -> usize { self.rules.len() }

    /// Evaluate all applicable rules against a new connection event.
    ///
    /// - `process_name`: the owning process (as-resolved, may be empty)
    /// - `country_code`: two-letter ISO code from GeoIP; empty if unavailable
    /// - `now`:          current Unix time as f64 seconds
    ///
    /// Returns a (possibly empty) list of alert strings.  Each string fires
    /// once per window per (rule, process) pair to avoid flooding the panel.
    ///
    /// Processes we couldn't open are skipped: they all share the "<exited>"
    /// name, so a `"*"` rule would count them as one process and alert under
    /// a name that isn't a program. A "PID:n" name is kept — it is one
    /// specific process (opened, path unreadable), and a rule window is short
    /// and in-memory, so an alert naming it is accurate.
    pub fn evaluate(
        &mut self,
        process_name: &str,
        country_code: &str,
        now:          f64,
    ) -> Vec<String> {
        if is_shared_placeholder(process_name) { return Vec::new(); }

        let pname_lower = process_name.to_lowercase();
        let mut alerts  = Vec::new();

        // Iterate by index so we can borrow `self.windows` and `self.alerted`
        // mutably without fighting the borrow checker on `self.rules`.
        for i in 0..self.rules.len() {
            let rule_proc_lower = self.rules[i].process.to_lowercase();

            // Process filter: "*" matches everything; otherwise exact match.
            if rule_proc_lower != "*" && rule_proc_lower != pname_lower {
                continue;
            }

            let rule_id     = self.rules[i].id.clone();
            let metric      = self.rules[i].metric.clone();
            let threshold   = self.rules[i].threshold;
            let window_secs = self.rules[i].window_secs;
            let description = self.rules[i].description.clone();

            let wkey   = (rule_id.clone(), pname_lower.clone());
            let cutoff = now - window_secs;

            // Prune + append.
            let entries = self.windows.entry(wkey.clone()).or_default();
            entries.retain(|(_, t)| *t >= cutoff);

            match metric.as_str() {
                "conn_rate" => {
                    entries.push((".".to_string(), now));
                }
                "country_diversity" => {
                    if !country_code.is_empty() {
                        entries.push((country_code.to_string(), now));
                    }
                }
                _ => {} // unrecognised metric — ignore
            }

            // Evaluate threshold.
            let value: f64 = match metric.as_str() {
                "conn_rate" => entries.len() as f64,
                "country_diversity" => {
                    let distinct: HashSet<&str> = entries.iter()
                        .map(|(v, _)| v.as_str())
                        .collect();
                    distinct.len() as f64
                }
                _ => 0.0,
            };

            if value >= threshold && !self.alerted.contains(&wkey) {
                self.alerted.insert(wkey);
                let label = if description.is_empty() {
                    format!("rule:{}", rule_id)
                } else {
                    description
                };
                alerts.push(format!(
                    "RULE [{}] {} \u{2014} {}: {:.0} in {:.0}s",
                    rule_id, label, process_name, value, window_secs,
                ));
            }
        }

        alerts
    }

    /// Prune stale window entries and reset alert suppression for rules whose
    /// metric has dropped back below threshold.  Call on each sparkline tick.
    pub fn prune_all(&mut self, now: f64) {
        // Remove entries older than the most generous possible window (600s)
        // so the HashMap doesn't grow unboundedly between ticks.
        const MAX_WINDOW: f64 = 600.0;
        for entries in self.windows.values_mut() {
            entries.retain(|(_, t)| now - t < MAX_WINDOW);
        }
        self.windows.retain(|_, v| !v.is_empty());

        // Reset suppression for (rule, process) pairs now below threshold.
        let windows  = &self.windows;
        let rules    = &self.rules;
        self.alerted.retain(|(rule_id, proc)| {
            if let Some(rule) = rules.iter().find(|r| r.id == *rule_id) {
                let cutoff = now - rule.window_secs;
                if let Some(entries) = windows.get(&(rule_id.clone(), proc.clone())) {
                    let active: Vec<_> = entries.iter()
                        .filter(|(_, t)| *t >= cutoff)
                        .collect();
                    let value: f64 = match rule.metric.as_str() {
                        "conn_rate" => active.len() as f64,
                        "country_diversity" => {
                            let distinct: HashSet<&str> = active.iter()
                                .map(|(v, _)| v.as_str())
                                .collect();
                            distinct.len() as f64
                        }
                        _ => 0.0,
                    };
                    value >= rule.threshold
                } else {
                    false
                }
            } else {
                false
            }
        });
    }
}

// ── Built-in default rules ─────────────────────────────────────────

// Two rules that used to be here are gone (2026-11-16), because both fired on
// ordinary use: "svchost.exe: 10 connections in 10 s" (Windows Update does
// that, and every svchost instance is pooled under the one name) and "any
// program reaching 5 countries in 60 s" (a browser does that all day). The
// learned per-program baselines (BASELINE, ANOMALY) cover the same ground
// with each program's own normal. They can still be written by hand in
// behavior_rules.json: metric "conn_rate" / "country_diversity".
fn default_rules() -> Vec<BehaviorRule> {
    vec![
        BehaviorRule {
            id:          "powershell_rate".to_string(),
            process:     "powershell.exe".to_string(),
            metric:      "conn_rate".to_string(),
            threshold:   5.0,
            window_secs: 30.0,
            action:      "alert".to_string(),
            description: "PowerShell connection burst".to_string(),
        },
        BehaviorRule {
            id:          "cmd_rate".to_string(),
            process:     "cmd.exe".to_string(),
            metric:      "conn_rate".to_string(),
            threshold:   3.0,
            window_secs: 30.0,
            action:      "alert".to_string(),
            description: "cmd.exe unexpected connections".to_string(),
        },
    ]
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Engine with the built-in default rules (no rules file in the dir),
    /// plus the country-diversity rule as a user would write it in
    /// behavior_rules.json (it is no longer a built-in default).
    fn engine(tag: &str) -> RuleEngine {
        let dir = std::env::temp_dir().join(format!("ts_rules_{tag}_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::remove_file(dir.join("behavior_rules.json"));
        let mut e = RuleEngine::new(&dir);
        e.rules.push(BehaviorRule {
            id:          "multi_country".to_string(),
            process:     "*".to_string(),
            metric:      "country_diversity".to_string(),
            threshold:   5.0,
            window_secs: 60.0,
            action:      "alert".to_string(),
            description: "Process contacting many countries".to_string(),
        });
        e
    }

    #[test]
    fn the_defaults_do_not_fire_on_ordinary_use() {
        // A browser reaches five countries in a minute, and Windows Update
        // makes svchost bursts: neither is a built-in rule any more.
        let ids: Vec<String> = default_rules().into_iter().map(|r| r.id).collect();
        assert!(!ids.iter().any(|i| i == "multi_country" || i == "svchost_burst"), "{ids:?}");
        assert!(ids.iter().any(|i| i == "powershell_rate") && ids.iter().any(|i| i == "cmd_rate"));
    }

    const COUNTRIES: [&str; 6] = ["US", "DE", "RU", "CN", "BR", "SC"];

    #[test]
    fn country_diversity_fires_for_a_real_process_once() {
        let mut e = engine("real");
        let fired: Vec<String> = COUNTRIES.iter().enumerate()
            .flat_map(|(i, cc)| e.evaluate("app.exe", cc, 100.0 + i as f64))
            .collect();
        assert_eq!(fired.len(), 1, "fires once per window: {fired:?}");
        assert!(fired[0].contains("multi_country") && fired[0].contains("app.exe"));
    }

    #[test]
    fn unopenable_processes_are_never_evaluated() {
        let mut e = engine("placeholder");
        // Six unrelated unopenable processes, one country each: pooled under
        // "<exited>" this used to read as one process hitting six countries.
        for name in ["<exited>", ""] {
            for (i, cc) in COUNTRIES.iter().enumerate() {
                assert!(e.evaluate(name, cc, 100.0 + i as f64).is_empty(), "{name:?} must never alert");
            }
        }
        assert!(e.windows.is_empty(), "no rolling window is kept for them");
    }

    #[test]
    fn a_pid_named_process_is_still_one_process() {
        // "PID:4242" was opened (only its path was unreadable): it is a single
        // process, so it is judged like any other and the alert names it.
        let mut e = engine("pidn");
        let fired: Vec<String> = COUNTRIES.iter().enumerate()
            .flat_map(|(i, cc)| e.evaluate("PID:4242", cc, 100.0 + i as f64))
            .collect();
        assert_eq!(fired.len(), 1, "{fired:?}");
        assert!(fired[0].contains("PID:4242"));
    }
}
