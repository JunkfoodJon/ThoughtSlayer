//! Per-process behavioural baseline + composite anomaly scoring (UEBA).
//!
//! Complements `port_baseline.rs` (which owns *port* novelty). This learns each
//! process's normal **destination** and **timing** profile — the autonomous
//! systems and countries it talks to, and the hours of the day it is active —
//! then scores each new connection `0..=100` against that profile. A trained
//! process reaching a *new ASN at an unusual hour* is the canonical hit
//! ("svchost normally talks to a handful of Microsoft ASNs on weekdays; today
//! it's reaching a Seychelles VPS at 3am").
//!
//! Design notes:
//! - **Self-throttling by adoption** — after a connection is scored, its ASN /
//!   country / hour are folded into the profile, so the same novelty does not
//!   re-alert (mirrors the port-baseline's adopt-after-alert behaviour).
//! - **Conservative weighting** — a single new ASN during normal hours does not
//!   cross the alert threshold on its own (browsers reach new ASNs constantly);
//!   it takes corroboration (new country and/or off-hours) to fire.
//! - Scoring is factored into the pure `score_connection` fn so it is testable
//!   without depending on the wall clock / local timezone.
//! - Persisted to `data/behavior_baselines.json`; a loaded profile is trained.
//! - Unidentified processes (the resolver's "<exited>" / "PID:n" stand-ins)
//!   are never profiled — one "<exited>" profile would pool every process we
//!   couldn't open and could alert under a name that isn't a program.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{Datelike, Local, TimeZone, Timelike};
use serde::{Deserialize, Serialize};

use crate::core::process_resolver::is_placeholder_name;

/// Observations before a process's profile is considered trained.
const MIN_OBS: u32 = 15;
/// Different days a program must have been seen on before an hour it never
/// uses counts against it (see `off_hours`).
const OFF_HOURS_MIN_DAYS: u32 = 7;
/// Minimum seconds between throttled autosaves.
const SAVE_THROTTLE_SECS: f64 = 15.0;
/// Composite score at/above which a connection is reported.
const ALERT_THRESHOLD: u8 = 50;

// Sub-signal weights (sum is clamped to 100).
const W_NEW_ASN: u16 = 40;
const W_NEW_COUNTRY: u16 = 35;
const W_OFF_HOURS: u16 = 25;

/// What is new about a destination for a trained process (read-only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Novelty {
    /// The destination AS or country has never been used by this process.
    pub new_destination: bool,
    /// The process has never been active in this hour of the day.
    pub off_hours:       bool,
}

/// A scored behavioural anomaly for one connection.
#[derive(Debug, Clone)]
pub struct AnomalyReport {
    pub score:   u8,
    pub reasons: Vec<&'static str>,
}

impl AnomalyReport {
    /// Human-readable reason list, e.g. `"new-ASN+off-hours"`.
    pub fn summary(&self) -> String {
        self.reasons.join("+")
    }
}

#[derive(Default)]
struct BehaviorProfile {
    asns:      HashSet<u32>,
    countries: HashSet<String>,
    hour_hist: [u32; 24],
    total_obs: u32,
    learned:   bool,
    /// Distinct local days this program was seen on, and the last of them
    /// (days since the common era). "Off-hours" needs a week of them.
    days:      u32,
    last_day:  i32,
}

#[derive(Serialize, Deserialize)]
struct ProfileRaw {
    #[serde(default)]
    asns:      Vec<u32>,
    #[serde(default)]
    countries: Vec<String>,
    #[serde(default)]
    hour_hist: Vec<u32>,
    #[serde(default)]
    total_obs: u32,
    /// Absent in files written before 2026-11-16: such a profile starts its
    /// week of days from now (off-hours stays silent for it until then).
    #[serde(default)]
    days:      u32,
    #[serde(default)]
    last_day:  i32,
}

#[derive(Serialize, Deserialize, Default)]
struct BehaviorFile {
    #[serde(default)]
    profiles: HashMap<String, ProfileRaw>,
}

pub struct BehaviorAnalyzer {
    path:      PathBuf,
    profiles:  HashMap<String, BehaviorProfile>,
    dirty:     bool,
    last_save: f64,
}

impl BehaviorAnalyzer {
    pub fn new(data_dir: &Path) -> Self {
        let mut a = Self {
            path:      data_dir.join("behavior_baselines.json"),
            profiles:  HashMap::new(),
            dirty:     false,
            last_save: 0.0,
        };
        a.load();
        a
    }

    /// Observe a connection from `process` to a destination with ASN string
    /// `asn_str` (GeoIP form, e.g. `"AS15169 Google LLC"`) in country
    /// `country_code`. Returns an `AnomalyReport` only when a *trained* process
    /// crosses the alert threshold; `None` while learning or for normal traffic.
    /// `unattended`: no keyboard or mouse input for a while (see `off_hours`).
    pub fn observe(
        &mut self,
        process: &str,
        asn_str: &str,
        country_code: &str,
        now: f64,
        unattended: bool,
    ) -> Option<AnomalyReport> {
        if is_placeholder_name(process) {
            return None;
        }
        let asn = parse_as_number(asn_str);
        let hour = hour_of(now);
        let key = process.to_lowercase();
        let p = self.profiles.entry(key).or_default();

        // Score against the CURRENT profile (before adopting this connection),
        // so genuinely-new dimensions register.
        let report = if p.learned {
            let (score, reasons) = score_connection(p, asn, country_code, hour, unattended);
            if score >= ALERT_THRESHOLD && !reasons.is_empty() {
                Some(AnomalyReport { score, reasons })
            } else {
                None
            }
        } else {
            None
        };

        // Adopt this observation into the profile.
        if let Some(a) = asn {
            p.asns.insert(a);
        }
        if !country_code.is_empty() {
            p.countries.insert(country_code.to_string());
        }
        p.hour_hist[hour] = p.hour_hist[hour].saturating_add(1);
        let day = day_of(now);
        if day != p.last_day { p.days = p.days.saturating_add(1); p.last_day = day; }
        p.total_obs = p.total_obs.saturating_add(1);
        if p.total_obs > MIN_OBS {
            p.learned = true;
        }
        self.dirty = true;

        report
    }

    /// What would be novel about this destination for a *trained* process,
    /// without adopting it. Callers that judge a connection later (the exfil
    /// detector flags an upload minutes after connect) need the answer as it
    /// was at connect time, before `observe` folds the destination in.
    /// None while the process is still learning.
    pub fn novelty(&self, process: &str, asn_str: &str, country_code: &str, now: f64, unattended: bool) -> Option<Novelty> {
        if is_placeholder_name(process) { return None; }
        let p = self.profiles.get(&process.to_lowercase())?;
        if !p.learned { return None; }
        let (_, reasons) = score_connection(p, parse_as_number(asn_str), country_code, hour_of(now), unattended);
        Some(Novelty {
            new_destination: reasons.iter().any(|r| *r == "new-ASN" || *r == "new-country"),
            off_hours: reasons.contains(&"off-hours"),
        })
    }

    /// Number of processes with a profile (diagnostics).
    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    // ── Persistence (mirrors port_baseline.rs) ─────────────────────

    fn load(&mut self) {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            // There, but unreadable as text (saved in another encoding, say):
            // set it aside, or the next save would replace it with an empty one.
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); return; }
        };
        let file: BehaviorFile = match serde_json::from_str(&text) {
            Ok(f) => f,
            // Keep the unparsable file for recovery — the next save_if_dirty
            // would otherwise overwrite the learned baselines with an empty set.
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); return; }
        };
        let mut dropped = 0usize;
        for (proc, raw) in file.profiles {
            // A pooled profile from before placeholders were excluded: it
            // describes no single program. Dropped (and the store rewritten
            // on the next save) rather than kept as dead weight.
            if is_placeholder_name(&proc) { dropped += 1; continue; }
            let mut p = BehaviorProfile {
                asns: raw.asns.into_iter().collect(),
                countries: raw.countries.into_iter().collect(),
                // As trained as it was when saved. (Every saved profile used to
                // load as trained, so a program seen once alerted on its next
                // new network after any restart.)
                total_obs: raw.total_obs,
                learned: raw.total_obs > MIN_OBS,
                days: raw.days,
                last_day: raw.last_day,
                ..Default::default()
            };
            for (i, &v) in raw.hour_hist.iter().take(24).enumerate() {
                p.hour_hist[i] = v;
            }
            self.profiles.insert(proc.to_lowercase(), p);
        }
        if dropped > 0 {
            self.dirty = true;
            log::info!("behavior baseline: dropped {dropped} profile(s) for unidentified processes");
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
        let profiles = self
            .profiles
            .iter()
            .map(|(k, v)| {
                let mut asns: Vec<u32> = v.asns.iter().copied().collect();
                asns.sort_unstable();
                let mut countries: Vec<String> = v.countries.iter().cloned().collect();
                countries.sort();
                (
                    k.clone(),
                    ProfileRaw {
                        asns,
                        countries,
                        hour_hist: v.hour_hist.to_vec(),
                        total_obs: v.total_obs,
                        days: v.days,
                        last_day: v.last_day,
                    },
                )
            })
            .collect();
        let file = BehaviorFile { profiles };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

// ── Free helpers (pure, unit-testable) ─────────────────────────────

/// Local hour-of-day (0..=23) for a unix timestamp. Uses the machine's local
/// timezone so "off-hours" reflects the user's day.
fn hour_of(now: f64) -> usize {
    Local
        .timestamp_opt(now as i64, 0)
        .single()
        .map(|dt| dt.hour() as usize)
        .unwrap_or(0)
}

/// Local day number for a unix timestamp (days since the common era), to
/// count the distinct days a program was seen on.
fn day_of(now: f64) -> i32 {
    Local
        .timestamp_opt(now as i64, 0)
        .single()
        .map(|dt| dt.num_days_from_ce())
        .unwrap_or(0)
}

/// Is `hour` an unusual hour for this program, in a way worth weighing?
///
/// All three must hold (2026-11-16; it used to be "any hour with no history",
/// which made a program you only use in the evening alarming the first
/// morning you opened it):
/// - **a week of evidence**: seen on at least `OFF_HOURS_MIN_DAYS` different
///   days. Sixteen connections in one sitting say nothing about a rhythm;
/// - **nowhere near its usual hours**: no activity in this hour or the hour
///   either side (which also absorbs daylight-saving shifts). Because each
///   connection is adopted, a session that runs on past its usual time
///   carries its own hours forward and never becomes "off-hours";
/// - **nobody at the keyboard**: when you are using the PC, a program running
///   at a new time is you changing your routine, not the program changing
///   its own. Without input, something else started it.
fn off_hours(p: &BehaviorProfile, hour: usize, unattended: bool) -> bool {
    if !unattended || p.days < OFF_HOURS_MIN_DAYS { return false; }
    let h = hour.min(23);
    [(h + 23) % 24, h, (h + 1) % 24].iter().all(|&k| p.hour_hist[k] == 0)
}

/// Extract the leading AS number from a GeoIP ASN string like
/// `"AS15169 Google LLC"`. Mirrors `threat_intel::parse_as_number` intentionally
/// (kept local to avoid coupling the modules).
fn parse_as_number(s: &str) -> Option<u32> {
    let t = s.trim();
    let t = t.strip_prefix("AS").or_else(|| t.strip_prefix("as")).unwrap_or(t);
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// Score one connection against a trained profile. Pure: caller supplies the
/// hour so tests need not depend on the wall clock. Returns `(score, reasons)`.
fn score_connection(
    p: &BehaviorProfile,
    asn: Option<u32>,
    country: &str,
    hour: usize,
    unattended: bool,
) -> (u8, Vec<&'static str>) {
    let mut total: u16 = 0;
    let mut reasons: Vec<&'static str> = Vec::new();

    // New destination ASN — the process reached an AS it has never used.
    if let Some(a) = asn {
        if !p.asns.contains(&a) {
            total += W_NEW_ASN;
            reasons.push("new-ASN");
        }
    }

    // New destination country.
    if !country.is_empty() && !p.countries.contains(country) {
        total += W_NEW_COUNTRY;
        reasons.push("new-country");
    }

    // Off-hours — active in an hour the process has never been active in. Only
    // meaningful once the profile has genuine activity spread (it is trained).
    if off_hours(p, hour, unattended) {
        total += W_OFF_HOURS;
        reasons.push("off-hours");
    }

    ((total.min(100)) as u8, reasons)
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn analyzer(tag: &str) -> BehaviorAnalyzer {
        let dir = std::env::temp_dir().join(format!("ts_behavior_{tag}"));
        let _ = fs::create_dir_all(&dir);
        let _ = fs::remove_file(dir.join("behavior_baselines.json"));
        BehaviorAnalyzer::new(&dir)
    }

    fn trained_profile() -> BehaviorProfile {
        // Active hours 9 and 10 only; talks to AS100 in US.
        let mut p = BehaviorProfile { learned: true, total_obs: 40, days: 10, ..Default::default() };
        p.asns.insert(100);
        p.countries.insert("US".to_string());
        p.hour_hist[9] = 20;
        p.hour_hist[10] = 20;
        p
    }

    #[test]
    fn parses_as_number_forms() {
        assert_eq!(parse_as_number("AS15169 Google LLC"), Some(15169));
        assert_eq!(parse_as_number("as8075"), Some(8075));
        assert_eq!(parse_as_number("15169"), Some(15169));
        assert_eq!(parse_as_number(""), None);
        assert_eq!(parse_as_number("Google"), None);
    }

    #[test]
    fn single_new_asn_in_normal_hours_does_not_alert() {
        let p = trained_profile();
        // New ASN, known country, known active hour (9) -> 40 < threshold.
        let (score, reasons) = score_connection(&p, Some(999), "US", 9, true);
        assert_eq!(reasons, vec!["new-ASN"]);
        assert!(score < ALERT_THRESHOLD, "one new ASN alone must not alert (got {score})");
    }

    #[test]
    fn new_asn_at_off_hour_alerts() {
        let p = trained_profile();
        // New ASN (40) + off-hours (25) at 3am = 65 >= 50.
        let (score, reasons) = score_connection(&p, Some(999), "US", 3, true);
        assert!(score >= ALERT_THRESHOLD, "new ASN at an off-hour should alert (got {score})");
        assert!(reasons.contains(&"new-ASN") && reasons.contains(&"off-hours"));
    }

    #[test]
    fn off_hours_needs_a_week_a_distant_hour_and_an_empty_chair() {
        let p = trained_profile(); // active 9 and 10, seen on 10 days
        // 3 a.m., nobody at the keyboard: off-hours.
        assert!(off_hours(&p, 3, true));
        // You are at the PC: a new time of day is your own doing.
        assert!(!off_hours(&p, 3, false));
        let (score, reasons) = score_connection(&p, Some(999), "US", 3, false);
        assert!(score < ALERT_THRESHOLD && !reasons.contains(&"off-hours"), "attended: one new network alone stays quiet");
        // The hour either side of its usual hours is not unusual.
        assert!(!off_hours(&p, 8, true) && !off_hours(&p, 11, true));
        assert!(off_hours(&p, 12, true));
        // Midnight wraps: active at 23, so 0 is next door.
        let mut late = trained_profile();
        late.hour_hist = [0; 24];
        late.hour_hist[23] = 30;
        assert!(!off_hours(&late, 0, true) && off_hours(&late, 2, true));
        // Less than a week of days: no rhythm to break yet.
        let mut young = trained_profile();
        young.days = 6;
        assert!(!off_hours(&young, 3, true));
    }

    #[test]
    fn a_profile_counts_the_days_it_was_seen_on() {
        let mut a = analyzer("days");
        let t = 1_700_000_000.0_f64;
        for d in 0..3 {
            for _ in 0..4 { a.observe("app.exe", "AS100 Corp", "US", t + d as f64 * 86_400.0, false); }
        }
        assert_eq!(a.profiles["app.exe"].days, 3);
    }

    #[test]
    fn new_asn_and_new_country_alerts() {
        let p = trained_profile();
        // New ASN (40) + new country (35) during a known hour = 75.
        let (score, reasons) = score_connection(&p, Some(999), "SC", 9, true);
        assert!(score >= ALERT_THRESHOLD);
        assert!(reasons.contains(&"new-country"));
    }

    #[test]
    fn all_known_scores_clean() {
        let p = trained_profile();
        let (score, reasons) = score_connection(&p, Some(100), "US", 10, true);
        assert_eq!(score, 0);
        assert!(reasons.is_empty());
    }

    #[test]
    fn learns_then_flags_novel_destination() {
        let mut a = analyzer("learn");
        // Same timestamp throughout -> constant hour, so off-hours never confounds.
        let t = 1_000_000.0_f64;
        // Train on AS100/US past the learning threshold; no alerts while learning.
        for _ in 0..(MIN_OBS + 4) {
            assert!(a.observe("svchost.exe", "AS100 Microsoft", "US", t, true).is_none());
        }
        // Known destination stays quiet.
        assert!(a.observe("svchost.exe", "AS100 Microsoft", "US", t, true).is_none());
        // A brand-new ASN *and* new country at the same hour = 75 -> alert once.
        let r = a.observe("svchost.exe", "AS64512 EvilVPS", "SC", t, true);
        assert!(r.is_some(), "novel ASN+country on a trained process must alert");
        let r = r.unwrap();
        assert!(r.score >= ALERT_THRESHOLD);
        assert!(r.reasons.contains(&"new-ASN"));
        // Adopted -> no re-alert for the same destination.
        assert!(a.observe("svchost.exe", "AS64512 EvilVPS", "SC", t, true).is_none());
    }

    #[test]
    fn novelty_is_read_only_and_needs_training() {
        let mut a = analyzer("novelty");
        let t = 1_000_000.0_f64;
        assert!(a.novelty("app.exe", "AS100 Corp", "US", t, true).is_none(), "untrained");
        for _ in 0..(MIN_OBS + 2) { a.observe("app.exe", "AS100 Corp", "US", t, true); }
        assert_eq!(a.novelty("app.exe", "AS100 Corp", "US", t, true), Some(Novelty::default()));
        let n = a.novelty("App.exe", "AS777 New", "US", t, true).unwrap();
        assert!(n.new_destination && !n.off_hours);
        // Asking did not adopt it.
        assert!(a.novelty("app.exe", "AS777 New", "US", t, true).unwrap().new_destination);
    }

    #[test]
    fn empty_process_ignored() {
        let mut a = analyzer("empty");
        assert!(a.observe("", "AS1 x", "US", 1.0, true).is_none());
        assert_eq!(a.profile_count(), 0);
    }

    #[test]
    fn unidentified_processes_are_never_profiled() {
        let mut a = analyzer("placeholder");
        let t = 1_000_000.0_f64;
        for name in ["<exited>", "PID:4242"] {
            for i in 0..(MIN_OBS + 5) {
                // Every connection novel — a real trained process would alert.
                let asn = format!("AS{} Net", 100 + i);
                assert!(a.observe(name, &asn, "SC", t, true).is_none(), "{name} must never alert");
            }
            assert!(a.novelty(name, "AS9 x", "RU", t, true).is_none());
        }
        assert_eq!(a.profile_count(), 0);
    }

    #[test]
    fn placeholder_profiles_are_dropped_on_load() {
        let dir = std::env::temp_dir().join(format!("ts_behavior_phload_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("behavior_baselines.json");
        fs::write(&path, r#"{"profiles": {
            "<exited>": {"asns": [1], "countries": ["US"], "hour_hist": [], "total_obs": 99},
            "pid:4242": {"asns": [2], "countries": ["US"], "hour_hist": [], "total_obs": 99},
            "app.exe":  {"asns": [100], "countries": ["US"], "hour_hist": [], "total_obs": 40}
        }}"#).unwrap();
        let mut a = BehaviorAnalyzer::new(&dir);
        assert_eq!(a.profile_count(), 1, "only the real program survives");
        assert!(a.novelty("app.exe", "AS100 Corp", "US", 1_000_000.0, true).is_some(), "real profile kept, trained");
        a.save_if_dirty(1_000.0);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("<exited>") && !text.contains("pid:4242") && text.contains("app.exe"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persists_and_reloads_as_trained() {
        let dir = std::env::temp_dir().join("ts_behavior_persist");
        let _ = fs::create_dir_all(&dir);
        let _ = fs::remove_file(dir.join("behavior_baselines.json"));
        {
            let mut a = BehaviorAnalyzer::new(&dir);
            for _ in 0..(MIN_OBS + 2) {
                a.observe("app.exe", "AS100 Corp", "US", 1_000_000.0, true);
            }
            a.flush();
        }
        // Reloaded profile is trained and remembers AS100/US -> no alert on them,
        // but a novel ASN+country still fires.
        let mut a2 = BehaviorAnalyzer::new(&dir);
        assert_eq!(a2.profile_count(), 1);
        assert!(a2.observe("app.exe", "AS100 Corp", "US", 1_000_000.0, true).is_none());
        assert!(a2.observe("app.exe", "AS777 Bad", "RU", 1_000_000.0, true).is_some());
    }
}
