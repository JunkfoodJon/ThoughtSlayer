//! Honeypot detection and beaconing analysis engine.
//!
//! Maintains per-IP behaviour profiles and scores them against seven
//! heuristic indicators.  Score >= 60 → auto-classify FOE.
//!
//! Indicators:
//!   1. Port diversity          — many distinct ports on one IP
//!   2. Honeypot port signatures — well-known deception ports
//!   3. Legacy + modern mix     — old protocols alongside HTTPS
//!   4. Hosting / research ASN  — VPS / academic ASN substrings
//!   5. Threat-intel overlap    — IP also in a blocklist
//!   6. Multi-process attraction — 3+ local processes → same IP
//!   7. Beaconing regularity    — periodic connection intervals
//!
//! Config: data/honeypot_config.json (optional — defaults used when absent).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::models::GeoInfo;
use crate::core::threat_intel::ThreatIntel;
use crate::utils::net::normalize_ip;

// ── Constants ──────────────────────────────────────────────────────

const MAX_PROFILES: usize = 5000;
const MAX_BEACON_TIMESTAMPS: usize = 50;
const MIN_BEACON_SAMPLES: usize = 5;
const OBSERVATION_TTL: f64 = 1800.0; // 30 minutes

// ── Data structures ────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct IPProfile {
    pub ports_seen:      HashSet<u16>,
    pub processes_seen:  HashSet<String>,
    pub timestamps:      Vec<f64>,
    pub asn:             String,
    pub first_seen:      f64,
    pub last_seen:       f64,
    pub in_blocklist:    bool,
    port_first_seen:     HashMap<u16, f64>,
    proc_first_seen:     HashMap<String, f64>,
}

impl IPProfile {
    fn new(first_seen: f64) -> Self {
        Self {
            ports_seen:      HashSet::new(),
            processes_seen:  HashSet::new(),
            timestamps:      Vec::new(),
            asn:             String::new(),
            first_seen,
            last_seen:       first_seen,
            in_blocklist:    false,
            port_first_seen: HashMap::new(),
            proc_first_seen: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct BeaconProfile {
    timestamps: VecDeque<f64>,
}

impl BeaconProfile {
    fn new() -> Self {
        Self { timestamps: VecDeque::new() }
    }

    fn push(&mut self, ts: f64) {
        self.timestamps.push_back(ts);
        while self.timestamps.len() > MAX_BEACON_TIMESTAMPS {
            self.timestamps.pop_front();
        }
    }
}

#[derive(Debug, Clone)]
pub struct HoneypotScore {
    pub total:         i32,
    pub indicators:    HashMap<String, i32>,
    pub summary:       String,
    pub is_honeypot:   bool,
    pub is_suspicious: bool,
}

impl Default for HoneypotScore {
    fn default() -> Self {
        Self {
            total:         0,
            indicators:    HashMap::new(),
            summary:       String::new(),
            is_honeypot:   false,
            is_suspicious: false,
        }
    }
}

// ── Configuration ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HoneypotConfig {
    #[serde(default = "default_thresholds")]
    thresholds: ThresholdConfig,
    #[serde(default = "default_weights")]
    weights: WeightsConfig,
    #[serde(default = "default_honeypot_ports")]
    honeypot_ports: Vec<u16>,
    #[serde(default = "default_legacy_ports")]
    legacy_ports: Vec<u16>,
    #[serde(default = "default_modern_ports")]
    modern_ports: Vec<u16>,
    #[serde(default = "default_miner_ports")]
    miner_ports: Vec<u16>,
    #[serde(default = "default_suspicious_asns")]
    suspicious_asn_substrings: Vec<String>,
    #[serde(default = "default_safe_asns")]
    safe_asn_substrings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ThresholdConfig {
    #[serde(default = "default_suspicious_thresh")]
    suspicious: i32,
    #[serde(default = "default_honeypot_thresh")]
    honeypot: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WeightsConfig {
    #[serde(default = "default_w_port_diversity")]
    port_diversity: i32,
    #[serde(default = "default_w_honeypot_ports")]
    honeypot_ports: i32,
    #[serde(default = "default_w_legacy_modern")]
    legacy_modern_mix: i32,
    #[serde(default = "default_w_hosting_asn")]
    hosting_asn: i32,
    #[serde(default = "default_w_threat_intel")]
    threat_intel_overlap: i32,
    #[serde(default = "default_w_multi_process")]
    multi_process: i32,
    #[serde(default = "default_w_beaconing")]
    beaconing: i32,
    #[serde(default = "default_w_miner")]
    mining_signature: i32,
}

fn default_thresholds() -> ThresholdConfig { ThresholdConfig { suspicious: 30, honeypot: 60 } }
fn default_weights() -> WeightsConfig {
    WeightsConfig {
        port_diversity: 25, honeypot_ports: 30, legacy_modern_mix: 20,
        hosting_asn: 15, threat_intel_overlap: 15, multi_process: 10, beaconing: 25,
        mining_signature: 35,
    }
}
fn default_suspicious_thresh() -> i32 { 30 }
fn default_honeypot_thresh() -> i32 { 60 }
fn default_w_port_diversity() -> i32 { 25 }
fn default_w_honeypot_ports() -> i32 { 30 }
fn default_w_legacy_modern() -> i32 { 20 }
fn default_w_hosting_asn() -> i32 { 15 }
fn default_w_threat_intel() -> i32 { 15 }
fn default_w_multi_process() -> i32 { 10 }
fn default_w_beaconing() -> i32 { 25 }
fn default_w_miner() -> i32 { 35 }
fn default_honeypot_ports() -> Vec<u16> { vec![2222, 2323, 5555, 8080, 8443, 9200, 11211, 6379, 3306, 1433] }
fn default_legacy_ports() -> Vec<u16> { vec![21, 23, 25, 135, 139, 445] }
fn default_modern_ports() -> Vec<u16> { vec![443, 8443, 993] }
/// Stratum mining protocol ports + common pool variants
fn default_miner_ports() -> Vec<u16> { vec![3333, 3432, 4444, 5555, 7777, 8008, 9999, 14444, 45560, 3032, 4048, 14433] }
fn default_suspicious_asns() -> Vec<String> {
    ["digitalocean","linode","vultr","hetzner","ovh","choopa","hostwinds",
     "research","university","honeypot","canary"]
        .iter().map(|s| s.to_string()).collect()
}
fn default_safe_asns() -> Vec<String> {
    ["cloudflare","akamai","fastly","amazon","microsoft","google","apple"]
        .iter().map(|s| s.to_string()).collect()
}

impl Default for HoneypotConfig {
    fn default() -> Self {
        Self {
            thresholds: default_thresholds(),
            weights: default_weights(),
            honeypot_ports: default_honeypot_ports(),
            legacy_ports: default_legacy_ports(),
            modern_ports: default_modern_ports(),
            miner_ports: default_miner_ports(),
            suspicious_asn_substrings: default_suspicious_asns(),
            safe_asn_substrings: default_safe_asns(),
        }
    }
}

// ── Detector ───────────────────────────────────────────────────────

pub struct HoneypotDetector {
    config_path: PathBuf,
    cfg:         HoneypotConfig,

    /// LRU-ordered IP profiles. Keys maintain insertion order;
    /// most-recently-used is at the back.
    profiles:    Vec<(String, IPProfile)>,
    /// Fast IP → index lookup.
    profile_idx: HashMap<String, usize>,

    /// Beacon profiles keyed by (process_name_lower, remote_ip).
    beacons:     HashMap<(String, String), BeaconProfile>,

    // Pre-computed sets for fast membership tests.
    hp_ports:    HashSet<u16>,
    legacy_set:  HashSet<u16>,
    modern_set:  HashSet<u16>,
    /// Known cryptomining / stratum protocol ports.
    miner_set:   HashSet<u16>,
    suspect_asns: Vec<String>,
    safe_asns:    Vec<String>,

    // Counters.
    suspect_count:  usize,
    honeypot_count: usize,
    flagged_suspicious: HashSet<String>,
    flagged_honeypot:   HashSet<String>,
}

impl HoneypotDetector {
    /// Drop beacon profiles idle for over two hours and cap the map. It was
    /// never pruned — one entry per (process, IP) forever — and
    /// `best_beacon_score` scans the whole map on every score.
    pub fn prune_beacons(&mut self, now: f64) {
        const IDLE_SECS: f64 = 7200.0;
        const MAX_PROFILES: usize = 5000;
        self.beacons.retain(|_, bp| bp.timestamps.back().map_or(false, |&t| now - t < IDLE_SECS));
        if self.beacons.len() > MAX_PROFILES {
            let mut by_age: Vec<((String, String), f64)> = self.beacons.iter()
                .map(|(k, bp)| (k.clone(), bp.timestamps.back().copied().unwrap_or(0.0)))
                .collect();
            by_age.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            let excess = self.beacons.len() - MAX_PROFILES;
            for (k, _) in by_age.into_iter().take(excess) { self.beacons.remove(&k); }
        }
    }

    pub fn new(config_path: &Path) -> Self {
        let mut det = Self {
            config_path: config_path.to_path_buf(),
            cfg:         HoneypotConfig::default(),
            profiles:    Vec::new(),
            profile_idx: HashMap::new(),
            beacons:     HashMap::new(),
            hp_ports:    HashSet::new(),
            legacy_set:  HashSet::new(),
            modern_set:  HashSet::new(),
            miner_set:   HashSet::new(),
            suspect_asns: Vec::new(),
            safe_asns:    Vec::new(),
            suspect_count:  0,
            honeypot_count: 0,
            flagged_suspicious: HashSet::new(),
            flagged_honeypot:   HashSet::new(),
        };
        det.load_config();
        det
    }

    pub fn load_config(&mut self) {
        let cfg = if self.config_path.is_file() {
            match fs::read_to_string(&self.config_path) {
                Ok(content) => {
                    serde_json::from_str(&content).unwrap_or_else(|_| {
                        let _ = crate::utils::fsx::quarantine(&self.config_path);
                        HoneypotConfig::default()
                    })
                }
                Err(_) => HoneypotConfig::default(),
            }
        } else {
            let cfg = HoneypotConfig::default();
            self.save_template(&cfg);
            cfg
        };
        self.hp_ports   = cfg.honeypot_ports.iter().copied().collect();
        self.legacy_set = cfg.legacy_ports.iter().copied().collect();
        self.modern_set = cfg.modern_ports.iter().copied().collect();
        self.miner_set  = cfg.miner_ports.iter().copied().collect();
        self.suspect_asns = cfg.suspicious_asn_substrings.iter()
            .map(|s| s.to_lowercase()).collect();
        self.safe_asns = cfg.safe_asn_substrings.iter()
            .map(|s| s.to_lowercase()).collect();
        self.cfg = cfg;
    }

    fn save_template(&self, cfg: &HoneypotConfig) {
        if let Some(parent) = self.config_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(cfg) {
            let _ = crate::utils::fsx::write_atomic(&self.config_path, json);
        }
    }

    // ── Feed — called per connection ───────────────────────────────

    pub fn feed(
        &mut self,
        remote_ip: &str,
        remote_port: u16,
        process_name: &str,
        geo: &GeoInfo,
        timestamp: f64,
        threat_intel: Option<&ThreatIntel>,
    ) {
        let ip = normalize_ip(remote_ip);
        let now = if timestamp > 0.0 { timestamp } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64()
        };

        // Get or create profile with LRU management.
        let profile = self.get_or_create_profile(&ip, now);

        // Decay stale observations.
        decay_profile(profile, now);

        profile.last_seen = now;
        if !profile.ports_seen.contains(&remote_port) {
            profile.ports_seen.insert(remote_port);
            profile.port_first_seen.insert(remote_port, now);
        }
        let pname = process_name.to_lowercase();
        if !pname.is_empty() && !profile.processes_seen.contains(&pname) {
            profile.processes_seen.insert(pname.clone());
            profile.proc_first_seen.insert(pname.clone(), now);
        }
        profile.timestamps.push(now);
        if profile.timestamps.len() > MAX_BEACON_TIMESTAMPS {
            let drain = profile.timestamps.len() - MAX_BEACON_TIMESTAMPS;
            profile.timestamps.drain(..drain);
        }

        if profile.asn.is_empty() && !geo.asn.is_empty() {
            profile.asn = geo.asn.clone();
        }

        if !profile.in_blocklist {
            if let Some(ti) = threat_intel {
                profile.in_blocklist = ti.is_threat(&ip);
            }
        }

        // Beacon profile.
        if !pname.is_empty() {
            let bkey = (pname, ip);
            self.beacons
                .entry(bkey)
                .or_insert_with(BeaconProfile::new)
                .push(now);
        }
    }

    fn get_or_create_profile(&mut self, ip: &str, now: f64) -> &mut IPProfile {
        if let Some(&idx) = self.profile_idx.get(ip) {
            // Touch for LRU: move to end.
            let last = self.profiles.len() - 1;
            if idx != last {
                self.profiles.swap(idx, last);
                // Update swapped indices.
                let swapped_ip = self.profiles[idx].0.clone();
                self.profile_idx.insert(swapped_ip, idx);
                self.profile_idx.insert(ip.to_string(), last);
            }
            return &mut self.profiles[last].1;
        }

        // Evict LRU if at capacity.
        if self.profiles.len() >= MAX_PROFILES {
            let (evicted_ip, _) = self.profiles.remove(0);
            self.profile_idx.remove(&evicted_ip);
            // Rebuild indices after removal (shift all by -1).
            for (_, idx) in self.profile_idx.iter_mut() {
                if *idx > 0 { *idx -= 1; }
            }
        }

        let profile = IPProfile::new(now);
        let idx = self.profiles.len();
        self.profiles.push((ip.to_string(), profile));
        self.profile_idx.insert(ip.to_string(), idx);
        &mut self.profiles[idx].1
    }

    // ── Profile accessor ───────────────────────────────────────────

    /// Returns a reference to the stored profile for `remote_ip`, if any.
    pub fn get_profile(&self, remote_ip: &str) -> Option<&IPProfile> {
        let ip = normalize_ip(remote_ip);
        self.profile_idx.get(&ip).map(|&idx| &self.profiles[idx].1)
    }

    // ── Scoring ────────────────────────────────────────────────────

    pub fn score(&self, remote_ip: &str) -> HoneypotScore {
        let ip = normalize_ip(remote_ip);
        let profile = match self.profile_idx.get(&ip) {
            Some(&idx) => &self.profiles[idx].1,
            None => return HoneypotScore::default(),
        };

        let w = &self.cfg.weights;
        let mut indicators: HashMap<String, i32> = HashMap::new();
        let mut parts: Vec<String> = Vec::new();

        let is_safe_asn = self.is_safe_asn(&profile.asn);

        // 1. Port diversity
        let n_ports = profile.ports_seen.len() as i32;
        if n_ports >= 4 && !is_safe_asn {
            let port_score = ((n_ports - 3) * 6).min(w.port_diversity);
            if port_score > 0 {
                indicators.insert("port_diversity".into(), port_score);
                parts.push(format!("{} ports", n_ports));
            }
        }

        // 2. Honeypot port signatures
        let hp_matches: Vec<u16> = profile.ports_seen.iter()
            .filter(|p| self.hp_ports.contains(p))
            .copied().collect();
        if !hp_matches.is_empty() {
            let first_match = 20.min(w.honeypot_ports);
            let additional = (((hp_matches.len() as i32 - 1) * 10)
                .min(w.honeypot_ports - first_match)).max(0);
            let hp_score = first_match + additional;
            if hp_score > 0 {
                indicators.insert("honeypot_ports".into(), hp_score);
                let mut sorted = hp_matches.clone();
                sorted.sort();
                let ps: Vec<String> = sorted.iter().map(|p| p.to_string()).collect();
                parts.push(format!("hp-ports({})", ps.join(",")));
            }
        }

        // 3. Legacy + modern mix
        let has_legacy = profile.ports_seen.iter().any(|p| self.legacy_set.contains(p));
        let has_modern = profile.ports_seen.iter().any(|p| self.modern_set.contains(p));
        if has_legacy && has_modern {
            indicators.insert("legacy_modern_mix".into(), w.legacy_modern_mix);
            parts.push("legacy+modern".into());
        }

        // 4. Hosting / research ASN
        if !profile.asn.is_empty() && !is_safe_asn {
            let asn_lower = profile.asn.to_lowercase();
            if self.suspect_asns.iter().any(|s| asn_lower.contains(s.as_str())) {
                indicators.insert("hosting_asn".into(), w.hosting_asn);
                let display: String = profile.asn.chars().take(30).collect();
                parts.push(format!("ASN:{}", display));
            }
        }

        // 5. Threat-intel overlap
        if profile.in_blocklist {
            indicators.insert("threat_intel_overlap".into(), w.threat_intel_overlap);
            parts.push("blocklist".into());
        }

        // 6. Multi-process attraction
        let n_procs = profile.processes_seen.len() as i32;
        if n_procs >= 3 {
            indicators.insert("multi_process".into(), w.multi_process);
            parts.push(format!("{} procs", n_procs));
        }

        // 7. Beaconing regularity
        let best_beacon = self.best_beacon_score(&ip, w.beaconing);
        if best_beacon > 0 {
            indicators.insert("beaconing".into(), best_beacon);
            parts.push("beaconing".into());
        }

        // 8. Crypto-miner signature
        //    Fires when ALL of:
        //      a) A known stratum/mining port was seen on this IP
        //      b) ASN is a hosting provider (not a known-safe CDN/cloud)
        //      c) Profile has been active long enough (>= 30 minutes) OR connection
        //         count suggests persistent activity
        //    Combined weight crosses the suspicious threshold on its own if (a)+(b) hit;
        //    a long-running connection confirms and crosses the honeypot threshold.
        let miner_port_hit = profile.ports_seen.iter().any(|p| self.miner_set.contains(p));
        if miner_port_hit && !is_safe_asn {
            let asn_lower = profile.asn.to_lowercase();
            let is_hosting = self.suspect_asns.iter().any(|s| asn_lower.contains(s.as_str()))
                || profile.asn.is_empty(); // Unknown ASN on a mining port is also suspicious
            if is_hosting {
                let duration = profile.last_seen - profile.first_seen;
                // Base score: 35 (suspicious).  Persistence bonus: +10 per 30 min up to weight cap.
                let persist_bonus = if duration >= 7200.0 { 20 }
                                    else if duration >= 1800.0 { 10 }
                                    else { 0 };
                let miner_score = (w.mining_signature + persist_bonus).min(w.mining_signature + 20);
                let miner_ports_hit: Vec<u16> = profile.ports_seen.iter()
                    .filter(|p| self.miner_set.contains(p))
                    .copied().collect();
                let mut sorted_mp = miner_ports_hit;
                sorted_mp.sort();
                let port_list: Vec<String> = sorted_mp.iter().map(|p| p.to_string()).collect();
                indicators.insert("mining_signature".into(), miner_score);
                parts.push(format!("stratum({})", port_list.join(",")));
            }
        }

        let total: i32 = indicators.values().sum();
        let is_suspicious = total >= self.cfg.thresholds.suspicious;
        let is_honeypot = total >= self.cfg.thresholds.honeypot;
        let summary = if parts.is_empty() { "clean".into() }
                      else { parts.join("; ") };

        HoneypotScore { total, indicators, summary, is_honeypot, is_suspicious }
    }

    /// Returns the score only if it crosses the honeypot threshold.
    /// Used by tracker's classify_ext().
    pub fn check(&self, remote_ip: &str) -> Option<HoneypotScore> {
        let result = self.score(remote_ip);
        if result.is_honeypot { Some(result) } else { None }
    }

    /// Returns the score if it crosses suspicious OR honeypot threshold.
    pub fn check_alert(&self, remote_ip: &str) -> Option<HoneypotScore> {
        let result = self.score(remote_ip);
        if result.is_suspicious { Some(result) } else { None }
    }

    /// Check and record whether this IP just crossed a threshold.
    /// Returns (newly_suspicious, newly_honeypot).
    pub fn is_newly_flagged(&mut self, remote_ip: &str, score: &HoneypotScore) -> (bool, bool) {
        let ip = normalize_ip(remote_ip);
        let mut newly_suspicious = false;
        let mut newly_honeypot = false;

        if score.is_honeypot && !self.flagged_honeypot.contains(&ip) {
            self.flagged_honeypot.insert(ip.clone());
            self.honeypot_count += 1;
            newly_honeypot = true;
            if self.flagged_suspicious.contains(&ip) {
                self.suspect_count = self.suspect_count.saturating_sub(1);
            }
        } else if score.is_suspicious && !self.flagged_suspicious.contains(&ip) {
            self.flagged_suspicious.insert(ip);
            self.suspect_count += 1;
            newly_suspicious = true;
        }

        (newly_suspicious, newly_honeypot)
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        (self.profiles.len(), self.suspect_count, self.honeypot_count)
    }

    // ── Internals ──────────────────────────────────────────────────

    fn best_beacon_score(&self, ip: &str, max_score: i32) -> i32 {
        let mut best = 0i32;
        for ((_, bip), bp) in &self.beacons {
            if bip != ip { continue; }
            let n = bp.timestamps.len();
            if n < MIN_BEACON_SAMPLES { continue; }
            let intervals: Vec<f64> = bp.timestamps.iter()
                .zip(bp.timestamps.iter().skip(1))
                .map(|(a, b)| b - a)
                .collect();
            let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
            if mean <= 0.0 { continue; }
            let variance = intervals.iter()
                .map(|x| (x - mean).powi(2))
                .sum::<f64>() / intervals.len() as f64;
            let std = variance.sqrt();
            let cv = std / mean;

            if cv < 0.15 {
                best = best.max(max_score);
            } else if cv < 0.30 {
                best = best.max((max_score as f64 * 0.6) as i32);
            }
        }
        best
    }

    fn is_safe_asn(&self, asn: &str) -> bool {
        if asn.is_empty() { return false; }
        let lower = asn.to_lowercase();
        self.safe_asns.iter().any(|s| lower.contains(s.as_str()))
    }
}

fn decay_profile(profile: &mut IPProfile, now: f64) {
    let cutoff = now - OBSERVATION_TTL;
    let stale_ports: Vec<u16> = profile.port_first_seen.iter()
        .filter(|(_, &t)| t < cutoff)
        .map(|(&p, _)| p)
        .collect();
    for p in stale_ports {
        profile.ports_seen.remove(&p);
        profile.port_first_seen.remove(&p);
    }
    let stale_procs: Vec<String> = profile.proc_first_seen.iter()
        .filter(|(_, &t)| t < cutoff)
        .map(|(p, _)| p.clone())
        .collect();
    for p in stale_procs {
        profile.processes_seen.remove(&p);
        profile.proc_first_seen.remove(&p);
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_detector(tag: &str) -> HoneypotDetector {
        let dir = std::env::temp_dir().join(format!("ts_hp_{tag}"));
        let _ = fs::create_dir_all(&dir);
        HoneypotDetector::new(&dir.join("honeypot_config.json"))
    }

    #[test]
    fn regular_intervals_flag_beaconing() {
        let mut hp = fresh_detector("beacon");
        let geo = GeoInfo::default();
        // Perfectly regular 10s beacon (coefficient of variation ≈ 0).
        // Timestamps must be > 0 — feed() treats <= 0 as "unknown, use wall clock".
        for t in [1000.0, 1010.0, 1020.0, 1030.0, 1040.0, 1050.0] {
            hp.feed("203.0.113.5", 443, "beacon.exe", &geo, t, None);
        }
        let score = hp.score("203.0.113.5");
        assert!(score.indicators.contains_key("beaconing"),
            "expected a beaconing indicator, got {:?}", score.indicators);
    }

    #[test]
    fn irregular_intervals_do_not_beacon() {
        let mut hp = fresh_detector("jitter");
        let geo = GeoInfo::default();
        // Wildly irregular timing — should NOT read as a beacon.
        for t in [1000.0, 1003.0, 1040.0, 1042.0, 1200.0, 1201.0] {
            hp.feed("203.0.113.6", 443, "chatty.exe", &geo, t, None);
        }
        let score = hp.score("203.0.113.6");
        assert!(!score.indicators.contains_key("beaconing"),
            "irregular timing should not beacon, got {:?}", score.indicators);
    }

    #[test]
    fn many_ports_flag_port_diversity() {
        let mut hp = fresh_detector("ports");
        let geo = GeoInfo::default(); // empty ASN → not treated as a safe CDN
        for p in [80u16, 443, 8080, 3306, 6379] {
            hp.feed("198.51.100.9", p, "scanme.exe", &geo, 0.0, None);
        }
        let score = hp.score("198.51.100.9");
        assert!(
            score.indicators.contains_key("port_diversity")
                || score.indicators.contains_key("honeypot_ports"),
            "expected port-based indicators, got {:?}", score.indicators,
        );
        assert!(score.total > 0);
    }

    #[test]
    fn unseen_ip_scores_clean() {
        let hp = fresh_detector("clean");
        let score = hp.score("192.0.2.123");
        assert_eq!(score.total, 0);
        assert!(!score.is_suspicious && !score.is_honeypot);
    }
}
