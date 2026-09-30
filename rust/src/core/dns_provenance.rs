//! DNS provenance / direct-IP egress (DETECTION_BATCH1 #1, T1071).
//!
//! Almost every legitimate outbound connection to a public address is preceded
//! by a DNS lookup that returned that address. Malware with a hard-coded C2 IP
//! skips DNS. DNS-Client ETW tells us which process resolved what (events 3020
//! wire responses + 3018 cache hits, see `core::etw`), so "nobody resolved
//! this IP" is cheap and high-signal — once the ways legitimate software skips
//! the system resolver are accounted for:
//!
//! - **DNS-over-HTTPS / own resolvers** (browsers' secure DNS, some Electron
//!   apps) never touch DNS-Client, so *all* their connections look direct. A
//!   per-process coverage ratio learns that: a process is only judged once it
//!   has ≥ `MIN_TRAINED` observations with < 10 % unexplained.
//! - **Resolved before we were watching.** Processes that started before DNS
//!   telemetry began may reuse answers we never saw; they never alert, and the
//!   first `STARTUP_GRACE_SECS` of telemetry are not judged or counted at all.
//! - **ETW delivery lag.** The connection poller can see a socket before ETW
//!   has delivered the lookup that preceded it, so candidates are assessed
//!   `ASSESS_DELAY_SECS` after they were queued.
//! - **Inbound peers** (clients of a local server) were never resolved by us;
//!   the caller only queues outbound TCP.
//! - **Resolver bootstrap / infrastructure**: DNS / DoT / NTP / Delivery
//!   Optimization ports and well-known public resolver addresses.
//!
//! The coverage ratio alone would exempt exactly the thing we hunt: a binary
//! that *only* dials hard-coded addresses starts at 100 % unexplained. So a
//! second, narrow path flags an **unsigned** process, started after telemetry
//! began, with ≥ `MIN_NEVER_RESOLVES` unexplained public connections making up
//! ≥ 90 % of what it dialled. It reports once per program, ever (remembered in
//! the store), so a legitimate unsigned tool that dials by address is one
//! notice, not a nag.
//!
//! Alerts are calm: one loud alert per process per `LOUD_EVERY_SECS`; repeats
//! go to the signal bus only, and one (process, address) pair reports at most
//! once per `PAIR_REPEAT_SECS` (a beacon is one finding, not one per packet).

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::process_resolver::is_placeholder_name;
use crate::utils::net::{is_local_ip, normalize_ip};

/// How long a resolution is remembered. Event 3020/3018 carry no TTL, so a
/// fixed window comfortably above typical record TTLs is used.
const RETENTION_SECS: f64 = 6.0 * 3600.0;
const MAX_RESOLUTIONS: usize = 50_000;
/// Distinct resolving processes kept per address.
const MAX_RESOLVERS: usize = 8;
/// Coverage observations before a process's ratio is trusted.
const MIN_TRAINED: u32 = 30;
/// A trained process at/above this unexplained ratio never alerts (DoH etc.).
const MAX_UNEXPLAINED_RATIO: f64 = 0.10;
/// Once a process's counts pass this total both are halved, so the ratio
/// keeps adapting instead of freezing after months of history.
const COVERAGE_DECAY_AT: u32 = 10_000;
const MAX_PROCESSES: usize = 5_000;
/// No judging or counting until telemetry has run this long.
const STARTUP_GRACE_SECS: f64 = 300.0;
/// Telemetry counts as healthy while a DNS event arrived this recently.
const HEALTH_WINDOW_SECS: f64 = 1800.0;
/// Assess a queued connection this long after it was seen (ETW lag).
const ASSESS_DELAY_SECS: f64 = 5.0;
const MAX_PENDING: usize = 5_000;
/// Never-resolves path: at least this many unexplained connections…
const MIN_NEVER_RESOLVES: u32 = 3;
/// …making up at least this share of everything the process dialled.
const NEVER_RESOLVES_RATIO: f64 = 0.9;
const LOUD_EVERY_SECS: f64 = 1800.0;
const PAIR_REPEAT_SECS: f64 = 3600.0;
const MAX_PAIRS: usize = 4_096;
const SAVE_THROTTLE_SECS: f64 = 15.0;

/// DNS, DNS-over-TLS, NTP, Delivery Optimization peer port.
const EXEMPT_PORTS: &[u16] = &[53, 123, 853, 7680];
/// Well-known public resolvers — DoH/DoT clients dial these by address.
const PUBLIC_RESOLVERS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888",
    "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
];

/// Where an address came from, as far as DNS-Client telemetry can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// This process (same pid, or same program name) resolved it.
    ResolvedBySelf,
    /// A different program resolved it.
    ResolvedByOther { pid: u32, name: String },
    /// Resolved, but the resolving process is unknown (older Windows reports
    /// the shared DNS-Client svchost instead of the caller).
    ResolvedUnknownResolver,
    /// No lookup in the retention window returned this address.
    Unexplained,
}

struct Resolution {
    host:             String,
    last_ts:          f64,
    resolvers:        Vec<(u32, String)>, // (pid, lower-case name)
    resolver_unknown: bool,
}

#[derive(Default)]
struct Coverage {
    explained:   u32,
    unexplained: u32,
    /// The never-resolves path already reported this program.
    reported:    bool,
}

impl Coverage {
    fn total(&self) -> u32 { self.explained.saturating_add(self.unexplained) }
    fn ratio(&self) -> f64 {
        let t = self.total();
        if t == 0 { 1.0 } else { self.unexplained as f64 / t as f64 }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct ProvenanceFile {
    /// Also report a connection whose address a *different* program resolved
    /// (a hint of injection / proxying). Noisy on some hosts — off by default.
    #[serde(default)]
    flag_foreign_resolver: bool,
    /// process (lower-case) → [explained, unexplained]
    #[serde(default)]
    coverage: HashMap<String, [u32; 2]>,
    /// Programs the never-resolves path has reported (once each, ever).
    #[serde(default)]
    reported: Vec<String>,
}

/// An outbound public TCP connection waiting to be assessed.
#[derive(Debug, Clone)]
pub struct EgressCandidate {
    pub ip:      String,
    pub port:    u16,
    pub pid:     u32,
    pub process: String,
    pub path:    String,
    pub queued:  f64,
    /// Process creation time if the caller already knows it (captured while
    /// the process was alive — a one-shot downloader may exit before the
    /// assessment runs).
    pub start:   Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    DirectIp,
    ForeignResolver,
}

/// A reportable result. `loud` = surface as an alert; otherwise record it on
/// the signal bus only (the process already alerted recently).
#[derive(Debug, Clone)]
pub struct ProvenanceFinding {
    pub kind:     FindingKind,
    pub pid:      u32,
    pub process:  String,
    pub ip:       String,
    pub severity: u8,
    pub detail:   String,
    pub loud:     bool,
}

pub struct DnsProvenance {
    path:            PathBuf,
    resolved:        HashMap<String, Resolution>,
    coverage:        HashMap<String, Coverage>,
    pending:         VecDeque<EgressCandidate>,
    last_loud:       HashMap<String, f64>,
    pairs:           HashMap<(String, String), f64>,
    flag_foreign:    bool,
    telemetry_since: Option<f64>,
    last_dns:        f64,
    dirty:           bool,
    last_save:       f64,
}

impl DnsProvenance {
    pub fn new(data_dir: &Path) -> Self {
        let mut d = Self {
            path:            data_dir.join("dns_provenance.json"),
            resolved:        HashMap::new(),
            coverage:        HashMap::new(),
            pending:         VecDeque::new(),
            last_loud:       HashMap::new(),
            pairs:           HashMap::new(),
            flag_foreign:    false,
            telemetry_since: None,
            last_dns:        0.0,
            dirty:           false,
            last_save:       0.0,
        };
        d.load();
        d
    }

    /// Record one DNS-Client event. Every event (failures too) proves the
    /// telemetry is flowing; answers that parse as IPs are remembered with
    /// their resolver. `resolver` is the lower-case process name of `pid`;
    /// svchost / pid ≤ 4 / empty mean "resolver unknown".
    pub fn observe_dns(&mut self, host: &str, answers: &[String], pid: u32, resolver: &str, now: f64) {
        if self.telemetry_since.is_none() { self.telemetry_since = Some(now); }
        self.last_dns = self.last_dns.max(now);
        let resolver = resolver.to_ascii_lowercase();
        let unknown = pid <= 4 || is_placeholder_name(&resolver) || resolver == "svchost.exe";
        for a in answers {
            let Some(ip) = parse_answer_ip(a) else { continue }; // CNAME / junk
            let r = self.resolved.entry(ip).or_insert_with(|| Resolution {
                host: host.to_string(), last_ts: now, resolvers: Vec::new(), resolver_unknown: false,
            });
            r.last_ts = r.last_ts.max(now);
            if r.host != host { r.host = host.to_string(); }
            if unknown {
                r.resolver_unknown = true;
            } else if !r.resolvers.iter().any(|(p, n)| *p == pid && *n == resolver) {
                if r.resolvers.len() >= MAX_RESOLVERS { r.resolvers.remove(0); }
                r.resolvers.push((pid, resolver.clone()));
            }
        }
    }

    /// Where `ip` came from, from the point of view of (`pid`, `process`).
    pub fn explain(&self, ip: &str, pid: u32, process: &str) -> Provenance {
        let ip = normalize_ip(ip);
        let Some(r) = self.resolved.get(&ip) else { return Provenance::Unexplained };
        let me = process.to_ascii_lowercase();
        if r.resolvers.iter().any(|(p, n)| *p == pid || *n == me) {
            return Provenance::ResolvedBySelf;
        }
        if r.resolver_unknown || r.resolvers.is_empty() {
            return Provenance::ResolvedUnknownResolver;
        }
        let (p, n) = r.resolvers[r.resolvers.len() - 1].clone();
        Provenance::ResolvedByOther { pid: p, name: n }
    }

    /// Hostname last seen resolving to `ip` (for alert text / UI).
    pub fn host_of(&self, ip: &str) -> Option<&str> {
        self.resolved.get(&normalize_ip(ip)).map(|r| r.host.as_str())
    }

    /// Queue an outbound TCP connection for assessment. Cheap filters run
    /// here; pseudo-processes, local peers and infrastructure ports never
    /// enter the queue.
    pub fn queue(&mut self, c: EgressCandidate) {
        // An unidentified process ("<exited>") isn't a program with a habit to learn.
        if c.pid <= 4 || is_placeholder_name(&c.process) || EXEMPT_PORTS.contains(&c.port) { return; }
        let ip = normalize_ip(&c.ip);
        if ip.is_empty() || is_local_ip(&ip) || PUBLIC_RESOLVERS.contains(&ip.as_str()) { return; }
        if self.telemetry_since.is_none() { return; } // no DNS telemetry at all
        while self.pending.len() >= MAX_PENDING { self.pending.pop_front(); }
        self.pending.push_back(EgressCandidate { ip, ..c });
    }

    pub fn pending_len(&self) -> usize { self.pending.len() }

    /// Assess every queued connection older than `ASSESS_DELAY_SECS`.
    /// `start_of(pid)` → process creation time (UNIX s) if known;
    /// `signed_of(path)` → Some(signed) once the signature is verified,
    /// None while unknown/pending. Both are only called on the alert path.
    pub fn drain_due(
        &mut self,
        now: f64,
        mut start_of: impl FnMut(u32) -> Option<f64>,
        mut signed_of: impl FnMut(&str) -> Option<bool>,
    ) -> Vec<ProvenanceFinding> {
        let mut out = Vec::new();
        while let Some(front) = self.pending.front() {
            if now - front.queued < ASSESS_DELAY_SECS { break; }
            let c = match self.pending.pop_front() { Some(c) => c, None => break };
            if let Some(f) = self.assess(&c, now, &mut start_of, &mut signed_of) {
                out.push(f);
            }
        }
        out
    }

    fn healthy(&self, now: f64) -> bool {
        match self.telemetry_since {
            Some(since) => now - since >= STARTUP_GRACE_SECS && now - self.last_dns <= HEALTH_WINDOW_SECS,
            None => false,
        }
    }

    fn assess(
        &mut self,
        c: &EgressCandidate,
        now: f64,
        start_of: &mut impl FnMut(u32) -> Option<f64>,
        signed_of: &mut impl FnMut(&str) -> Option<bool>,
    ) -> Option<ProvenanceFinding> {
        // Judged at queue time: a connection seen during the grace period is
        // neither counted nor judged, even if assessed just after it.
        if !self.healthy(c.queued) || !self.healthy(now) { return None; }
        let since = self.telemetry_since.unwrap_or(now);
        let key = c.process.to_ascii_lowercase();
        let prov = self.explain(&c.ip, c.pid, &c.process);
        let explained = prov != Provenance::Unexplained;

        // Judge against the history *before* this observation, then count it.
        if self.coverage.len() >= MAX_PROCESSES && !self.coverage.contains_key(&key) {
            self.evict_coverage();
        }
        let cov = self.coverage.entry(key.clone()).or_default();
        let (before_total, before_ratio, reported) = (cov.total(), cov.ratio(), cov.reported);
        if explained { cov.explained = cov.explained.saturating_add(1); }
        else { cov.unexplained = cov.unexplained.saturating_add(1); }
        if cov.total() > COVERAGE_DECAY_AT {
            cov.explained /= 2;
            cov.unexplained /= 2;
        }
        let (now_unexplained, now_ratio) = (cov.unexplained, cov.ratio());
        self.dirty = true;

        match prov {
            Provenance::Unexplained => {
                let deviation = before_total >= MIN_TRAINED && before_ratio < MAX_UNEXPLAINED_RATIO;
                let never_resolves = !reported && now_unexplained >= MIN_NEVER_RESOLVES
                    && now_ratio >= NEVER_RESOLVES_RATIO;
                if !deviation && !never_resolves { return None; }
                if self.pair_seen(&key, &c.ip, now) { return None; }
                // Only processes whose every lookup we could have seen.
                match c.start.or_else(|| start_of(c.pid)) {
                    Some(t) if t >= since => {}
                    _ => return None,
                }
                let signed = signed_of(&c.path);
                let (severity, why) = if deviation {
                    let pct = (1.0 - before_ratio) * 100.0;
                    (if signed == Some(false) { 75 } else { 55 },
                     format!("address never resolved via DNS in the last {}h; {} resolves {:.0}% of its destinations ({} seen){}",
                        (RETENTION_SECS / 3600.0) as u32, c.process, pct.floor(), before_total,
                        if signed == Some(false) { ", and its binary is unsigned" } else { "" }))
                } else {
                    if signed != Some(false) { return None; } // unsigned only
                    if let Some(cov) = self.coverage.get_mut(&key) { cov.reported = true; }
                    (60, format!("unsigned, and {} of its public connections went to addresses no DNS lookup returned (hard-coded destinations?)",
                        now_unexplained))
                };
                self.mark_pair(key.clone(), c.ip.clone(), now);
                let loud = self.take_loud(&key, now);
                Some(ProvenanceFinding {
                    kind: FindingKind::DirectIp, pid: c.pid, process: c.process.clone(), ip: c.ip.clone(),
                    severity,
                    detail: format!("DIRECT-IP: {} \u{2192} {}:{} \u{2014} {}", c.process, c.ip, c.port, why),
                    loud,
                })
            }
            Provenance::ResolvedByOther { name, .. } if self.flag_foreign => {
                if name == "svchost.exe" || name == key { return None; }
                if self.pair_seen(&key, &c.ip, now) { return None; }
                self.mark_pair(key.clone(), c.ip.clone(), now);
                let host = self.host_of(&c.ip).unwrap_or("").to_string();
                let loud = self.take_loud(&key, now);
                Some(ProvenanceFinding {
                    kind: FindingKind::ForeignResolver, pid: c.pid, process: c.process.clone(), ip: c.ip.clone(),
                    severity: 40,
                    detail: format!("DIRECT-IP: {} \u{2192} {}:{} \u{2014} {} was resolved by {}, not by the process using it (proxying or injection?)",
                        c.process, c.ip, c.port, if host.is_empty() { c.ip.as_str() } else { host.as_str() }, name),
                    loud,
                })
            }
            _ => None,
        }
    }

    fn pair_seen(&self, key: &str, ip: &str, now: f64) -> bool {
        self.pairs.get(&(key.to_string(), ip.to_string()))
            .map_or(false, |&t| now - t < PAIR_REPEAT_SECS)
    }

    fn mark_pair(&mut self, key: String, ip: String, now: f64) {
        if self.pairs.len() >= MAX_PAIRS {
            self.pairs.retain(|_, t| now - *t < PAIR_REPEAT_SECS);
            if self.pairs.len() >= MAX_PAIRS { self.pairs.clear(); }
        }
        self.pairs.insert((key, ip), now);
    }

    fn take_loud(&mut self, key: &str, now: f64) -> bool {
        let loud = self.last_loud.get(key).map_or(true, |&t| now - t >= LOUD_EVERY_SECS);
        if loud { self.last_loud.insert(key.to_string(), now); }
        loud
    }

    fn evict_coverage(&mut self) {
        // Drop the least-observed tenth — rarely-seen processes carry the
        // least information.
        let mut v: Vec<(String, u32)> = self.coverage.iter().map(|(k, c)| (k.clone(), c.total())).collect();
        v.sort_by_key(|(_, t)| *t);
        for (k, _) in v.into_iter().take(MAX_PROCESSES / 10 + 1) {
            self.coverage.remove(&k);
        }
    }

    /// Forget resolutions past retention (and the oldest beyond the cap),
    /// plus stale throttle entries. Call from the periodic tick.
    pub fn prune(&mut self, now: f64) {
        self.resolved.retain(|_, r| now - r.last_ts <= RETENTION_SECS);
        if self.resolved.len() > MAX_RESOLUTIONS {
            let mut ts: Vec<f64> = self.resolved.values().map(|r| r.last_ts).collect();
            ts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let cut = ts[self.resolved.len() - MAX_RESOLUTIONS];
            self.resolved.retain(|_, r| r.last_ts > cut);
        }
        self.pairs.retain(|_, t| now - *t < PAIR_REPEAT_SECS);
        self.last_loud.retain(|_, t| now - *t < LOUD_EVERY_SECS);
    }

    /// (remembered resolutions, processes with a coverage profile)
    pub fn stats(&self) -> (usize, usize) { (self.resolved.len(), self.coverage.len()) }

    /// True once DNS telemetry has been flowing long enough to judge.
    pub fn is_active(&self, now: f64) -> bool { self.healthy(now) }

    /// A connection first seen at `t` can be judged by "nobody resolved it":
    /// telemetry was flowing and past its start-up grace by then (lookups
    /// made before ThoughtSlayer started watching are unknowable).
    pub fn watched_at(&self, t: f64, now: f64) -> bool {
        self.telemetry_since.map_or(false, |since| t - since >= STARTUP_GRACE_SECS) && self.healthy(now)
    }

    // ── Persistence ────────────────────────────────────────────────

    fn load(&mut self) {
        let Ok(text) = fs::read_to_string(&self.path) else { return };
        let file: ProvenanceFile = match serde_json::from_str(&text) {
            Ok(f) => f,
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); return; }
        };
        self.flag_foreign = file.flag_foreign_resolver;
        for (k, [e, u]) in file.coverage {
            self.coverage.insert(k.to_ascii_lowercase(), Coverage { explained: e, unexplained: u, reported: false });
        }
        for k in file.reported {
            self.coverage.entry(k.to_ascii_lowercase()).or_default().reported = true;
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
        let file = ProvenanceFile {
            flag_foreign_resolver: self.flag_foreign,
            coverage: self.coverage.iter()
                .filter(|(_, c)| c.total() > 0)
                .map(|(k, c)| (k.clone(), [c.explained, c.unexplained]))
                .collect(),
            reported: {
                let mut r: Vec<String> = self.coverage.iter().filter(|(_, c)| c.reported).map(|(k, _)| k.clone()).collect();
                r.sort();
                r
            },
        };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

/// An answer string from `QueryResults` as a canonical IP, or None for CNAME
/// records ("type:  5 target") and anything else that isn't an address.
/// Mapped v4 (`::ffff:a.b.c.d`) becomes plain v4, matching the sniffer's keys.
pub fn parse_answer_ip(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t.starts_with("type") { return None; }
    let n = normalize_ip(t);
    n.parse::<std::net::IpAddr>().ok().map(|_| n)
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const T0: f64 = 1_000_000.0;
    const LIVE: f64 = T0 + STARTUP_GRACE_SECS + 10.0; // past the grace period

    fn prov(tag: &str) -> DnsProvenance {
        let dir = std::env::temp_dir().join(format!("ts_dnsprov_{tag}_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let _ = fs::remove_file(dir.join("dns_provenance.json"));
        let mut d = DnsProvenance::new(&dir);
        // DNS telemetry began at T0, so everything at LIVE is past the grace.
        d.observe_dns("seed.example", &[], 1, "seed.exe", T0);
        d
    }

    fn cand(ip: &str, pid: u32, process: &str, t: f64) -> EgressCandidate {
        EgressCandidate { ip: ip.into(), port: 443, pid, process: process.into(), path: format!(r"C:\x\{process}"), queued: t, start: None }
    }

    /// Feed a connection and assess it after the delay. The process started
    /// after telemetry began and is signed unless `unsigned`.
    fn run(d: &mut DnsProvenance, c: EgressCandidate, unsigned: bool) -> Vec<ProvenanceFinding> {
        let t = c.queued;
        // Keep telemetry healthy with a heartbeat lookup.
        d.observe_dns("heartbeat.example", &[], 1000, "x.exe", t);
        d.queue(c);
        d.drain_due(t + ASSESS_DELAY_SECS, |_| Some(T0 + 1.0), |_| Some(!unsigned))
    }

    #[test]
    fn parses_answers() {
        assert_eq!(parse_answer_ip("::ffff:93.184.216.34").as_deref(), Some("93.184.216.34"));
        assert_eq!(parse_answer_ip(" 1.2.3.4 ").as_deref(), Some("1.2.3.4"));
        assert_eq!(parse_answer_ip("2606:4700:0:0:0:0:6810:84e5").as_deref(), Some("2606:4700::6810:84e5"));
        assert_eq!(parse_answer_ip("type:  5 edge.example.net"), None);
        assert_eq!(parse_answer_ip("garbage"), None);
    }

    #[test]
    fn explain_self_other_unknown_unexplained() {
        let mut d = prov("explain");
        d.observe_dns("a.example", &["::ffff:1.1.1.10".into()], 100, "chrome.exe", T0);
        d.observe_dns("b.example", &["2.2.2.2".into()], 200, "updater.exe", T0);
        d.observe_dns("c.example", &["3.3.3.3".into()], 300, "svchost.exe", T0);
        assert_eq!(d.explain("1.1.1.10", 100, "chrome.exe"), Provenance::ResolvedBySelf);
        // Another pid of the same program (multi-process browser) is "self".
        assert_eq!(d.explain("1.1.1.10", 101, "Chrome.exe"), Provenance::ResolvedBySelf);
        assert_eq!(d.explain("2.2.2.2", 100, "chrome.exe"),
            Provenance::ResolvedByOther { pid: 200, name: "updater.exe".into() });
        assert_eq!(d.explain("3.3.3.3", 100, "chrome.exe"), Provenance::ResolvedUnknownResolver);
        assert_eq!(d.explain("4.4.4.4", 100, "chrome.exe"), Provenance::Unexplained);
        assert_eq!(d.host_of("::ffff:1.1.1.10"), Some("a.example"));
    }

    #[test]
    fn trained_process_deviation_alerts_once_per_pair() {
        let mut d = prov("deviation");
        d.observe_dns("api.example", &["5.5.5.5".into()], 10, "app.exe", T0);
        let mut t = LIVE;
        for _ in 0..MIN_TRAINED {
            assert!(run(&mut d, cand("5.5.5.5", 10, "app.exe", t), false).is_empty());
            t += 1.0;
        }
        // Keep the resolution fresh, then dial an address nobody resolved.
        d.observe_dns("api.example", &["5.5.5.5".into()], 10, "app.exe", t);
        let f = run(&mut d, cand("6.6.6.6", 10, "app.exe", t), false);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, FindingKind::DirectIp);
        assert_eq!(f[0].severity, 55);
        assert!(f[0].loud && f[0].detail.contains("6.6.6.6") && f[0].detail.contains("100%"));
        // The same beacon again: no second finding.
        assert!(run(&mut d, cand("6.6.6.6", 10, "app.exe", t + 60.0), false).is_empty());
        // A different address: a finding, but quiet (the process just alerted).
        let f2 = run(&mut d, cand("7.7.7.7", 10, "app.exe", t + 120.0), true);
        assert_eq!(f2.len(), 1);
        assert!(!f2[0].loud);
        assert_eq!(f2[0].severity, 75, "unsigned binary raises severity");
    }

    #[test]
    fn doh_style_process_never_alerts() {
        let mut d = prov("doh");
        let mut t = LIVE;
        // A signed browser doing DoH: every connection unexplained.
        for i in 0..200u32 {
            let ip = format!("20.0.{}.{}", i / 250, i % 250 + 1);
            assert!(run(&mut d, cand(&ip, 50, "browser.exe", t), false).is_empty(), "#{i}");
            t += 1.0;
        }
    }

    #[test]
    fn untrained_signed_process_does_not_alert() {
        let mut d = prov("untrained");
        let mut t = LIVE;
        for i in 0..(MIN_TRAINED - 1) {
            d.observe_dns("h.example", &[format!("9.9.8.{}", i + 1)], 60, "new.exe", t);
            assert!(run(&mut d, cand(&format!("9.9.8.{}", i + 1), 60, "new.exe", t), false).is_empty());
            t += 1.0;
        }
        assert!(run(&mut d, cand("9.9.7.1", 60, "new.exe", t), false).is_empty(), "still training");
    }

    #[test]
    fn unsigned_hardcoded_binary_is_caught() {
        let mut d = prov("hardcoded");
        let f: Vec<_> = (0..MIN_NEVER_RESOLVES)
            .flat_map(|i| run(&mut d, cand("45.9.8.7", 70, "drop.exe", LIVE + i as f64), true))
            .collect();
        assert_eq!(f.len(), 1, "flags on the {MIN_NEVER_RESOLVES}rd unresolved connection");
        assert_eq!(f[0].severity, 60);
        assert!(f[0].detail.contains("hard-coded"));
        // Reported once per program: new destinations later stay quiet on this path.
        for i in 0..5u32 {
            assert!(run(&mut d, cand(&format!("45.9.9.{}", i + 1), 70, "drop.exe", LIVE + 100.0 + i as f64), true).is_empty());
        }
        // A signed binary with the same shape is left to the ratio path.
        let mut d2 = prov("hardcoded_signed");
        for i in 0..5u32 {
            assert!(run(&mut d2, cand("45.9.8.7", 71, "tool.exe", LIVE + i as f64), false).is_empty());
        }
    }

    #[test]
    fn start_time_captured_at_queue_time_survives_process_exit() {
        let mut d = prov("exited");
        for i in 0..MIN_NEVER_RESOLVES {
            let t = LIVE + i as f64;
            d.observe_dns("hb.example", &[], 1, "a.exe", t);
            d.queue(EgressCandidate { start: Some(T0 + 5.0), ..cand("45.1.2.3", 90, "oneshot.exe", t) });
        }
        // The process is gone by assessment time (start_of → None).
        let f = d.drain_due(LIVE + 60.0, |_| None, |_| Some(false));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn grace_preexisting_and_unknown_start_never_alert() {
        let mut d = prov("grace");
        d.observe_dns("x.example", &[], 1, "a.exe", T0);
        // Inside the startup grace: not counted, not judged.
        d.queue(cand("8.8.1.1", 80, "drop.exe", T0 + 10.0));
        assert!(d.drain_due(T0 + 20.0, |_| Some(T0 + 1.0), |_| Some(false)).is_empty());
        assert_eq!(d.stats().1, 0, "grace connections are not counted");
        // A process that started before telemetry began never alerts.
        for i in 0..5u32 {
            d.observe_dns("x.example", &[], 1, "a.exe", LIVE + i as f64);
            d.queue(cand("8.8.1.1", 81, "old.exe", LIVE + i as f64));
        }
        assert!(d.drain_due(LIVE + 30.0, |_| Some(T0 - 100.0), |_| Some(false)).is_empty());
        // Unknown start time (process gone / access denied): no alert either.
        for i in 0..5u32 {
            d.observe_dns("x.example", &[], 1, "a.exe", LIVE + 40.0 + i as f64);
            d.queue(cand("8.8.1.2", 82, "gone.exe", LIVE + 40.0 + i as f64));
        }
        assert!(d.drain_due(LIVE + 80.0, |_| None, |_| Some(false)).is_empty());
    }

    #[test]
    fn late_dns_event_within_delay_explains_connection() {
        let mut d = prov("race");
        d.observe_dns("h.example", &["30.0.0.1".into()], 90, "app.exe", T0);
        let mut t = LIVE;
        for _ in 0..MIN_TRAINED {
            let _ = run(&mut d, cand("30.0.0.1", 90, "app.exe", t), false);
            t += 1.0;
        }
        // Connection seen first, its lookup delivered by ETW a second later.
        d.queue(cand("30.0.0.2", 90, "app.exe", t));
        d.observe_dns("h2.example", &["30.0.0.2".into()], 90, "app.exe", t + 1.0);
        assert!(d.drain_due(t + ASSESS_DELAY_SECS, |_| Some(T0 + 1.0), |_| Some(true)).is_empty());
    }

    #[test]
    fn filters_local_infra_and_pseudo_processes() {
        let mut d = prov("filters");
        d.observe_dns("x.example", &[], 1, "a.exe", T0);
        d.queue(cand("192.168.1.5", 10, "a.exe", LIVE));
        d.queue(cand("1.1.1.1", 10, "a.exe", LIVE));
        d.queue(cand("5.6.7.8", 4, "System", LIVE));
        d.queue(EgressCandidate { port: 53, ..cand("5.6.7.8", 10, "a.exe", LIVE) });
        d.queue(EgressCandidate { port: 7680, ..cand("5.6.7.8", 10, "a.exe", LIVE) });
        d.queue(cand("5.6.7.8", 10, "<exited>", LIVE));
        d.queue(cand("5.6.7.8", 10, "PID:10", LIVE));
        assert_eq!(d.pending_len(), 0);
    }

    #[test]
    fn foreign_resolver_is_opt_in() {
        let mut d = prov("foreign");
        d.observe_dns("x.example", &[], 1, "a.exe", T0); // telemetry began at T0
        d.observe_dns("cdn.example", &["40.0.0.1".into()], 300, "rundll32.exe", LIVE);
        assert!(run(&mut d, cand("40.0.0.1", 301, "notepad.exe", LIVE), false).is_empty());
        d.flag_foreign = true;
        let f = run(&mut d, cand("40.0.0.1", 302, "calc.exe", LIVE + 1.0), false);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, FindingKind::ForeignResolver);
        assert!(f[0].detail.contains("rundll32.exe") && f[0].detail.contains("cdn.example"));
    }

    #[test]
    fn prune_retention_and_cap() {
        let mut d = prov("prune");
        d.observe_dns("old.example", &["50.0.0.1".into()], 10, "a.exe", T0);
        d.observe_dns("new.example", &["50.0.0.2".into()], 10, "a.exe", T0 + RETENTION_SECS);
        d.prune(T0 + RETENTION_SECS + 1.0);
        assert_eq!(d.explain("50.0.0.1", 10, "a.exe"), Provenance::Unexplained);
        assert_eq!(d.explain("50.0.0.2", 10, "a.exe"), Provenance::ResolvedBySelf);
        // All within retention, so only the cap can trim them.
        for i in 0..(MAX_RESOLUTIONS + 10) {
            let ip = format!("60.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256);
            d.observe_dns("bulk.example", &[ip], 10, "a.exe", T0 + RETENTION_SECS + i as f64 * 0.1);
        }
        d.prune(T0 + RETENTION_SECS + (MAX_RESOLUTIONS + 10) as f64 * 0.1);
        assert!(d.stats().0 <= MAX_RESOLUTIONS);
    }

    #[test]
    fn coverage_persists_and_corrupt_store_is_quarantined() {
        let dir = std::env::temp_dir().join(format!("ts_dnsprov_persist_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        {
            let mut d = DnsProvenance::new(&dir);
            d.observe_dns("h.example", &["70.0.0.1".into()], 5, "p.exe", T0);
            for i in 0..3u32 { let _ = run(&mut d, cand("70.0.0.1", 5, "p.exe", LIVE + i as f64), false); }
            d.flush();
        }
        let d2 = DnsProvenance::new(&dir);
        let c = d2.coverage.get("p.exe").expect("reloaded");
        assert_eq!((c.explained, c.unexplained, c.reported), (3, 0, false));
        // The never-resolves "already reported" mark survives a restart.
        {
            let mut d = DnsProvenance::new(&dir);
            d.observe_dns("seed.example", &[], 1, "seed.exe", T0);
            for i in 0..3u32 { let _ = run(&mut d, cand("80.0.0.1", 6, "raw.exe", LIVE + i as f64), true); }
            assert!(d.coverage.get("raw.exe").unwrap().reported);
            d.flush();
        }
        assert!(DnsProvenance::new(&dir).coverage.get("raw.exe").unwrap().reported);
        fs::write(dir.join("dns_provenance.json"), b"{ not json").unwrap();
        let d3 = DnsProvenance::new(&dir);
        assert_eq!(d3.stats().1, 0);
        assert!(!dir.join("dns_provenance.json").exists(), "moved aside, not overwritten");
        let _ = fs::remove_dir_all(&dir);
    }
}
