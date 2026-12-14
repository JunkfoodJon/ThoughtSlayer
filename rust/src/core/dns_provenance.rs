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
//!   telemetry began may reuse answers we never saw. Two things cover them
//!   (BATCH4 P-2): Windows' own DNS cache is read once when telemetry starts
//!   (`seed_cache`, cache only — nothing is sent), and every (pid, address)
//!   seen before judging begins is remembered as what that program was
//!   already talking to; such a pair is excused only when the address was
//!   also in that cache (a hard-coded address was never looked up). After that, a program that predates us is judged
//!   like any other; its never-resolves bar is higher (`MIN_NEVER_RESOLVES_EARLY`),
//!   because a program's own DNS cache can outlive Windows'. The first
//!   `STARTUP_GRACE_SECS` of telemetry are not judged or counted at all.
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
/// …or this many for a program already running when watching began.
const MIN_NEVER_RESOLVES_EARLY: u32 = 5;
/// (pid, address) pairs remembered from before judging began.
const MAX_BEFORE_WATCH: usize = 4_096;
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

/// Every value in a DNS cache listing that is an address ("A (Host) Record
/// . . . : 1.2.3.4" in any language), deduplicated, at most 20 000.
pub fn parse_cache_listing(text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    text.lines()
        .filter_map(|l| l.rsplit(": ").next().map(str::trim))
        .filter(|v| v.parse::<std::net::IpAddr>().is_ok())
        .map(normalize_ip)
        .filter(|ip| seen.insert(ip.clone()))
        .take(20_000)
        .collect()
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
    /// What each running program was already talking to before judging began.
    before_watch:    std::collections::HashSet<(u32, String)>,
    /// Addresses read from Windows' DNS cache at start (None = not read).
    seeded:          Option<usize>,
    /// Those addresses, kept after their resolution expires: a pre-watch pair
    /// is excused only for an address that was in the cache (BATCH4 audit #11).
    seed_ips:        std::collections::HashSet<String>,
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
            before_watch:    Default::default(),
            seeded:          None,
            seed_ips:        Default::default(),
        };
        d.load();
        d
    }

    /// Addresses Windows' DNS cache held when watching began: someone
    /// resolved them, resolver unknown. Kept like any resolution.
    pub fn seed_cache(&mut self, ips: &[String], now: f64) {
        let mut n = 0;
        for ip in ips {
            let ip = normalize_ip(ip);
            if ip.is_empty() || ip.parse::<std::net::IpAddr>().is_err() { continue; }
            if self.seed_ips.len() < MAX_BEFORE_WATCH { self.seed_ips.insert(ip.clone()); }
            // New entries only: a resolution we already saw keeps its resolvers.
            self.resolved.entry(ip).or_insert_with(|| Resolution {
                host: String::new(), last_ts: now, resolvers: Vec::new(), resolver_unknown: true,
            });
            n += 1;
        }
        self.seeded = Some(n);
    }

    /// Addresses read from Windows' DNS cache at start (None = not read).
    pub fn seeded(&self) -> Option<usize> { self.seeded }

    /// Read Windows' DNS cache on a one-shot worker (`ipconfig /displaydns`:
    /// the cache as Windows lists it — nothing is looked up or sent). The
    /// cache-only DnsQuery_W path returns only a fraction of what is cached
    /// (measured 2026-10-30: 6 of 117 names), so Windows' own listing is used
    /// and only values that parse as addresses are kept (any display language).
    pub fn read_windows_cache() -> std::sync::mpsc::Receiver<Vec<String>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new().name("dns-cache-seed".into()).spawn(move || {
            let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let out = crate::utils::proc::quiet_command(&format!(r"{}\System32\ipconfig.exe", sys))
                .arg("/displaydns").output();
            let ips = out.ok().filter(|o| o.status.success())
                .map(|o| parse_cache_listing(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default();
            let _ = tx.send(ips);
        });
        rx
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

    /// Hostname last seen resolving to `ip` (for alert text / UI). None when
    /// no name is known — a cache-seeded address has none (BATCH4 audit #10).
    pub fn host_of(&self, ip: &str) -> Option<&str> {
        self.resolved.get(&normalize_ip(ip)).map(|r| r.host.as_str()).filter(|h| !h.is_empty())
    }

    /// Queue an outbound TCP connection for assessment. Cheap filters run
    /// here; pseudo-processes, local peers and infrastructure ports never
    /// enter the queue.
    pub fn queue(&mut self, c: EgressCandidate) {
        // An unidentified process ("<exited>") isn't a program with a habit to learn.
        if c.pid <= 4 || is_placeholder_name(&c.process) || EXEMPT_PORTS.contains(&c.port) { return; }
        let ip = normalize_ip(&c.ip);
        if ip.is_empty() || is_local_ip(&ip) || PUBLIC_RESOLVERS.contains(&ip.as_str()) { return; }
        // Before judging begins: what this program is already talking to.
        if self.telemetry_since.map_or(true, |s| c.queued - s < STARTUP_GRACE_SECS)
            && self.before_watch.len() < MAX_BEFORE_WATCH {
            self.before_watch.insert((c.pid, ip.clone()));
        }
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
        let mut explained = prov != Provenance::Unexplained;
        // Started before we watched, and already talking to this address then:
        // its lookup happened where we couldn't see it. Only a signed program
        // that isn't a script host gets that benefit — an implant started at
        // logon, before us, would otherwise have its hard-coded C2 excused for
        // life (BATCH4 audit) — and only for an address Windows' DNS cache held
        // at start: a hard-coded address was never looked up (audit #11).
        let mut start = c.start;
        if !explained && self.before_watch.contains(&(c.pid, c.ip.clone()))
            && self.seed_ips.contains(&c.ip) {
            start = start.or_else(|| start_of(c.pid));
            if start.map_or(false, |t| t < since) && signed_of(&c.path) == Some(true)
                && !crate::core::tracker::is_script_host(&c.process) {
                explained = true;
            }
        }

        // Judge against the history *before* this observation, then count it.
        if self.coverage.len() >= MAX_PROCESSES && !self.coverage.contains_key(&key) {
            self.evict_coverage();
        }
        // A repeat of an unexplained pair inside its repeat window is the same
        // finding again: counting each one pushed the program's "unexplained"
        // share past the bar, after which nothing it did was a deviation
        // (a beacon taught itself as normal in four connections).
        let repeat = !explained && self.pair_seen(&key, &c.ip, now);
        let cov = self.coverage.entry(key.clone()).or_default();
        let (before_total, before_ratio, reported) = (cov.total(), cov.ratio(), cov.reported);
        if explained { cov.explained = cov.explained.saturating_add(1); }
        else if !repeat { cov.unexplained = cov.unexplained.saturating_add(1); }
        if cov.total() > COVERAGE_DECAY_AT {
            cov.explained /= 2;
            cov.unexplained /= 2;
        }
        let (now_unexplained, now_ratio) = (cov.unexplained, cov.ratio());
        self.dirty = true;

        match prov {
            Provenance::Unexplained if !explained => {
                let deviation = before_total >= MIN_TRAINED && before_ratio < MAX_UNEXPLAINED_RATIO;
                let never_resolves = !reported && now_unexplained >= MIN_NEVER_RESOLVES
                    && now_ratio >= NEVER_RESOLVES_RATIO;
                if !deviation && !never_resolves { return None; }
                if self.pair_seen(&key, &c.ip, now) { return None; }
                // When it started: a program already running when we began
                // watching is judged too, with what it was already talking to
                // excused (above) and a higher bar for "never resolves".
                let early = match start.or_else(|| start_of(c.pid)) {
                    Some(t) => t < since,
                    None => return None, // unknown age: never guessed
                };
                if early && !deviation && now_unexplained < MIN_NEVER_RESOLVES_EARLY { return None; }
                let signed = signed_of(&c.path);
                let (severity, why) = if deviation {
                    let pct = (1.0 - before_ratio) * 100.0;
                    (if signed == Some(false) { 75 } else { 55 },
                     format!("address never resolved via DNS in the last {}h; {} resolves {:.0}% of its destinations ({} seen){}",
                        (RETENTION_SECS / 3600.0) as u32, c.process, pct.floor(), before_total,
                        if signed == Some(false) { ", and its binary is unsigned" } else { "" }))
                } else {
                    // Unsigned programs, and script hosts whatever signed them
                    // (a signed PowerShell running someone's cradle).
                    let script = crate::core::tracker::is_script_host(&c.process);
                    if signed != Some(false) && !script { return None; }
                    if let Some(cov) = self.coverage.get_mut(&key) { cov.reported = true; }
                    (60, format!("{}, and {} of its public connections went to addresses no DNS lookup returned (hard-coded destinations?)",
                        if script && signed != Some(false) { "a script host (it runs whatever it is handed)" } else { "unsigned" },
                        now_unexplained))
                };
                self.mark_pair(key.clone(), c.ip.clone(), now);
                let loud = self.take_loud(&key, now);
                let why = if !early { why } else {
                    format!("{}; it was already running when ThoughtSlayer began watching DNS{}", why,
                        if self.seeded.map_or(false, |n| n > 0) { ", and Windows' DNS cache from then was checked too" } else { "" })
                };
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

    /// Seconds until judging starts, while telemetry is flowing but still in
    /// its start-up grace (None when not flowing, or already judging).
    pub fn warming_left(&self, now: f64) -> Option<f64> {
        let since = self.telemetry_since?;
        let left = STARTUP_GRACE_SECS - (now - since);
        (left > 0.0).then_some(left)
    }

    /// A connection first seen at `t` can be judged by "nobody resolved it":
    /// telemetry was flowing and past its start-up grace by then (lookups
    /// made before ThoughtSlayer started watching are unknowable).
    pub fn watched_at(&self, t: f64, now: f64) -> bool {
        self.telemetry_since.map_or(false, |since| t - since >= STARTUP_GRACE_SECS) && self.healthy(now)
    }

    // ── Persistence ────────────────────────────────────────────────

    fn load(&mut self) {
        let Some(text) = crate::utils::fsx::read_store(&self.path) else { return };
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
    fn a_program_running_before_we_watched_is_judged_on_what_it_does_since() {
        let mut d = prov("early");
        d.seed_cache(&["93.184.216.34".into(), "not an ip".into()], T0);
        assert_eq!(d.seeded(), Some(1));
        // During the grace: what old.exe (started before T0) is already talking to.
        d.queue(cand("45.1.1.1", 81, "old.exe", T0 + 10.0));
        assert!(d.drain_due(T0 + 20.0, |_| Some(T0 - 100.0), |_| Some(false)).is_empty());
        let started = |_| Some(T0 - 100.0);
        let mut t = LIVE;
        let feed = |d: &mut DnsProvenance, ip: &str, t: f64| {
            d.observe_dns("hb.example", &[], 1000, "x.exe", t);
            d.queue(cand(ip, 81, "old.exe", t));
            d.drain_due(t + ASSESS_DELAY_SECS, started, |_| Some(false))
        };
        // An unsigned program's old peer is NOT excused (an implant started at
        // logon would get its C2 excused for life): it counts as unexplained.
        assert!(feed(&mut d, "45.1.1.1", t).is_empty(), "below the bar");
        assert_eq!(d.coverage["old.exe"].unexplained, 1);
        t += 1.0;
        // A signed program's old peer that Windows' cache never held is NOT
        // excused either: nobody looked it up (audit #11).
        d.queue(cand("45.1.1.9", 82, "agent.exe", T0 + 11.0));
        d.observe_dns("hb.example", &[], 1000, "x.exe", t);
        d.queue(cand("45.1.1.9", 82, "agent.exe", t));
        assert!(d.drain_due(t + ASSESS_DELAY_SECS, started, |_| Some(true)).is_empty());
        assert_eq!(d.coverage["agent.exe"].unexplained, 1, "not in the cache seed");
        // New hard-coded addresses: quiet below the higher bar, then one finding.
        let mut found = Vec::new();
        for i in 0..MIN_NEVER_RESOLVES_EARLY + 20 {
            let f = feed(&mut d, &format!("45.2.0.{}", i + 1), t);
            // One unexplained already (the old peer): the bar is reached at i + 2.
            if i + 2 < MIN_NEVER_RESOLVES_EARLY { assert!(f.is_empty(), "#{i}: below the bar for early programs"); }
            found.extend(f);
            t += 1.0;
        }
        assert_eq!(found.len(), 1, "once per program: {found:?}");
        assert!(found[0].detail.contains("already running when ThoughtSlayer began watching DNS")
            && found[0].detail.contains("DNS cache"), "{}", found[0].detail);

        // A trained program from before we watched, that suddenly dials by address.
        let mut d = prov("early_trained");
        d.seed_cache(&["93.184.216.34".into()], T0);
        let mut t = LIVE;
        for _ in 0..MIN_TRAINED {
            d.observe_dns("hb.example", &[], 1000, "x.exe", t);
            d.queue(cand("93.184.216.34", 90, "agent.exe", t));
            assert!(d.drain_due(t + ASSESS_DELAY_SECS, started, |_| Some(true)).is_empty(), "the cache explains it");
            t += 1.0;
        }
        d.observe_dns("hb.example", &[], 1000, "x.exe", t);
        d.queue(cand("45.3.3.3", 90, "agent.exe", t));
        let f = d.drain_due(t + ASSESS_DELAY_SECS, started, |_| Some(true));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, 55);
    }

    #[test]
    fn a_pre_watch_peer_is_excused_only_if_windows_cache_held_it() {
        let mut d = prov("prewatch_seed");
        d.seed_cache(&["93.184.216.34".into()], T0);
        let started = |_| Some(T0 - 100.0);
        // Both peers were in use before judging began, by a signed program.
        d.queue(cand("93.184.216.34", 82, "agent.exe", T0 + 11.0));
        d.queue(cand("45.1.1.9", 82, "agent.exe", T0 + 11.0));
        assert!(d.drain_due(T0 + 20.0, started, |_| Some(true)).is_empty());
        // The seed's resolution expires (retention); the pre-watch pair remains.
        let t = T0 + RETENTION_SECS + 10.0;
        d.prune(t);
        assert_eq!(d.explain("93.184.216.34", 82, "agent.exe"), Provenance::Unexplained);
        for ip in ["93.184.216.34", "45.1.1.9"] {
            d.observe_dns("hb.example", &[], 1000, "x.exe", t);
            d.queue(cand(ip, 82, "agent.exe", t));
            assert!(d.drain_due(t + ASSESS_DELAY_SECS, started, |_| Some(true)).is_empty());
        }
        let c = &d.coverage["agent.exe"];
        assert_eq!((c.explained, c.unexplained), (1, 1), "only the cached address is excused");
    }

    #[test]
    fn a_cache_seeded_address_has_no_host_name() {
        let mut d = prov("seed_host");
        d.seed_cache(&["93.184.216.34".into()], T0);
        assert_eq!(d.host_of("93.184.216.34"), None, "no name known, not \"\"");
        d.observe_dns("example.com", &["93.184.216.34".into()], 10, "a.exe", T0 + 1.0);
        assert_eq!(d.host_of("93.184.216.34"), Some("example.com"));
    }

    #[test]
    fn cache_listing_keeps_only_addresses() {
        let text = "Windows IP Configuration\r\n\r\n    updates.example.com\r\n    ----\r\n    Record Name . . . . . : updates.example.com\r\n    Record Type . . . . . : 1\r\n    Time To Live  . . . . : 1370\r\n    A (Host) Record . . . : 203.0.113.9\r\n    AAAA Record . . . . . : 2606:4700::6810:84e5\r\n    Enregistrement A (hôte) : 203.0.113.9\r\n    CNAME Record  . . . . : edge.example.net\r\n";
        assert_eq!(parse_cache_listing(text), vec!["203.0.113.9".to_string(), "2606:4700::6810:84e5".to_string()]);
    }

    #[test]
    #[ignore]
    fn live_windows_cache_prints() {
        let ips = DnsProvenance::read_windows_cache().recv().unwrap();
        println!("{} addresses in Windows' DNS cache", ips.len());
        assert!(!ips.is_empty());
    }

    #[test]
    fn grace_and_unknown_start_never_alert() {
        let mut d = prov("grace");
        d.observe_dns("x.example", &[], 1, "a.exe", T0);
        // Inside the startup grace: not counted, not judged.
        d.queue(cand("8.8.1.1", 80, "drop.exe", T0 + 10.0));
        assert!(d.drain_due(T0 + 20.0, |_| Some(T0 + 1.0), |_| Some(false)).is_empty());
        assert_eq!(d.stats().1, 0, "grace connections are not counted");
        // Unknown start time (process gone / access denied): no alert.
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
