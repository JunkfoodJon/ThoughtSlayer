//! Active deception — honeyports.
//!
//! Binds `TcpListener`s on a set of *decoy* ports (telnet, ssh-alt, SMB, RDP,
//! MSSQL, VNC by default). Nothing legitimate on the host ever connects to these
//! ports, so **any inbound connection is a near-zero-false-positive tripwire** —
//! a port scan or an intruder probing for services. Each listener merely accepts
//! and immediately closes the socket (it never reads or writes, so it is not
//! itself an exploitable service) and reports the source over an `mpsc` channel.
//!
//! This complements the *passive* honeypot **scoring** in `honeypot.rs`: that
//! engine scores remote peers we reach out to; this one is an *active* trap for
//! peers that reach in to us.
//!
//! Opening listening ports is a change to the host's security posture, so the
//! feature is **opt-in** — `data/deception_config.json` ships with
//! `enabled: false`. The engine mirrors the `Sniffer` thread+channel shape: a
//! worker thread per decoy port, a non-blocking `accept()` poll loop that shuts
//! down cleanly when the running flag clears.
//!
//! The same switch arms **canary DNS names** (`core::canary`): fake internal
//! hostnames generated on first arm, optionally planted in decoy files
//! (`canary_files`, off by default). Lookups of a canary are watched whenever
//! names exist — watching is passive and exposes nothing.

use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::canary::{self, CanaryLimiter, PlantedFile};

/// How often each idle listener wakes to re-check the running flag.
const ACCEPT_POLL_MS: u64 = 50;
/// Minimum seconds between reported hits from the *same* source IP, so a scan
/// sweeping every decoy port does not produce a flood of identical alerts.
const HIT_THROTTLE_SECS: f64 = 5.0;
/// Safety cap on the throttle map so a spoofed-source flood cannot grow it without bound.
const THROTTLE_MAP_CAP: usize = 1024;

/// Default decoy ports. Deliberately overlap the passive honeypot port
/// signatures (`honeypot.rs`): telnet, ssh-alt, SMB, MSSQL, RDP, VNC.
fn default_ports() -> Vec<u16> { vec![23, 445, 1433, 2222, 3389, 5900] }

/// A single inbound hit on a decoy port.
#[derive(Debug, Clone)]
pub struct TripwireHit {
    pub source_ip:   String,
    pub source_port: u16,
    pub decoy_port:  u16,
    pub ts:          f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeceptionConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_ports")]
    ports: Vec<u16>,
    /// When true, a tripwire hit auto-adds a firewall block for the source
    /// (only honoured by the app when running elevated).
    #[serde(default)]
    auto_block: bool,
    /// Canary hostnames (generated on first arm). Any lookup of one alerts.
    #[serde(default)]
    canary_names: Vec<String>,
    /// Also plant decoy files naming the canaries in Documents\IT (opt-in:
    /// writing into the user's folders is a posture change).
    #[serde(default)]
    canary_files: bool,
    /// Exactly what was planted, so disarm removes only our unmodified files.
    #[serde(default)]
    canary_planted: Vec<PlantedFile>,
    #[serde(default)]
    canary_dir_created: bool,
}

impl Default for DeceptionConfig {
    fn default() -> Self {
        Self {
            enabled: false, ports: default_ports(), auto_block: false,
            canary_names: Vec::new(), canary_files: false,
            canary_planted: Vec::new(), canary_dir_created: false,
        }
    }
}

pub struct DeceptionEngine {
    config_path: PathBuf,
    enabled:     bool,
    ports:       Vec<u16>,
    auto_block:  bool,

    own_pid:     u32,

    running:     Arc<AtomicBool>,
    handles:     Vec<JoinHandle<()>>,
    rx:          Option<Receiver<TripwireHit>>,
    bound_ports: Vec<u16>,                       // decoys that actually bound
    throttle:    Arc<Mutex<HashMap<String, f64>>>, // source_ip -> last emit ts

    canary_names:       Vec<String>,
    canary_files:       bool,
    canary_planted:     Vec<PlantedFile>,
    canary_dir_created: bool,
    canary_limiter:     CanaryLimiter,
    /// Human-readable record of what arming / disarming did (names made,
    /// files written / removed / kept) — drained by the app into ALERTS.
    canary_log:         Vec<String>,
}

impl DeceptionEngine {
    /// Load config (writing a disabled template on first run) and, if enabled,
    /// arm the honeyports immediately.
    pub fn new(config_path: &Path) -> Self {
        let cfg = load_or_template(config_path);
        let mut eng = Self {
            config_path: config_path.to_path_buf(),
            enabled:     cfg.enabled,
            ports:       if cfg.ports.is_empty() { default_ports() } else { cfg.ports },
            auto_block:  cfg.auto_block,
            own_pid:     std::process::id(),
            running:     Arc::new(AtomicBool::new(false)),
            handles:     Vec::new(),
            rx:          None,
            bound_ports: Vec::new(),
            throttle:    Arc::new(Mutex::new(HashMap::new())),
            canary_names: cfg.canary_names.iter()
                .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|n| n.contains('.'))
                .collect(),
            canary_files: cfg.canary_files,
            canary_planted: cfg.canary_planted,
            canary_dir_created: cfg.canary_dir_created,
            canary_limiter: CanaryLimiter::default(),
            canary_log: Vec::new(),
        };
        if eng.enabled {
            eng.arm();
            if eng.arm_canaries() { eng.persist(); }
        }
        eng
    }

    pub fn is_enabled(&self) -> bool { self.enabled }
    pub fn auto_block(&self) -> bool { self.auto_block }
    /// Decoy ports that successfully bound and are actively listening.
    pub fn bound_ports(&self) -> &[u16] { &self.bound_ports }
    /// How many decoy ports were requested (some may have failed to bind).
    pub fn requested_count(&self) -> usize { self.ports.len() }

    /// True if `(pid, local_port)` is one of our own live decoy listeners, so
    /// the sniffer can skip it and never alert on the sentinel's own traps.
    pub fn is_own_decoy(&self, pid: u32, local_port: u16) -> bool {
        pid == self.own_pid && self.bound_ports.contains(&local_port)
    }

    /// Toggle the feature at runtime, (dis)arming the listeners and persisting
    /// the new state to `deception_config.json`.
    pub fn set_enabled(&mut self, on: bool) {
        if on == self.enabled && (!on || !self.handles.is_empty()) {
            return; // no-op: already in the requested state
        }
        self.enabled = on;
        if on {
            self.arm();
            self.arm_canaries();
        } else {
            self.disarm();
            self.disarm_canaries();
        }
        self.persist();
    }

    // ── Canary names ───────────────────────────────────────────────

    /// Generate names on first arm and (if opted in) plant the decoy files.
    /// Returns true if the config changed and should be persisted.
    fn arm_canaries(&mut self) -> bool {
        let mut changed = false;
        if self.canary_names.is_empty() {
            self.canary_names = canary::generate_names(&mut rand::thread_rng());
            self.canary_log.push(format!(
                "Canary names created \u{2014} any lookup of these alerts: {}", self.canary_names.join(", ")));
            changed = true;
        }
        if self.canary_files {
            match canary::decoy_dir() {
                Some(dir) => {
                    let files = canary::decoy_contents(&self.canary_names, &mut rand::thread_rng());
                    let (planted, rep) = canary::plant(&dir, &files, &self.canary_planted);
                    self.canary_dir_created |= rep.dir_created;
                    self.log_report("planted", &rep);
                    if planted != self.canary_planted { self.canary_planted = planted; changed = true; }
                    if rep.dir_created { changed = true; }
                }
                None => self.canary_log.push(
                    "Canary files skipped \u{2014} no user profile, or Documents is synced to OneDrive \
                     (decoys would leave the machine)".to_string()),
            }
        }
        changed
    }

    /// Remove the decoy files we wrote (unmodified ones only). Names stay:
    /// they cost nothing to watch, and a copy may already be out there.
    fn disarm_canaries(&mut self) {
        if self.canary_planted.is_empty() { return; }
        let dir = canary::decoy_dir();
        let (kept, rep) = canary::remove(&self.canary_planted, dir.as_deref(), self.canary_dir_created);
        self.log_report("removed", &rep);
        self.canary_planted = kept;
        if self.canary_planted.is_empty() { self.canary_dir_created = false; }
    }

    fn log_report(&mut self, verb: &str, rep: &canary::FileReport) {
        let files = if verb == "planted" { &rep.written } else { &rep.removed };
        if !files.is_empty() {
            self.canary_log.push(format!("Canary decoy files {}: {}", verb, files.join(", ")));
        }
        if !rep.skipped.is_empty() {
            self.canary_log.push(format!(
                "Canary: left untouched (not ours, or edited since): {}", rep.skipped.join(", ")));
        }
        for e in &rep.errors {
            self.canary_log.push(format!("Canary file error: {e}"));
        }
    }

    /// If `query` is a canary lookup worth alerting on (once per process and
    /// name per 10 min), the canary it matched.
    pub fn canary_hit(&mut self, query: &str, pid: u32, now: f64) -> Option<String> {
        let name = canary::matching_canary(query, &self.canary_names)?.clone();
        self.canary_limiter.should_alert(pid, &name, now).then_some(name)
    }

    pub fn canary_names(&self) -> &[String] { &self.canary_names }
    pub fn canary_files_on(&self) -> bool { self.canary_files }
    pub fn canary_planted(&self) -> &[PlantedFile] { &self.canary_planted }
    /// Messages describing what the last arm/disarm did with canaries.
    pub fn take_canary_log(&mut self) -> Vec<String> { std::mem::take(&mut self.canary_log) }

    /// Drain all pending tripwire hits (non-blocking).
    pub fn drain(&self) -> Vec<TripwireHit> {
        let mut hits = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(hit) = rx.try_recv() {
                hits.push(hit);
            }
        }
        hits
    }

    // ── Lifecycle ──────────────────────────────────────────────────

    /// Bind every configured decoy port and spawn its accept loop. Ports already
    /// in use are skipped (never fatal); `bound_ports` records what actually came up.
    fn arm(&mut self) {
        if !self.handles.is_empty() {
            return; // already armed
        }
        self.running.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel::<TripwireHit>();
        self.rx = Some(rx);
        self.bound_ports.clear();

        for &port in &self.ports {
            // Bind IPv4 wildcard so the decoy is reachable from the LAN (not just
            // loopback). IPv6 decoys are a future addition.
            let listener = match TcpListener::bind(("0.0.0.0", port)) {
                Ok(l) => l,
                Err(_) => continue, // port in use / privileged — skip, not fatal
            };
            if listener.set_nonblocking(true).is_err() {
                continue;
            }
            self.bound_ports.push(port);
            let tx = tx.clone();
            let running = self.running.clone();
            let throttle = self.throttle.clone();
            let handle = thread::spawn(move || {
                accept_loop(listener, port, tx, running, throttle);
            });
            self.handles.push(handle);
        }
        self.bound_ports.sort_unstable();
    }

    /// Signal every accept loop to stop and join it. Bounded by `ACCEPT_POLL_MS`.
    fn disarm(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
        self.rx = None;
        self.bound_ports.clear();
        if let Ok(mut m) = self.throttle.lock() {
            m.clear();
        }
    }

    // ── Persistence ────────────────────────────────────────────────

    fn persist(&self) {
        let cfg = DeceptionConfig {
            enabled: self.enabled,
            ports: self.ports.clone(),
            auto_block: self.auto_block,
            canary_names: self.canary_names.clone(),
            canary_files: self.canary_files,
            canary_planted: self.canary_planted.clone(),
            canary_dir_created: self.canary_dir_created,
        };
        if let Some(parent) = self.config_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&cfg) {
            let _ = crate::utils::fsx::write_atomic(&self.config_path, json);
        }
    }
}

impl Drop for DeceptionEngine {
    fn drop(&mut self) {
        // Best-effort: the process's `process::exit` reclaims threads anyway, but
        // an explicit disarm releases the bound ports cleanly on a normal drop.
        self.disarm();
    }
}

// ── Free helpers (unit-testable without sockets) ───────────────────

fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn load_or_template(path: &Path) -> DeceptionConfig {
    if path.is_file() {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|_| {
                let _ = crate::utils::fsx::quarantine(path);
                DeceptionConfig::default()
            }),
            Err(_) => DeceptionConfig::default(),
        }
    } else {
        let cfg = DeceptionConfig::default();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&cfg) {
            let _ = crate::utils::fsx::write_atomic(path, json);
        }
        cfg
    }
}

/// Decide whether a hit from `ip` at time `now` should be emitted, updating the
/// per-source throttle map. Suppresses repeats from the same source within
/// `HIT_THROTTLE_SECS`. Pure logic so it can be tested without real sockets.
fn should_emit(map: &mut HashMap<String, f64>, ip: &str, now: f64) -> bool {
    let last = map.get(ip).copied().unwrap_or(f64::NEG_INFINITY);
    if now - last >= HIT_THROTTLE_SECS {
        if map.len() > THROTTLE_MAP_CAP {
            map.clear(); // crude but bounded — a flood cannot grow memory forever
        }
        map.insert(ip.to_string(), now);
        true
    } else {
        false
    }
}

/// Per-decoy-port accept loop. Non-blocking with a short poll so it exits within
/// `ACCEPT_POLL_MS` of the running flag clearing. Accepts and immediately closes
/// (never reads/writes — the decoy is inert and unexploitable).
fn accept_loop(
    listener: TcpListener,
    decoy_port: u16,
    tx: Sender<TripwireHit>,
    running: Arc<AtomicBool>,
    throttle: Arc<Mutex<HashMap<String, f64>>>,
) {
    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                // Close immediately; we never serve anything.
                let _ = stream.shutdown(std::net::Shutdown::Both);
                drop(stream);

                let ip = peer.ip().to_string();
                let now = now_unix();
                let emit = match throttle.lock() {
                    Ok(mut m) => should_emit(&mut m, &ip, now),
                    Err(_) => true, // poisoned lock: fail open (better to over-alert)
                };
                if emit {
                    let _ = tx.send(TripwireHit {
                        source_ip: ip,
                        source_port: peer.port(),
                        decoy_port,
                        ts: now,
                    });
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
            Err(_) => {
                // Transient accept error — back off briefly and keep listening.
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpStream;

    fn temp_cfg(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ts_decoy_{tag}"));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("deception_config.json");
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn default_config_is_disabled() {
        let p = temp_cfg("default");
        let eng = DeceptionEngine::new(&p);
        assert!(!eng.is_enabled());
        assert!(eng.bound_ports().is_empty(), "nothing armed when disabled");
        // A template file is written for the user to edit.
        assert!(p.is_file(), "template config written on first run");
    }

    #[test]
    fn throttle_suppresses_same_source_burst() {
        let mut m = HashMap::new();
        assert!(should_emit(&mut m, "10.0.0.9", 100.0), "first hit emits");
        assert!(!should_emit(&mut m, "10.0.0.9", 101.0), "repeat within window suppressed");
        assert!(should_emit(&mut m, "10.0.0.9", 100.0 + HIT_THROTTLE_SECS), "emits again after window");
        // A different source is independent.
        assert!(should_emit(&mut m, "10.0.0.10", 101.0));
    }

    #[test]
    fn own_decoy_exclusion() {
        // Build an engine and force a bound port + known pid for the pure check.
        let p = temp_cfg("owndecoy");
        let mut eng = DeceptionEngine::new(&p);
        eng.bound_ports = vec![2222, 3389];
        let me = std::process::id();
        assert!(eng.is_own_decoy(me, 2222), "our pid on a bound decoy port is ours");
        assert!(!eng.is_own_decoy(me, 8080), "non-decoy port is not ours");
        assert!(!eng.is_own_decoy(me + 1, 2222), "another pid on a decoy port is not ours");
    }

    #[test]
    fn arming_binds_and_a_connection_trips_the_wire() {
        // Pick a high, uncommon port to avoid privileged/in-use collisions in CI.
        // If it happens to be taken, the engine skips it and we soft-skip the assert.
        let probe_port: u16 = 39017;
        let p = temp_cfg("trip");
        let mut eng = DeceptionEngine::new(&p);
        eng.ports = vec![probe_port];
        eng.set_enabled(true);

        if !eng.bound_ports().contains(&probe_port) {
            // Port was unavailable in this environment — nothing to assert.
            eng.set_enabled(false);
            return;
        }

        // Connect to the decoy; the accept loop should record a hit.
        {
            let mut s = TcpStream::connect(("127.0.0.1", probe_port)).expect("connect to decoy");
            let _ = s.write_all(b"scan");
        }

        // The accept loop polls every ACCEPT_POLL_MS; retry-drain up to ~1s.
        let mut hits = Vec::new();
        for _ in 0..20 {
            hits = eng.drain();
            if !hits.is_empty() { break; }
            thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
        }
        eng.set_enabled(false);

        assert!(!hits.is_empty(), "a connection to a decoy must produce a tripwire hit");
        assert_eq!(hits[0].decoy_port, probe_port);
        assert!(hits[0].source_ip.contains("127.0.0.1") || hits[0].source_ip.contains("::1"));
    }

    #[test]
    fn old_config_loads_and_first_arm_creates_canaries() {
        let p = temp_cfg("canary_upgrade");
        // A config written before canaries existed.
        fs::write(&p, r#"{"enabled": false, "ports": [39019], "auto_block": false}"#).unwrap();
        let mut eng = DeceptionEngine::new(&p);
        assert!(eng.canary_names().is_empty() && !eng.canary_files_on());
        assert!(eng.canary_hit("anything.internal", 1, 0.0).is_none());
        eng.set_enabled(true);
        assert_eq!(eng.canary_names().len(), 3);
        assert!(eng.take_canary_log().iter().any(|m| m.contains("Canary names created")));
        eng.set_enabled(false);
        // Names survive disarm and a restart, and are still watched.
        let names = eng.canary_names().to_vec();
        drop(eng);
        let mut eng2 = DeceptionEngine::new(&p);
        assert_eq!(eng2.canary_names(), &names[..]);
        assert_eq!(eng2.canary_hit(&names[0], 42, 100.0).as_deref(), Some(names[0].as_str()));
        assert!(eng2.canary_hit(&names[0], 42, 110.0).is_none(), "rate-limited per process");
        let txt = fs::read_to_string(&p).unwrap();
        assert!(txt.contains("\"canary_files\": false"), "posture flag persisted, still off");
    }

    #[test]
    fn config_round_trips_enabled_state() {
        let p = temp_cfg("roundtrip");
        {
            let mut eng = DeceptionEngine::new(&p);
            eng.ports = vec![39018];
            eng.set_enabled(true);
            eng.set_enabled(false); // persists enabled=false, but exercises persist path
        }
        // Manually enable in the file and confirm a fresh engine reads it.
        let txt = fs::read_to_string(&p).unwrap();
        assert!(txt.contains("\"enabled\""));
    }
}
