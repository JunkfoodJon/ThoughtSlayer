//! Upload-heavy flow / exfil inversion (DETECTION_BATCH1 #5, T1041).
//!
//! Most programs download far more than they upload. Each process's normal
//! send/receive balance is learned per connection (an EWMA of
//! `ln((tx+1)/(rx+1))` plus byte totals, persisted to
//! `data/exfil_baselines.json`). A connection that uploads a significant
//! volume at a ratio far above a *normally download-heavy* process's habit is
//! flagged once — more severe when the destination network is new to the
//! process or it's an hour the process is never active.
//!
//! Normal uploaders stay quiet by construction: cloud sync and backup clients
//! learn an upload-heavy baseline, and video calls are symmetric. A process
//! that has made a few large uploads before (a browser used for file uploads)
//! only alerts again for an upload several times its largest so far.
//! Byte counts come from ETW Kernel-Network flow events; UDP (QUIC) flows
//! have no remote in the flow key and are not judged.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::models::ConnectionKey;
use crate::core::process_resolver::is_placeholder_name;
use crate::utils::net::format_bytes;

const MIN_TX: u64 = 20 * 1024 * 1024;
const MIN_RATIO: f64 = 8.0;
const MIN_TRAINED_FLOWS: u32 = 50;
const EWMA_ALPHA: f64 = 0.05;
/// Connections that moved less than this say nothing about the balance.
const MIN_FOLD_BYTES: u64 = 512;
/// After this many large uploads, only one `BIGGER_THAN_USUAL`× the largest alerts.
const KNOWN_UPLOADER_AFTER: u32 = 3;
const BIGGER_THAN_USUAL: f64 = 4.0;
const MAX_FLOWS: usize = 20_000;
const MAX_PROCESSES: usize = 5_000;
/// A closed flow is folded into its baseline after this grace (ETW byte
/// events can trail the poller's close by a second or two).
const CLOSE_GRACE_SECS: f64 = 10.0;
const FLOW_IDLE_SECS: f64 = 3600.0;
const LOUD_EVERY_SECS: f64 = 1800.0;
const SAVE_THROTTLE_SECS: f64 = 15.0;
/// Byte totals are halved past this many flows so old history fades.
const DECAY_AT_FLOWS: u32 = 20_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ProcBaseline {
    #[serde(default)] ewma_log:    f64,
    #[serde(default)] flows:       u32,
    #[serde(default)] tx_total:    u64,
    #[serde(default)] rx_total:    u64,
    #[serde(default)] big_uploads: u32,
    #[serde(default)] max_upload:  u64,
}

impl ProcBaseline {
    fn fold(&mut self, tx: u64, rx: u64) {
        if tx.saturating_add(rx) < MIN_FOLD_BYTES { return; }
        let x = ((tx as f64 + 1.0) / (rx as f64 + 1.0)).ln();
        self.ewma_log = if self.flows == 0 { x } else { (1.0 - EWMA_ALPHA) * self.ewma_log + EWMA_ALPHA * x };
        self.flows = self.flows.saturating_add(1);
        self.tx_total = self.tx_total.saturating_add(tx);
        self.rx_total = self.rx_total.saturating_add(rx);
        if is_big_upload(tx, rx) {
            self.big_uploads = self.big_uploads.saturating_add(1);
            self.max_upload = self.max_upload.max(tx);
        }
        if self.flows > DECAY_AT_FLOWS {
            self.flows /= 2;
            self.tx_total /= 2;
            self.rx_total /= 2;
        }
    }

    /// Typical upload:download ratio (geometric, per connection).
    fn usual_ratio(&self) -> f64 { self.ewma_log.exp() }
}

fn is_big_upload(tx: u64, rx: u64) -> bool {
    tx >= MIN_TX && tx as f64 >= MIN_RATIO * (rx.max(1) as f64)
}

/// Why a flow crossed the line, or None. Pure so the rule is testable alone.
fn judge(base: &ProcBaseline, tx: u64, rx: u64) -> bool {
    base.flows >= MIN_TRAINED_FLOWS
        && is_big_upload(tx, rx)
        && base.ewma_log <= 0.0                 // per connection it normally downloads
        && base.tx_total <= base.rx_total       // …and by volume too
        && (base.big_uploads < KNOWN_UPLOADER_AFTER
            || tx as f64 >= BIGGER_THAN_USUAL * base.max_upload as f64)
}

/// What was known about a connection when it opened.
#[derive(Debug, Clone, Default)]
pub struct FlowContext {
    pub pid:       u32,
    pub process:   String,
    pub remote:    String,
    pub port:      u16,
    /// e.g. "AS64500 Example Hosting (NL)"; may be empty.
    pub dest:      String,
    /// The destination ASN/country was new for a trained process.
    pub new_dest:  bool,
    /// Opened in an hour the process is never active.
    pub off_hours: bool,
}

struct Flow {
    ctx:       FlowContext,
    tx:        u64,
    rx:        u64,
    last_ts:   f64,
    closed_at: Option<f64>,
    alerted:   bool,
}

#[derive(Debug, Clone)]
pub struct ExfilFinding {
    pub pid:      u32,
    pub process:  String,
    pub remote:   String,
    pub severity: u8,
    pub detail:   String,
    pub loud:     bool,
}

#[derive(Serialize, Deserialize, Default)]
struct ExfilFile {
    #[serde(default)]
    baselines: HashMap<String, ProcBaseline>,
}

pub struct ExfilDetector {
    path:      PathBuf,
    baselines: HashMap<String, ProcBaseline>,
    flows:     HashMap<ConnectionKey, Flow>,
    last_loud: HashMap<String, f64>,
    dirty:     bool,
    last_save: f64,
}

impl ExfilDetector {
    pub fn new(data_dir: &Path) -> Self {
        let mut d = Self {
            path:      data_dir.join("exfil_baselines.json"),
            baselines: HashMap::new(),
            flows:     HashMap::new(),
            last_loud: HashMap::new(),
            dirty:     false,
            last_save: 0.0,
        };
        d.load();
        d
    }

    /// Start tracking an outbound public TCP connection.
    pub fn begin(&mut self, key: ConnectionKey, ctx: FlowContext, now: f64) {
        if ctx.pid <= 4 || is_placeholder_name(&ctx.process) || key.protocol != "TCP" { return; }
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&key) {
            self.prune(now);
            if self.flows.len() >= MAX_FLOWS {
                // Still full of live flows: drop the one idle longest.
                if let Some(k) = self.flows.iter()
                    .min_by(|a, b| a.1.last_ts.partial_cmp(&b.1.last_ts).unwrap_or(std::cmp::Ordering::Equal))
                    .map(|(k, _)| k.clone())
                {
                    self.close_now(&k);
                }
            }
        }
        self.flows.insert(key, Flow { ctx, tx: 0, rx: 0, last_ts: now, closed_at: None, alerted: false });
    }

    /// Apply one ETW byte delta. Returns a finding the first time this flow
    /// crosses the exfil rule; untracked keys (UDP, local, pre-filtered) are ignored.
    pub fn observe(&mut self, key: &ConnectionKey, tx_delta: u64, rx_delta: u64, now: f64) -> Option<ExfilFinding> {
        let flow = self.flows.get_mut(key)?;
        flow.tx = flow.tx.saturating_add(tx_delta);
        flow.rx = flow.rx.saturating_add(rx_delta);
        flow.last_ts = now;
        if flow.alerted || tx_delta == 0 { return None; }
        let proc_key = flow.ctx.process.to_ascii_lowercase();
        let base = self.baselines.get(&proc_key)?;
        if !judge(base, flow.tx, flow.rx) { return None; }
        flow.alerted = true;

        let (tx, rx, ctx) = (flow.tx, flow.rx, flow.ctx.clone());
        let usual = base.usual_ratio();
        let now_ratio = tx as f64 / rx.max(1) as f64;
        let mut severity: u8 = 60;
        let mut why = Vec::new();
        if ctx.new_dest { severity += 15; why.push("a network it has never used"); }
        if ctx.off_hours { severity += 10; why.push("at an hour it is never active"); }
        let dest = if ctx.dest.is_empty() { String::new() } else { format!(" ({})", ctx.dest) };
        let detail = format!(
            "EXFIL: {} uploaded {} to {}:{}{} while receiving {} \u{2014} it normally downloads far more than it sends (usual up:down {}, now {}; {} connections learned){}",
            ctx.process, format_bytes(tx as f64), ctx.remote, ctx.port, dest, format_bytes(rx as f64),
            ratio_label(usual), ratio_label(now_ratio), base.flows,
            if why.is_empty() { String::new() } else { format!(" \u{2014} {}", why.join(", ")) });
        let loud = self.last_loud.get(&proc_key).map_or(true, |&t| now - t >= LOUD_EVERY_SECS);
        if loud { self.last_loud.insert(proc_key, now); }
        Some(ExfilFinding { pid: ctx.pid, process: ctx.process, remote: ctx.remote, severity, detail, loud })
    }

    /// The connection closed; it is folded into its process baseline after a
    /// short grace so trailing ETW bytes still count.
    pub fn end(&mut self, key: &ConnectionKey, now: f64) {
        if let Some(f) = self.flows.get_mut(key) {
            f.closed_at.get_or_insert(now);
        }
    }

    fn close_now(&mut self, key: &ConnectionKey) {
        if let Some(f) = self.flows.remove(key) {
            // Too little traffic to say anything — don't create a profile for it.
            if f.tx.saturating_add(f.rx) < MIN_FOLD_BYTES { return; }
            let proc_key = f.ctx.process.to_ascii_lowercase();
            if !self.baselines.contains_key(&proc_key) && self.baselines.len() >= MAX_PROCESSES {
                // Forget the least-trained process — it carries the least information.
                if let Some(k) = self.baselines.iter().min_by_key(|(_, b)| b.flows).map(|(k, _)| k.clone()) {
                    self.baselines.remove(&k);
                }
            }
            self.baselines.entry(proc_key).or_default().fold(f.tx, f.rx);
            self.dirty = true;
        }
    }

    /// Fold closed (past grace) and long-idle flows into their baselines.
    pub fn prune(&mut self, now: f64) {
        let done: Vec<ConnectionKey> = self.flows.iter()
            .filter(|(_, f)| f.closed_at.map_or(false, |c| now - c >= CLOSE_GRACE_SECS)
                || now - f.last_ts >= FLOW_IDLE_SECS)
            .map(|(k, _)| k.clone())
            .collect();
        for k in done { self.close_now(&k); }
        self.last_loud.retain(|_, t| now - *t < LOUD_EVERY_SECS);
    }

    /// (tracked flows, processes with a baseline)
    pub fn stats(&self) -> (usize, usize) { (self.flows.len(), self.baselines.len()) }

    // ── Persistence ────────────────────────────────────────────────

    fn load(&mut self) {
        let Some(text) = crate::utils::fsx::read_store(&self.path) else { return };
        match serde_json::from_str::<ExfilFile>(&text) {
            Ok(f) => {
                self.baselines = f.baselines.into_iter()
                    .filter(|(_, b)| b.ewma_log.is_finite())
                    .map(|(k, b)| (k.to_ascii_lowercase(), b))
                    .collect();
            }
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); }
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
        let file = ExfilFile { baselines: self.baselines.clone() };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

/// "1:33" / "20:1" style label for an up:down ratio.
fn ratio_label(r: f64) -> String {
    if !r.is_finite() || r <= 0.0 { return "?".into(); }
    if r >= 1.0 { format!("{:.0}:1", r) } else { format!("1:{:.0}", 1.0 / r) }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1024 * 1024;

    fn det(tag: &str) -> ExfilDetector {
        let dir = std::env::temp_dir().join(format!("ts_exfil_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        ExfilDetector::new(&dir)
    }

    fn key(n: u16) -> ConnectionKey {
        ConnectionKey { protocol: "TCP".into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: 50000 + n,
                        remote_addr: "203.0.113.9".into(), remote_port: 443 }
    }

    fn ctx(process: &str) -> FlowContext {
        FlowContext { pid: 100, process: process.into(), remote: "203.0.113.9".into(), port: 443,
                      dest: "AS64500 Example (NL)".into(), ..Default::default() }
    }

    /// Train `n` closed flows of (tx, rx) for `process`.
    fn train(d: &mut ExfilDetector, process: &str, n: u16, tx: u64, rx: u64, t: &mut f64) {
        for i in 0..n {
            let k = key(i);
            d.begin(k.clone(), ctx(process), *t);
            assert!(d.observe(&k, tx, rx, *t).is_none(), "training never alerts");
            d.end(&k, *t);
            *t += 1.0;
        }
        d.prune(*t + CLOSE_GRACE_SECS);
        *t += CLOSE_GRACE_SECS;
    }

    #[test]
    fn untrained_process_never_alerts() {
        let mut d = det("untrained");
        let k = key(9000);
        d.begin(k.clone(), ctx("fresh.exe"), 0.0);
        assert!(d.observe(&k, 500 * MB, 0, 1.0).is_none());
    }

    #[test]
    fn download_heavy_process_uploading_alerts_once() {
        let mut d = det("inversion");
        let mut t = 0.0;
        train(&mut d, "chrome.exe", 60, 20_000, 2_000_000, &mut t);
        let k = key(9001);
        d.begin(k.clone(), FlowContext { new_dest: true, off_hours: true, ..ctx("chrome.exe") }, t);
        // Upload arrives in chunks; nothing until the volume crosses 20 MiB.
        assert!(d.observe(&k, 10 * MB, 100_000, t).is_none());
        let f = d.observe(&k, 40 * MB, 100_000, t + 1.0).expect("50 MB up at ~250:1");
        assert_eq!(f.severity, 85);
        assert!(f.loud);
        assert!(f.detail.contains("chrome.exe") && f.detail.contains("AS64500") && f.detail.contains("never used"));
        assert!(d.observe(&k, 10 * MB, 0, t + 2.0).is_none(), "one alert per flow");
        // A second flow soon after: a finding, but on the bus only.
        let k2 = key(9002);
        d.begin(k2.clone(), ctx("chrome.exe"), t + 3.0);
        let f2 = d.observe(&k2, 30 * MB, 1_000, t + 4.0).expect("second flow");
        assert!(!f2.loud);
        assert_eq!(f2.severity, 60);
    }

    #[test]
    fn upload_heavy_baseline_and_symmetric_flows_do_not_alert() {
        let mut d = det("sync");
        let mut t = 0.0;
        // A sync client: normally uploads more than it downloads.
        train(&mut d, "onedrive.exe", 60, 5 * MB, 50_000, &mut t);
        let k = key(9100);
        d.begin(k.clone(), ctx("onedrive.exe"), t);
        assert!(d.observe(&k, 300 * MB, 100_000, t).is_none());
        // A video call: big but symmetric — fails the ratio.
        train(&mut d, "teams.exe", 60, 10_000, 1_000_000, &mut t);
        let k2 = key(9101);
        d.begin(k2.clone(), ctx("teams.exe"), t);
        assert!(d.observe(&k2, 200 * MB, 180 * MB, t).is_none());
    }

    #[test]
    fn thresholds_volume_and_ratio() {
        let base = ProcBaseline { ewma_log: -3.0, flows: 60, tx_total: 1, rx_total: 100, ..Default::default() };
        assert!(!judge(&base, MIN_TX - 1, 0), "below volume");
        assert!(!judge(&base, 30 * MB, 30 * MB / 7), "ratio 7 < 8");
        assert!(judge(&base, 30 * MB, 30 * MB / 9));
        let young = ProcBaseline { flows: MIN_TRAINED_FLOWS - 1, ..base.clone() };
        assert!(!judge(&young, 100 * MB, 0), "not trained");
    }

    #[test]
    fn known_uploader_needs_a_much_bigger_upload() {
        let base = ProcBaseline { ewma_log: -3.0, flows: 200, tx_total: 1, rx_total: 100,
                                  big_uploads: KNOWN_UPLOADER_AFTER, max_upload: 40 * MB };
        assert!(!judge(&base, 100 * MB, 0), "2.5x its largest: usual for it");
        assert!(judge(&base, 170 * MB, 0), "over 4x its largest");
    }

    #[test]
    fn untracked_and_udp_flows_are_ignored() {
        let mut d = det("ignored");
        assert!(d.observe(&key(1), 100 * MB, 0, 0.0).is_none(), "never begun");
        let udp = ConnectionKey { protocol: "UDP".into(), ..key(2) };
        d.begin(udp.clone(), ctx("x.exe"), 0.0);
        assert_eq!(d.stats().0, 0);
        d.begin(key(3), FlowContext { pid: 4, ..ctx("System") }, 0.0);
        assert_eq!(d.stats().0, 0, "pseudo-process");
        d.begin(key(4), ctx("<exited>"), 0.0);
        assert_eq!(d.stats().0, 0, "unidentified process");
    }

    #[test]
    fn eviction_and_idle_prune_fold_flows() {
        let mut d = det("evict");
        for i in 0..(MAX_FLOWS as u32 + 5) {
            let k = ConnectionKey { local_port: (i % 60000) as u16, local_addr: format!("10.{}.0.1", i / 60000), ..key(0) };
            d.begin(k, ctx("busy.exe"), i as f64);
        }
        assert!(d.stats().0 <= MAX_FLOWS);
        d.prune(1e9);
        assert_eq!(d.stats().0, 0, "idle flows folded away");
        assert_eq!(d.stats().1, 0, "byte-less flows don't create a profile");
    }

    #[test]
    fn baselines_persist_and_corrupt_store_is_quarantined() {
        let dir = std::env::temp_dir().join(format!("ts_exfil_persist_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let mut t = 0.0;
        {
            let mut d = ExfilDetector::new(&dir);
            train(&mut d, "app.exe", 60, 1_000, 1_000_000, &mut t);
            d.flush();
        }
        let mut d2 = ExfilDetector::new(&dir);
        let k = key(7);
        d2.begin(k.clone(), ctx("App.exe"), t);
        assert!(d2.observe(&k, 25 * MB, 0, t).is_some(), "trained baseline survives restart");
        fs::write(dir.join("exfil_baselines.json"), b"{ nope").unwrap();
        assert_eq!(ExfilDetector::new(&dir).stats().1, 0);
        assert!(!dir.join("exfil_baselines.json").exists(), "moved aside, not overwritten");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ratio_labels() {
        assert_eq!(ratio_label(0.03), "1:33");
        assert_eq!(ratio_label(20.0), "20:1");
        assert_eq!(ratio_label(f64::NAN), "?");
    }
}
