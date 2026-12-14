//! Roads-out integrity — the settings that decide where *all* traffic goes
//! (INTELLIGENCE_BATCH2_PLAN D2, ATT&CK T1557 Adversary-in-the-Middle).
//!
//! Every other detector judges connections one at a time. A handful of
//! settings redirect *every* connection at once, and malware and
//! person-in-the-middle tools change exactly those:
//!
//! - the **hosts file** (and the registry value that can relocate it) —
//!   sending update or login domains somewhere else;
//! - the **proxy**: WinINet (per user: `ProxyEnable` / `ProxyServer` /
//!   `AutoConfigURL`) and WinHTTP (machine-wide);
//! - the adapters' **DNS servers** (DNSChanger-style hijacks);
//! - the **default gateway's hardware address** — ARP poisoning makes the
//!   attacker's machine answer for the router.
//!
//! **Idle-zero.** A watcher thread sleeps in `WaitForMultipleObjects` on
//! change notifications — `RegNotifyChangeKeyValue`, a directory change
//! handle on `drivers\etc`, `NotifyAddrChange` / `NotifyRouteChange` — and
//! only then takes a snapshot, off the UI thread. A 5-minute safety
//! re-snapshot catches anything the notifications miss (30 s if one of them
//! couldn't be registered). The gateway's MAC comes from the LAN monitor's
//! existing neighbor poll, so it costs nothing extra.
//!
//! **Calm.** The first run learns silently. Each change is reported once with
//! its before → after and then becomes the new normal. Ad-blocking hosts
//! entries are one quiet line; a network ThoughtSlayer hasn't seen before is
//! learned, not alarmed on. The gateway check only alarms on a change *within*
//! one attachment to a network (no address or route change in between), so
//! moving between two networks that both use 192.168.1.1 is never mistaken
//! for poisoning.
//!
//! Layouts of `IP_ADAPTER_ADDRESSES_LH` & co. were verified with a compiled C
//! probe against the Windows 10.0.26100 SDK (sizes/offsets in `ffi`).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};

use serde::{Deserialize, Serialize};

use crate::utils::net::{is_local_ip, normalize_ip};

const SAFETY_RESNAP_MS: u32 = 300_000;
const FALLBACK_POLL_MS: u32 = 30_000;
const MAX_HOSTS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INTERESTING: usize = 5000;
const MAX_NETWORKS: usize = 256;

// ── Snapshot types ─────────────────────────────────────────────────

/// The hosts file, summarised. "Interesting" entries are everything except
/// plain blocking lines (a name pointed at 0.0.0.0 / loopback, as ad-blockers
/// do), which are only counted — a 100 000-line blocklist stays cheap.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostsSummary {
    pub entries:  BTreeSet<(String, String)>, // (ip, host)
    pub blocking: usize,
    pub hash:     u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyState {
    pub enabled: bool,
    pub server:  String,
    /// Automatic proxy script URL (PAC).
    pub pac:     String,
    /// Machine-wide WinHTTP proxy ("" = direct).
    #[serde(default)]
    pub winhttp: String,
}

impl ProxyState {
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.enabled && !self.server.is_empty() { parts.push(format!("proxy {}", self.server)); }
        if !self.pac.is_empty() { parts.push(format!("script {}", self.pac)); }
        if !self.winhttp.is_empty() { parts.push(format!("machine-wide {}", self.winhttp)); }
        if parts.is_empty() { "direct (no proxy)".into() } else { parts.join(", ") }
    }
}

/// One network adapter that is up and has a default gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub name:     String,
    pub if_type:  u32,
    pub gateways: Vec<String>,
    pub dns:      Vec<String>,
    /// Interface numbers (IPv4, IPv6; 0 = that family is off), as the
    /// neighbor table names them.
    pub if_index:      u32,
    pub ipv6_if_index: u32,
}

/// Interfaces that lead out through a router (up, with a default gateway):
/// the user's real network(s). A neighbor seen only on another interface sits
/// on a virtual switch (WSL, Hyper-V internal, Docker) and isn't a LAN device.
/// None when the adapter list couldn't be read.
pub fn lan_interfaces() -> Option<std::collections::HashSet<u32>> {
    #[cfg(windows)]
    {
        let set: std::collections::HashSet<u32> = watcher::read_adapters().iter()
            .flat_map(|a| [a.if_index, a.ipv6_if_index]).filter(|&i| i != 0).collect();
        (!set.is_empty()).then_some(set)
    }
    #[cfg(not(windows))]
    { None }
}

/// Everything the watcher saw at one moment.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// None = the hosts file couldn't be read (locked by AV, too large…).
    pub hosts:          Option<HostsSummary>,
    /// Where Windows reads the hosts file from, when relocated from the default.
    pub hosts_relocated: Option<String>,
    pub proxy:          ProxyState,
    pub adapters:       Vec<AdapterInfo>,
    /// An address or route change happened since the previous snapshot
    /// (a new attachment to a network: gateway pins reset).
    pub network_changed: bool,
    /// Set on the watcher's first snapshot and its periodic re-snapshots.
    pub periodic:       bool,
}

// ── Hosts parsing ──────────────────────────────────────────────────

/// Domains whose redirection would cut a machine off from security updates
/// or protection. Matched as a whole label suffix or a substring for vendor
/// names that appear across many hosts.
const SECURITY_SUFFIXES: &[&str] = &[
    "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com",
    "wdcp.microsoft.com", "wdcpalt.microsoft.com", "wd.microsoft.com", "smartscreen.microsoft.com",
    "smartscreen-prod.microsoft.com", "security.microsoft.com", "definitionupdates.microsoft.com",
    "go.microsoft.com", "virustotal.com",
];
const SECURITY_VENDORS: &[&str] = &[
    "defender", "avast", "avg.com", "kaspersky", "eset.com", "bitdefender", "malwarebytes",
    "sophos", "norton", "symantec", "mcafee", "trendmicro", "f-secure", "clamav", "webroot",
    "avira", "emsisoft", "crowdstrike", "sentinelone", "windowsupdate",
];

pub fn is_security_domain(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    SECURITY_SUFFIXES.iter().any(|s| h == *s || h.ends_with(&format!(".{}", s)))
        || SECURITY_VENDORS.iter().any(|v| h.contains(v))
}

/// A hosts-file target that blocks rather than redirects.
fn is_blocking_target(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_unspecified() || a.is_loopback() || a.octets()[0] == 0,
        Ok(std::net::IpAddr::V6(a)) => a.is_unspecified() || a.is_loopback(),
        Err(_) => false,
    }
}

fn fnv(h: &mut u64, bytes: &[u8]) {
    for b in bytes { *h ^= *b as u64; *h = h.wrapping_mul(0x100000001b3); }
}

pub fn parse_hosts(text: &str) -> HostsSummary {
    let mut s = HostsSummary { hash: 0xcbf29ce484222325, ..Default::default() };
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut tok = line.split_whitespace();
        let Some(ip) = tok.next() else { continue };
        if ip.parse::<std::net::IpAddr>().is_err() { continue; }
        let ip = normalize_ip(ip);
        for host in tok {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() { continue; }
            // The stock loopback lines.
            if host == "localhost" && is_blocking_target(&ip) { continue; }
            fnv(&mut s.hash, ip.as_bytes());
            fnv(&mut s.hash, b" ");
            fnv(&mut s.hash, host.as_bytes());
            fnv(&mut s.hash, b"\n");
            if is_blocking_target(&ip) && !is_security_domain(&host) {
                s.blocking += 1;
            } else if s.entries.len() < MAX_INTERESTING {
                s.entries.insert((ip.clone(), host));
            }
        }
    }
    s
}

/// True when every proxy host in a WinINet proxy string is this machine
/// ("127.0.0.1:8888", "http=localhost:8080;https=127.0.0.1:8080").
pub fn is_loopback_proxy(server: &str) -> bool {
    let hosts: Vec<String> = server.split(';')
        .map(|p| p.rsplit('=').next().unwrap_or(p).trim())
        .map(|p| p.trim_start_matches("http://").trim_start_matches("https://").trim_start_matches("socks=").to_string())
        .map(|p| if let Some(r) = p.strip_prefix('[') { r.split(']').next().unwrap_or("").to_string() }
                 else { p.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or(p) })
        .filter(|h| !h.is_empty())
        .collect();
    !hosts.is_empty() && hosts.iter().all(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.parse::<std::net::IpAddr>().map_or(false, |a| a.is_loopback())
    })
}

/// Parse the WinHTTP `WinHttpSettings` blob: u32 size, u32 counter, u32 flags
/// (bit 1 = proxy set), u32 proxy length, proxy (ANSI). Returns "" for direct;
/// "(unreadable)" for a blob that says a proxy is set but can't be decoded.
pub fn parse_winhttp_settings(b: &[u8]) -> String {
    if b.len() < 16 { return String::new(); }
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let flags = u32_at(8);
    if flags & 0x2 == 0 { return String::new(); }
    let len = u32_at(12) as usize;
    match b.get(16..16usize.saturating_add(len)) {
        Some(bytes) if len > 0 && len < 4096 => String::from_utf8_lossy(bytes).trim_matches(char::from(0)).trim().to_string(),
        _ => "(unreadable)".into(),
    }
}

// ── Findings ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPathWhat {
    Hosts,
    HostsRelocated,
    Proxy,
    Dns,
    Gateway,
    NewNetwork,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetPathFinding {
    pub what:     NetPathWhat,
    pub severity: u8,
    /// One plain sentence; the app prefixes the tag.
    pub summary:  String,
    pub before:   String,
    pub after:    String,
}

impl NetPathFinding {
    fn new(what: NetPathWhat, severity: u8, summary: impl Into<String>, before: impl Into<String>, after: impl Into<String>) -> Self {
        Self { what, severity, summary: summary.into(), before: before.into(), after: after.into() }
    }
}

fn list(v: &[String], max: usize) -> String {
    let mut out: Vec<&str> = v.iter().take(max).map(String::as_str).collect();
    if v.len() > max { out.push("\u{2026}"); }
    if out.is_empty() { "none".into() } else { out.join(", ") }
}

/// Judge a hosts-file change against the learned version. Removals are
/// ordinary cleanup and never alert.
pub fn judge_hosts(base: &HostsSummary, now: &HostsSummary) -> Option<NetPathFinding> {
    if base.hash == now.hash { return None; }
    let added: Vec<&(String, String)> = now.entries.difference(&base.entries).collect();
    let security: Vec<String> = added.iter().filter(|(_, h)| is_security_domain(h))
        .map(|(ip, h)| format!("{} \u{2192} {}", h, ip)).collect();
    let redirects: Vec<String> = added.iter()
        .filter(|(ip, h)| !is_security_domain(h) && !is_blocking_target(ip) && !is_local_ip(ip))
        .map(|(ip, h)| format!("{} \u{2192} {}", h, ip)).collect();
    let locals: Vec<String> = added.iter()
        .filter(|(ip, h)| !is_security_domain(h) && !is_blocking_target(ip) && is_local_ip(ip))
        .map(|(ip, h)| format!("{} \u{2192} {}", h, ip)).collect();
    let new_blocking = now.blocking.saturating_sub(base.blocking);
    let before = format!("{} entries, {} blocking", base.entries.len(), base.blocking);
    let after = format!("{} entries, {} blocking", now.entries.len(), now.blocking);
    if !security.is_empty() {
        return Some(NetPathFinding::new(NetPathWhat::Hosts, 80,
            format!("the hosts file now redirects security or update sites ({}) \u{2014} this can stop Windows Update and antivirus from updating", list(&security, 4)),
            before, after));
    }
    if !redirects.is_empty() {
        return Some(NetPathFinding::new(NetPathWhat::Hosts, 70,
            format!("the hosts file now sends names to other internet addresses ({}) \u{2014} what you type isn't where you'll land", list(&redirects, 4)),
            before, after));
    }
    if !locals.is_empty() {
        return Some(NetPathFinding::new(NetPathWhat::Hosts, 30,
            format!("the hosts file now points names at local addresses ({})", list(&locals, 4)),
            before, after));
    }
    if new_blocking > 0 {
        let sev = if new_blocking >= 20 { 25 } else { 30 };
        return Some(NetPathFinding::new(NetPathWhat::Hosts, sev,
            format!("{} blocking line{} added to the hosts file (ad-blocker style: names pointed at nothing)",
                new_blocking, if new_blocking == 1 { "" } else { "s" }),
            before, after));
    }
    None
}

/// Judge a proxy change. Switching a proxy *off* is never an alert.
pub fn judge_proxy(base: &ProxyState, now: &ProxyState) -> Option<NetPathFinding> {
    if base == now { return None; }
    let mut sev = 0u8;
    let mut what = Vec::new();
    if now.enabled && !now.server.is_empty() && (!base.enabled || base.server != now.server) {
        if is_loopback_proxy(&now.server) {
            sev = sev.max(50);
            what.push(format!("web traffic now goes through a proxy on this computer ({}) \u{2014} debugging tools like Fiddler do this; so does traffic-stealing malware", now.server));
        } else {
            sev = sev.max(70);
            what.push(format!("web traffic now goes through a proxy at {}", now.server));
        }
    }
    if !now.pac.is_empty() && now.pac != base.pac {
        sev = sev.max(70);
        // Only the host of a URL is shown (a path can carry tokens); a local
        // file:// script has no host, so its (trimmed) path is.
        let host = crate::core::provenance::url_host(&now.pac);
        let shown = if host.is_empty() { now.pac.chars().take(80).collect::<String>() } else { host };
        what.push(format!("an automatic proxy script was set ({})", shown));
    }
    if !now.winhttp.is_empty() && now.winhttp != base.winhttp {
        sev = sev.max(65);
        what.push(format!("a machine-wide (WinHTTP) proxy was set: {}", now.winhttp));
    }
    if sev == 0 { return None; }
    Some(NetPathFinding::new(NetPathWhat::Proxy, sev, what.join("; "), base.describe(), now.describe()))
}

// ── Judge (persisted state machine) ────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkRecord {
    pub gateway_ip: String,
    #[serde(default)]
    pub dns:        Vec<String>,
    pub first_seen: f64,
    pub last_seen:  f64,
}

#[derive(Serialize, Deserialize, Default)]
struct NetPathFile {
    #[serde(default)]
    hosts:          Option<HostsSummary>,
    #[serde(default)]
    hosts_relocated: Option<String>,
    #[serde(default)]
    proxy:          Option<ProxyState>,
    /// Known networks by gateway MAC.
    #[serde(default)]
    networks:       HashMap<String, NetworkRecord>,
}

/// Learns the roads out and judges every change against them.
pub struct NetPathJudge {
    path:     PathBuf,
    file:     NetPathFile,
    /// Gateways of up adapters with DNS servers, from the last snapshot:
    /// gateway ip → adapter DNS servers.
    gateways: HashMap<String, Vec<String>>,
    /// This attachment's gateway pins: gateway ip → MAC (reset on network change).
    epoch:    HashMap<String, String>,
    dirty:    bool,
    snapshots: u64,
}

impl NetPathJudge {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("netpath.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let file = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<NetPathFile>(&t) {
                Ok(f) => f,
                Err(_) => { let _ = crate::utils::fsx::quarantine(&path); NetPathFile::default() }
            },
            Err(_) => NetPathFile::default(),
        };
        Self { path, file, gateways: HashMap::new(), epoch: HashMap::new(), dirty: false, snapshots: 0 }
    }

    pub fn snapshots(&self) -> u64 { self.snapshots }
    pub fn known_networks(&self) -> usize { self.file.networks.len() }
    pub fn proxy(&self) -> Option<&ProxyState> { self.file.proxy.as_ref() }

    /// Judge one watcher snapshot. The first sight of each road is learned
    /// silently; afterwards each change is reported once and learned.
    pub fn on_snapshot(&mut self, snap: &Snapshot, now: f64) -> Vec<NetPathFinding> {
        self.snapshots += 1;
        let mut out = Vec::new();
        if let Some(h) = &snap.hosts {
            match &self.file.hosts {
                None => { self.file.hosts = Some(h.clone()); self.dirty = true; }
                Some(base) if base.hash != h.hash => {
                    if let Some(f) = judge_hosts(base, h) { out.push(f); }
                    self.file.hosts = Some(h.clone());
                    self.dirty = true;
                }
                Some(_) => {}
            }
        }
        if snap.hosts_relocated != self.file.hosts_relocated {
            if let Some(to) = &snap.hosts_relocated {
                out.push(NetPathFinding::new(NetPathWhat::HostsRelocated, 75,
                    format!("Windows was told to read its hosts file from somewhere else ({}) \u{2014} a quiet way to redirect names", to),
                    self.file.hosts_relocated.clone().unwrap_or_else(|| "the standard location".into()), to.clone()));
            }
            self.file.hosts_relocated = snap.hosts_relocated.clone();
            self.dirty = true;
        }
        match &self.file.proxy {
            None => { self.file.proxy = Some(snap.proxy.clone()); self.dirty = true; }
            Some(base) if *base != snap.proxy => {
                if let Some(f) = judge_proxy(base, &snap.proxy) { out.push(f); }
                self.file.proxy = Some(snap.proxy.clone());
                self.dirty = true;
            }
            Some(_) => {}
        }
        if snap.network_changed { self.epoch.clear(); }
        self.gateways = snap.adapters.iter()
            .filter(|a| a.if_type == 6 || a.if_type == 71) // Ethernet, Wi-Fi (VPNs set their own DNS)
            .flat_map(|a| a.gateways.iter().map(move |g| (normalize_ip(g), a.dns.clone())))
            .collect();
        // DNS for networks already pinned this attachment.
        let pinned: Vec<(String, String)> = self.epoch.iter().map(|(g, m)| (g.clone(), m.clone())).collect();
        for (gw, mac) in pinned {
            if let Some(f) = self.check_dns(&gw, &mac, now) { out.push(f); }
        }
        out
    }

    /// Check the gateway MACs against the latest neighbor table (from the
    /// LAN monitor's poll). `neighbors` = (ip, MAC) rows.
    pub fn on_neighbors(&mut self, neighbors: &[(String, String)], now: f64) -> Vec<NetPathFinding> {
        let mut out = Vec::new();
        let gws: Vec<String> = self.gateways.keys().cloned().collect();
        for gw in gws {
            let Some(mac) = neighbors.iter().find(|(ip, _)| normalize_ip(ip) == gw).map(|(_, m)| m.to_ascii_uppercase()) else { continue };
            match self.epoch.get(&gw).cloned() {
                Some(pinned) if pinned != mac => {
                    // ARP poisoning is IPv4: one MAC answering for the router *and*
                    // another IPv4 address. A dual-stack router answers for its own
                    // IPv6 addresses too — that is normal, not a second identity.
                    let v4 = |ip: &str| normalize_ip(ip).parse::<std::net::Ipv4Addr>().is_ok();
                    let also: Vec<String> = if !v4(&gw) { Vec::new() } else {
                        neighbors.iter()
                            .filter(|(ip, m)| m.eq_ignore_ascii_case(&mac) && v4(ip) && normalize_ip(ip) != gw)
                            .map(|(ip, _)| ip.clone()).collect()
                    };
                    let known = self.file.networks.contains_key(&mac);
                    let (sev, why) = if !also.is_empty() {
                        (85, format!("the router's address ({}) is now answered by a device that also answers as {} \u{2014} the signature of ARP poisoning (someone placing themselves between you and the internet)", gw, list(&also, 3)))
                    } else if known {
                        (60, format!("the router's address ({}) is now answered by different hardware that you've seen as a router before", gw))
                    } else {
                        (70, format!("the router's address ({}) is now answered by different hardware without the network changing \u{2014} a replaced router, or someone impersonating it", gw))
                    };
                    out.push(NetPathFinding::new(NetPathWhat::Gateway, sev, why, pinned, mac.clone()));
                    self.epoch.insert(gw.clone(), mac.clone());
                    self.remember_network(&gw, &mac, now);
                }
                Some(_) => { self.touch_network(&mac, now); }
                None => {
                    self.epoch.insert(gw.clone(), mac.clone());
                    if !self.file.networks.contains_key(&mac) {
                        out.push(NetPathFinding::new(NetPathWhat::NewNetwork, 5,
                            format!("joined a network ThoughtSlayer hasn't seen before (router {}) \u{2014} learning its settings", gw),
                            String::new(), mac.clone()));
                    }
                    self.remember_network(&gw, &mac, now);
                    if let Some(f) = self.check_dns(&gw, &mac, now) { out.push(f); }
                }
            }
        }
        out
    }

    fn remember_network(&mut self, gw: &str, mac: &str, now: f64) {
        if !self.file.networks.contains_key(mac) && self.file.networks.len() >= MAX_NETWORKS {
            if let Some(k) = self.file.networks.iter()
                .min_by(|a, b| a.1.last_seen.partial_cmp(&b.1.last_seen).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(k, _)| k.clone()) { self.file.networks.remove(&k); }
        }
        let rec = self.file.networks.entry(mac.to_string()).or_insert_with(|| NetworkRecord {
            gateway_ip: gw.to_string(), dns: Vec::new(), first_seen: now, last_seen: now,
        });
        rec.gateway_ip = gw.to_string();
        rec.last_seen = now;
        self.dirty = true;
    }

    fn touch_network(&mut self, mac: &str, now: f64) {
        if let Some(r) = self.file.networks.get_mut(mac) {
            if now - r.last_seen > 3600.0 { r.last_seen = now; self.dirty = true; }
        }
    }

    /// DNS servers of the adapter behind `gw`, against what this network
    /// (by its router's MAC) has always used.
    fn check_dns(&mut self, gw: &str, mac: &str, _now: f64) -> Option<NetPathFinding> {
        let mut dns: Vec<String> = self.gateways.get(gw)?.iter()
            .map(|d| normalize_ip(d))
            // Windows' placeholder site-local servers (fec0:0:0:ffff::1..3).
            .filter(|d| !d.starts_with("fec0:0:0:ffff::"))
            .collect();
        dns.sort();
        dns.dedup();
        if dns.is_empty() { return None; }
        let rec = self.file.networks.get_mut(mac)?;
        if rec.dns.is_empty() { rec.dns = dns; self.dirty = true; return None; }
        if rec.dns == dns { return None; }
        let before = rec.dns.join(", ");
        let after = dns.join(", ");
        rec.dns = dns;
        self.dirty = true;
        Some(NetPathFinding::new(NetPathWhat::Dns, 65,
            format!("this network's DNS servers changed ({} \u{2192} {}) \u{2014} whoever runs DNS decides where every name leads", before, after),
            before.clone(), after.clone()))
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        self.dirty = false;
        if let Some(parent) = self.path.parent() { let _ = fs::create_dir_all(parent); }
        if let Ok(json) = serde_json::to_string(&self.file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

// ── Watcher thread ─────────────────────────────────────────────────

/// How the roads out are being watched (for the coverage strip).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchMode {
    /// Change notifications registered: zero work while nothing changes.
    Events,
    /// Some notification couldn't be registered: re-snapshot every 30 s.
    Polling,
    /// Not running (non-Windows, or the thread couldn't start).
    Off,
}

pub struct NetPathWatcher {
    rx:   Option<Receiver<Snapshot>>,
    mode: std::sync::Arc<std::sync::atomic::AtomicU8>,
    #[cfg(windows)]
    stop: ffi::Handle,
    #[cfg(windows)]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl NetPathWatcher {
    pub fn spawn() -> Self {
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(2));
        #[cfg(windows)]
        {
            let stop = unsafe { ffi::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if stop == 0 {
                return Self { rx: None, mode, stop: 0, thread: None };
            }
            let (tx, rx) = mpsc::channel();
            let m = mode.clone();
            let thread = std::thread::Builder::new().name("netpath".into())
                .spawn(move || watcher::run(tx, stop, m)).ok();
            if thread.is_none() {
                unsafe { ffi::CloseHandle(stop); }
                return Self { rx: None, mode, stop: 0, thread: None };
            }
            Self { rx: Some(rx), mode, stop, thread }
        }
        #[cfg(not(windows))]
        {
            let _ = mpsc::channel::<Snapshot>();
            Self { rx: None, mode }
        }
    }

    pub fn mode(&self) -> WatchMode {
        match self.mode.load(std::sync::atomic::Ordering::Relaxed) {
            0 => WatchMode::Events,
            1 => WatchMode::Polling,
            _ => WatchMode::Off,
        }
    }

    /// Snapshots taken since the last call (non-blocking).
    pub fn drain(&mut self) -> Vec<Snapshot> {
        let mut out = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(s) = rx.try_recv() { out.push(s); }
        }
        out
    }
}

impl Drop for NetPathWatcher {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if self.stop != 0 {
                unsafe { ffi::SetEvent(self.stop); }
                if let Some(t) = self.thread.take() { let _ = t.join(); }
                unsafe { ffi::CloseHandle(self.stop); }
                self.stop = 0;
            }
        }
    }
}

#[cfg(windows)]
mod ffi {
    pub type Handle = isize;
    pub const HKEY_CURRENT_USER: isize = 0x8000_0001_u32 as i32 as isize;
    pub const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    pub const INVALID_HANDLE: Handle = -1;
    pub const KEY_NOTIFY: u32 = 0x10;
    pub const KEY_QUERY_VALUE: u32 = 0x1;
    pub const REG_NOTIFY_CHANGE_LAST_SET: u32 = 0x4;
    pub const RRF_RT_REG_SZ: u32 = 0x2;
    pub const RRF_RT_REG_DWORD: u32 = 0x10;
    pub const RRF_RT_REG_BINARY: u32 = 0x8;
    pub const ERROR_MORE_DATA: i32 = 234;
    pub const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x1;
    pub const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x8;
    pub const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x10;
    pub const WAIT_OBJECT_0: u32 = 0;
    pub const WAIT_TIMEOUT: u32 = 258;
    pub const ERROR_IO_PENDING: u32 = 997;
    pub const ERROR_BUFFER_OVERFLOW: u32 = 111;
    pub const GAA_FLAG_SKIP_UNICAST: u32 = 0x1;
    pub const GAA_FLAG_SKIP_ANYCAST: u32 = 0x2;
    pub const GAA_FLAG_SKIP_MULTICAST: u32 = 0x4;
    pub const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;
    pub const IF_OPER_STATUS_UP: u32 = 1;

    // Offsets verified with a C probe (Windows SDK 10.0.26100, x64):
    // IP_ADAPTER_ADDRESSES_LH is 448 bytes; Next@8, FirstDnsServerAddress@48,
    // FriendlyName@72, IfType@100, OperStatus@104, FirstGatewayAddress@208;
    // IfIndex@4, Ipv6IfIndex@108 (same probe, re-run 2026-10-29).
    // IP_ADAPTER_DNS_SERVER_ADDRESS_XP / IP_ADAPTER_GATEWAY_ADDRESS_LH are 32
    // bytes: Next@8, Address (SOCKET_ADDRESS: lpSockaddr@0, iSockaddrLength@8)@16.
    pub const AA_IF_INDEX: usize = 4;
    pub const AA_IPV6_IF_INDEX: usize = 108;
    pub const AA_NEXT: usize = 8;
    pub const AA_FIRST_DNS: usize = 48;
    pub const AA_FRIENDLY_NAME: usize = 72;
    pub const AA_IF_TYPE: usize = 100;
    pub const AA_OPER_STATUS: usize = 104;
    pub const AA_FIRST_GATEWAY: usize = 208;
    pub const NODE_NEXT: usize = 8;
    pub const NODE_SOCKADDR: usize = 16;

    /// OVERLAPPED: 32 bytes, hEvent at 24 (probe-verified).
    #[repr(C)]
    pub struct Overlapped {
        pub internal:      usize,
        pub internal_high: usize,
        pub offset:        u32,
        pub offset_high:   u32,
        pub h_event:       Handle,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateEventW(attrs: *const u8, manual_reset: i32, initial: i32, name: *const u16) -> Handle;
        pub fn SetEvent(h: Handle) -> i32;
        pub fn CloseHandle(h: Handle) -> i32;
        pub fn WaitForMultipleObjects(n: u32, handles: *const Handle, wait_all: i32, ms: u32) -> u32;
        pub fn FindFirstChangeNotificationW(path: *const u16, subtree: i32, filter: u32) -> Handle;
        pub fn FindNextChangeNotification(h: Handle) -> i32;
        pub fn FindCloseChangeNotification(h: Handle) -> i32;
        pub fn Sleep(ms: u32);
    }
    #[link(name = "advapi32")]
    extern "system" {
        pub fn RegOpenKeyExW(hkey: isize, sub: *const u16, opts: u32, sam: u32, out: *mut isize) -> i32;
        pub fn RegNotifyChangeKeyValue(hkey: isize, subtree: i32, filter: u32, event: Handle, asynchronous: i32) -> i32;
        pub fn RegCloseKey(hkey: isize) -> i32;
        pub fn RegGetValueW(hkey: isize, sub: *const u16, value: *const u16, flags: u32,
                            ty: *mut u32, data: *mut u8, cb: *mut u32) -> i32;
    }
    #[link(name = "iphlpapi")]
    extern "system" {
        pub fn GetAdaptersAddresses(family: u32, flags: u32, reserved: *mut u8, addrs: *mut u8, size: *mut u32) -> u32;
        pub fn NotifyAddrChange(handle: *mut Handle, ov: *mut Overlapped) -> u32;
        pub fn NotifyRouteChange(handle: *mut Handle, ov: *mut Overlapped) -> u32;
        pub fn CancelIPChangeNotify(ov: *mut Overlapped) -> i32;
    }

    pub fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
}

#[cfg(windows)]
mod watcher {
    use super::ffi::*;
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::mpsc::Sender;
    use std::sync::Arc;

    const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const WINHTTP_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
    const TCPIP_PARAMS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";

    fn reg_dword(root: isize, sub: &str, value: &str) -> Option<u32> {
        let (s, v) = (wide(sub), wide(value));
        let mut data: u32 = 0;
        let mut cb: u32 = 4;
        let rc = unsafe { RegGetValueW(root, s.as_ptr(), v.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(),
            &mut data as *mut u32 as *mut u8, &mut cb) };
        (rc == 0).then_some(data)
    }

    fn reg_bytes(root: isize, sub: &str, value: &str, flags: u32) -> Option<Vec<u8>> {
        let (s, v) = (wide(sub), wide(value));
        let mut buf: Vec<u8> = vec![0; 1024];
        for _ in 0..3 {
            let mut cb = buf.len() as u32;
            let rc = unsafe { RegGetValueW(root, s.as_ptr(), v.as_ptr(), flags, std::ptr::null_mut(),
                buf.as_mut_ptr(), &mut cb) };
            if rc == 0 { buf.truncate(cb as usize); return Some(buf); }
            if rc != ERROR_MORE_DATA || cb as usize > 1 << 20 { return None; }
            buf.resize(cb as usize, 0);
        }
        None
    }

    fn reg_string(root: isize, sub: &str, value: &str) -> Option<String> {
        let b = reg_bytes(root, sub, value, RRF_RT_REG_SZ)?;
        let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
        Some(String::from_utf16_lossy(&w).trim().to_string())
    }

    pub fn read_proxy() -> ProxyState {
        let enabled = reg_dword(HKEY_CURRENT_USER, INTERNET_SETTINGS, "ProxyEnable").unwrap_or(0) != 0;
        let server = reg_string(HKEY_CURRENT_USER, INTERNET_SETTINGS, "ProxyServer").unwrap_or_default();
        let pac = reg_string(HKEY_CURRENT_USER, INTERNET_SETTINGS, "AutoConfigURL").unwrap_or_default();
        let winhttp = reg_bytes(HKEY_LOCAL_MACHINE, WINHTTP_KEY, "WinHttpSettings", RRF_RT_REG_BINARY)
            .map(|b| parse_winhttp_settings(&b)).unwrap_or_default();
        ProxyState { enabled, server: if enabled { server } else { String::new() }, pac, winhttp }
    }

    fn system_root() -> String {
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
    }

    fn default_hosts_dir() -> String { format!(r"{}\System32\drivers\etc", system_root()) }

    /// (directory Windows reads hosts from, whether that is relocated).
    pub fn hosts_dir() -> (String, bool) {
        let def = default_hosts_dir();
        match reg_string(HKEY_LOCAL_MACHINE, TCPIP_PARAMS, "DataBasePath") {
            Some(p) if !p.is_empty() => {
                let norm = |s: &str| s.trim().trim_end_matches('\\').to_ascii_lowercase();
                let moved = norm(&p) != norm(&def);
                (p, moved)
            }
            _ => (def, false),
        }
    }

    pub fn read_hosts(dir: &str) -> Option<HostsSummary> {
        let path = format!(r"{}\hosts", dir.trim_end_matches('\\'));
        let meta = std::fs::metadata(&path).ok()?;
        if meta.len() > MAX_HOSTS_BYTES { return None; }
        let bytes = std::fs::read(&path).ok()?;
        Some(parse_hosts(&String::from_utf8_lossy(&bytes)))
    }

    unsafe fn sockaddr_ip(sa: *const u8, len: i32) -> Option<String> {
        if sa.is_null() || len < 8 { return None; }
        let family = std::ptr::read_unaligned(sa as *const u16);
        match family {
            2 if len >= 8 => {
                let mut b = [0u8; 4];
                std::ptr::copy_nonoverlapping(sa.add(4), b.as_mut_ptr(), 4);
                Some(std::net::Ipv4Addr::from(b).to_string())
            }
            23 if len >= 24 => {
                let mut b = [0u8; 16];
                std::ptr::copy_nonoverlapping(sa.add(8), b.as_mut_ptr(), 16);
                Some(std::net::Ipv6Addr::from(b).to_string())
            }
            _ => None,
        }
    }

    unsafe fn walk_nodes(mut node: *const u8) -> Vec<String> {
        let mut out = Vec::new();
        let mut guard = 0;
        while !node.is_null() && guard < 64 {
            let sa = std::ptr::read_unaligned(node.add(NODE_SOCKADDR) as *const *const u8);
            let len = std::ptr::read_unaligned(node.add(NODE_SOCKADDR + 8) as *const i32);
            if let Some(ip) = sockaddr_ip(sa, len) { out.push(ip); }
            node = std::ptr::read_unaligned(node.add(NODE_NEXT) as *const *const u8);
            guard += 1;
        }
        out
    }

    unsafe fn wide_str(p: *const u16) -> String {
        if p.is_null() { return String::new(); }
        let mut n = 0usize;
        while n < 256 && *p.add(n) != 0 { n += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    pub fn read_adapters() -> Vec<AdapterInfo> {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        // u64 storage: the list holds pointers, so the buffer must be 8-aligned.
        let mut buf: Vec<u64> = vec![0; 16 * 1024 / 8];
        let mut size: u32 = (buf.len() * 8) as u32;
        let mut rc = 0;
        for _ in 0..3 {
            rc = unsafe { GetAdaptersAddresses(0, flags, std::ptr::null_mut(), buf.as_mut_ptr() as *mut u8, &mut size) };
            if rc != ERROR_BUFFER_OVERFLOW { break; }
            buf = vec![0; (size as usize).div_ceil(8) + 8];
            size = (buf.len() * 8) as u32;
        }
        if rc != 0 { return Vec::new(); }
        let mut out = Vec::new();
        unsafe {
            let mut p = buf.as_ptr() as *const u8;
            let mut guard = 0;
            while !p.is_null() && guard < 128 {
                let if_type = std::ptr::read_unaligned(p.add(AA_IF_TYPE) as *const u32);
                let oper = std::ptr::read_unaligned(p.add(AA_OPER_STATUS) as *const u32);
                if oper == IF_OPER_STATUS_UP {
                    let gateways = walk_nodes(std::ptr::read_unaligned(p.add(AA_FIRST_GATEWAY) as *const *const u8));
                    if !gateways.is_empty() {
                        let dns = walk_nodes(std::ptr::read_unaligned(p.add(AA_FIRST_DNS) as *const *const u8));
                        let name = wide_str(std::ptr::read_unaligned(p.add(AA_FRIENDLY_NAME) as *const *const u16));
                        let if_index = std::ptr::read_unaligned(p.add(AA_IF_INDEX) as *const u32);
                        let ipv6_if_index = std::ptr::read_unaligned(p.add(AA_IPV6_IF_INDEX) as *const u32);
                        out.push(AdapterInfo { name, if_type, gateways, dns, if_index, ipv6_if_index });
                    }
                }
                p = std::ptr::read_unaligned(p.add(AA_NEXT) as *const *const u8);
                guard += 1;
            }
        }
        out
    }

    pub fn snapshot(network_changed: bool, periodic: bool) -> Snapshot {
        let (dir, moved) = hosts_dir();
        Snapshot {
            hosts: read_hosts(&dir),
            hosts_relocated: moved.then_some(dir),
            proxy: read_proxy(),
            adapters: read_adapters(),
            network_changed,
            periodic,
        }
    }

    struct Regs {
        reg_key:   isize,
        reg_event: Handle,
        dir:       Handle,
        addr_event: Handle,
        route_event: Handle,
        addr_ov:   Box<Overlapped>,
        route_ov:  Box<Overlapped>,
    }

    unsafe fn arm_reg(r: &Regs) -> bool {
        r.reg_key != 0 && r.reg_event != 0
            && RegNotifyChangeKeyValue(r.reg_key, 1, REG_NOTIFY_CHANGE_LAST_SET, r.reg_event, 1) == 0
    }
    unsafe fn arm_addr(r: &mut Regs) -> bool {
        if r.addr_event == 0 { return false; }
        let mut h: Handle = 0;
        r.addr_ov.h_event = r.addr_event;
        let rc = NotifyAddrChange(&mut h, &mut *r.addr_ov);
        rc == ERROR_IO_PENDING || rc == 0
    }
    unsafe fn arm_route(r: &mut Regs) -> bool {
        if r.route_event == 0 { return false; }
        let mut h: Handle = 0;
        r.route_ov.h_event = r.route_event;
        let rc = NotifyRouteChange(&mut h, &mut *r.route_ov);
        rc == ERROR_IO_PENDING || rc == 0
    }

    pub fn run(tx: Sender<Snapshot>, stop: Handle, mode: Arc<AtomicU8>) {
        unsafe {
            let mut r = Regs {
                reg_key: 0,
                reg_event: CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()),
                dir: INVALID_HANDLE,
                addr_event: CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()),
                route_event: CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()),
                addr_ov: Box::new(Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, h_event: 0 }),
                route_ov: Box::new(Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, h_event: 0 }),
            };
            let sub = wide(INTERNET_SETTINGS);
            let mut key: isize = 0;
            if RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_NOTIFY | KEY_QUERY_VALUE, &mut key) == 0 {
                r.reg_key = key;
            }
            let (dir, _) = hosts_dir();
            let wdir = wide(&dir);
            r.dir = FindFirstChangeNotificationW(wdir.as_ptr(), 0,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE);
            let ok_reg = arm_reg(&r);
            let ok_addr = arm_addr(&mut r);
            let ok_route = arm_route(&mut r);
            let ok_dir = r.dir != INVALID_HANDLE && r.dir != 0;
            let all = ok_reg && ok_addr && ok_route && ok_dir;
            mode.store(if all { 0 } else { 1 }, Ordering::Relaxed);
            let timeout = if all { SAFETY_RESNAP_MS } else { FALLBACK_POLL_MS };

            if tx.send(snapshot(true, true)).is_err() { cleanup(&mut r); return; }

            loop {
                // stop first, then the registered sources.
                let mut handles: Vec<Handle> = vec![stop];
                let mut kinds: Vec<u8> = vec![0];
                if ok_reg { handles.push(r.reg_event); kinds.push(1); }
                if ok_dir { handles.push(r.dir); kinds.push(2); }
                if ok_addr { handles.push(r.addr_event); kinds.push(3); }
                if ok_route { handles.push(r.route_event); kinds.push(4); }
                let w = WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout);
                if w == WAIT_OBJECT_0 { break; }
                if w == WAIT_TIMEOUT {
                    if tx.send(snapshot(false, true)).is_err() { break; }
                    continue;
                }
                let idx = (w.wrapping_sub(WAIT_OBJECT_0)) as usize;
                if idx >= handles.len() { break; } // WAIT_FAILED / abandoned: stop cleanly
                // Settle: changes come in bursts (an installer rewriting the
                // hosts file, a DHCP renewal touching several routes).
                let mut fired = vec![kinds[idx]];
                Sleep(400);
                loop {
                    let w2 = WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, 0);
                    if w2 == WAIT_OBJECT_0 { cleanup(&mut r); return; }
                    let i2 = (w2.wrapping_sub(WAIT_OBJECT_0)) as usize;
                    if w2 == WAIT_TIMEOUT || i2 >= handles.len() { break; }
                    fired.push(kinds[i2]);
                    if fired.len() > 32 { break; }
                }
                // Re-arm what fired.
                let mut network_changed = false;
                for k in &fired {
                    match k {
                        1 => { let _ = arm_reg(&r); }
                        2 => { FindNextChangeNotification(r.dir); }
                        3 => { network_changed = true; let _ = arm_addr(&mut r); }
                        4 => { network_changed = true; let _ = arm_route(&mut r); }
                        _ => {}
                    }
                }
                if tx.send(snapshot(network_changed, false)).is_err() { break; }
                crate::utils::wake::wake();
            }
            cleanup(&mut r);
        }
    }

    unsafe fn cleanup(r: &mut Regs) {
        if r.addr_event != 0 { CancelIPChangeNotify(&mut *r.addr_ov); CloseHandle(r.addr_event); r.addr_event = 0; }
        if r.route_event != 0 { CancelIPChangeNotify(&mut *r.route_ov); CloseHandle(r.route_event); r.route_event = 0; }
        if r.dir != INVALID_HANDLE && r.dir != 0 { FindCloseChangeNotification(r.dir); r.dir = INVALID_HANDLE; }
        if r.reg_key != 0 { RegCloseKey(r.reg_key); r.reg_key = 0; }
        if r.reg_event != 0 { CloseHandle(r.reg_event); r.reg_event = 0; }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const STOCK: &str = "# Copyright (c) Microsoft\r\n#\r\n# 127.0.0.1       localhost\r\n#\t::1             localhost\r\n";

    #[test]
    fn hosts_parser_counts_blocking_and_keeps_the_rest() {
        let h = parse_hosts(STOCK);
        assert!(h.entries.is_empty() && h.blocking == 0, "comments only");
        let t = format!("{STOCK}127.0.0.1 localhost\n0.0.0.0 ads.example ads2.example # adblock\n\
                         192.168.1.20 nas.home\n203.0.113.9 login.bank.example\n\
                         0.0.0.0 update.microsoft.com\nnot-an-ip junk\n");
        let h = parse_hosts(&t);
        assert_eq!(h.blocking, 2, "two ad hosts pointed at nothing");
        assert!(h.entries.contains(&("192.168.1.20".into(), "nas.home".into())));
        assert!(h.entries.contains(&("203.0.113.9".into(), "login.bank.example".into())));
        assert!(h.entries.contains(&("0.0.0.0".into(), "update.microsoft.com".into())), "security names are never 'just blocking'");
        assert!(!h.entries.iter().any(|(_, n)| n == "localhost"));
        assert_ne!(parse_hosts(STOCK).hash, h.hash);
    }

    #[test]
    fn hosts_changes_are_ranked() {
        let base = parse_hosts(STOCK);
        let sec = parse_hosts(&format!("{STOCK}127.0.0.1 go.microsoft.com\n"));
        assert_eq!(judge_hosts(&base, &sec).unwrap().severity, 80);
        // (A real public address: documentation ranges count as reserved.)
        let redir = parse_hosts(&format!("{STOCK}45.33.32.156 paypal.com\n"));
        let f = judge_hosts(&base, &redir).unwrap();
        assert_eq!(f.severity, 70);
        assert!(f.summary.contains("paypal.com \u{2192} 45.33.32.156"));
        let local = parse_hosts(&format!("{STOCK}192.168.1.5 dev.local\n"));
        assert_eq!(judge_hosts(&base, &local).unwrap().severity, 30);
        let many: String = (0..50).map(|i| format!("0.0.0.0 ad{i}.example\n")).collect();
        let ads = parse_hosts(&format!("{STOCK}{many}"));
        assert_eq!(judge_hosts(&base, &ads).unwrap().severity, 25, "ad-blocker lists are one calm line");
        assert!(judge_hosts(&redir, &base).is_none(), "removing entries is cleanup, not an alert");
        assert!(judge_hosts(&base, &base).is_none());
        assert!(is_security_domain("sub.KASPERSKY-labs.com") && !is_security_domain("example.com"));
    }

    #[test]
    fn proxy_changes_are_ranked() {
        let direct = ProxyState::default();
        let remote = ProxyState { enabled: true, server: "198.51.100.7:3128".into(), ..Default::default() };
        let fiddler = ProxyState { enabled: true, server: "http=127.0.0.1:8888;https=127.0.0.1:8888".into(), ..Default::default() };
        let pac = ProxyState { pac: "http://wpad.evil.example/proxy.pac".into(), ..Default::default() };
        let winhttp = ProxyState { winhttp: "10.9.9.9:8080".into(), ..Default::default() };
        assert_eq!(judge_proxy(&direct, &remote).unwrap().severity, 70);
        assert_eq!(judge_proxy(&direct, &fiddler).unwrap().severity, 50);
        let p = judge_proxy(&direct, &pac).unwrap();
        assert_eq!(p.severity, 70);
        assert!(p.summary.contains("wpad.evil.example") && !p.summary.contains("proxy.pac"), "{}", p.summary);
        assert_eq!(judge_proxy(&direct, &winhttp).unwrap().severity, 65);
        assert!(judge_proxy(&remote, &direct).is_none(), "switching a proxy off is never an alert");
        assert_eq!(judge_proxy(&direct, &remote).unwrap().before, "direct (no proxy)");
        assert!(is_loopback_proxy("localhost:8080") && is_loopback_proxy("[::1]:8080"));
        assert!(!is_loopback_proxy("127.0.0.1:8888;https=10.0.0.1:8080") && !is_loopback_proxy(""));
    }

    #[test]
    fn winhttp_blob_parses() {
        let direct = [0x18u8, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_winhttp_settings(&direct), "");
        let mut set = vec![0x18u8, 0, 0, 0, 6, 0, 0, 0, 3, 0, 0, 0, 12, 0, 0, 0];
        set.extend_from_slice(b"10.0.0.1:808");
        set.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(parse_winhttp_settings(&set), "10.0.0.1:808");
        let bad = vec![0x18u8, 0, 0, 0, 6, 0, 0, 0, 3, 0, 0, 0, 200, 0, 0, 0, b'x'];
        assert_eq!(parse_winhttp_settings(&bad), "(unreadable)");
        assert_eq!(parse_winhttp_settings(&[1, 2]), "");
    }

    fn judge() -> NetPathJudge {
        NetPathJudge { path: std::env::temp_dir().join("ts_netpath_unused.json"), file: NetPathFile::default(),
                       gateways: HashMap::new(), epoch: HashMap::new(), dirty: false, snapshots: 0 }
    }

    fn snap(dns: &[&str], changed: bool) -> Snapshot {
        Snapshot {
            hosts: Some(parse_hosts(STOCK)), proxy: ProxyState::default(), network_changed: changed,
            adapters: vec![AdapterInfo { name: "Ethernet".into(), if_type: 6, gateways: vec!["192.168.1.1".into()],
                                         dns: dns.iter().map(|s| s.to_string()).collect(), if_index: 7, ipv6_if_index: 7 }],
            ..Default::default()
        }
    }

    #[test]
    fn first_sight_is_learned_silently_then_changes_report_once() {
        let mut j = judge();
        assert!(j.on_snapshot(&snap(&["192.168.1.1"], true), 0.0).is_empty(), "hosts + proxy learned");
        let n = vec![("192.168.1.1".to_string(), "AA:AA:AA:00:00:01".to_string())];
        let f = j.on_neighbors(&n, 1.0);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].what, f[0].severity), (NetPathWhat::NewNetwork, 5));
        assert!(j.on_neighbors(&n, 2.0).is_empty(), "same router, same attachment: quiet");
        // DNS hijack on the same network.
        let f = j.on_snapshot(&snap(&["203.0.113.53"], false), 3.0);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].what, f[0].severity), (NetPathWhat::Dns, 65));
        assert_eq!((f[0].before.as_str(), f[0].after.as_str()), ("192.168.1.1", "203.0.113.53"));
        assert!(j.on_snapshot(&snap(&["203.0.113.53"], false), 4.0).is_empty(), "reported once, then learned");
        // Proxy switched on.
        let mut s = snap(&["203.0.113.53"], false);
        s.proxy = ProxyState { enabled: true, server: "198.51.100.7:3128".into(), ..Default::default() };
        assert_eq!(j.on_snapshot(&s, 5.0)[0].what, NetPathWhat::Proxy);
    }

    #[test]
    fn gateway_spoofing_within_one_attachment_is_caught() {
        let mut j = judge();
        j.on_snapshot(&snap(&["192.168.1.1"], true), 0.0);
        let good = vec![("192.168.1.1".to_string(), "AA:AA:AA:00:00:01".to_string()),
                        ("192.168.1.66".to_string(), "BB:BB:BB:00:00:66".to_string())];
        j.on_neighbors(&good, 1.0);
        // The attacker's MAC now answers for the router AND for its own IP.
        let poisoned = vec![("192.168.1.1".to_string(), "BB:BB:BB:00:00:66".to_string()),
                            ("192.168.1.66".to_string(), "BB:BB:BB:00:00:66".to_string())];
        let f = j.on_neighbors(&poisoned, 2.0);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].what, f[0].severity), (NetPathWhat::Gateway, 85));
        assert!(f[0].summary.contains("192.168.1.66"));
        assert!(j.on_neighbors(&poisoned, 3.0).is_empty(), "once");
    }

    /// A replaced dual-stack router answers for its own IPv6 addresses too:
    /// that is a router change (70), never "ARP poisoning" (85).
    #[test]
    fn a_routers_own_ipv6_addresses_are_not_a_second_identity() {
        let mut j = judge();
        j.on_snapshot(&snap(&["192.168.1.1"], true), 0.0);
        j.on_neighbors(&[("192.168.1.1".to_string(), "AA:AA:AA:00:00:01".to_string())], 1.0);
        let new_router = vec![("192.168.1.1".to_string(), "DD:DD:DD:00:00:01".to_string()),
                              ("fe80::1".to_string(), "DD:DD:DD:00:00:01".to_string()),
                              ("2001:db8::1".to_string(), "DD:DD:DD:00:00:01".to_string())];
        let f = j.on_neighbors(&new_router, 2.0);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].what, f[0].severity), (NetPathWhat::Gateway, 70), "{}", f[0].summary);
    }

    #[test]
    fn moving_to_another_network_with_the_same_router_address_is_not_spoofing() {
        let mut j = judge();
        j.on_snapshot(&snap(&["192.168.1.1"], true), 0.0);
        j.on_neighbors(&[("192.168.1.1".to_string(), "AA:AA:AA:00:00:01".to_string())], 1.0);
        // Joined the café Wi-Fi: address/route change first, then a new router.
        j.on_snapshot(&snap(&["192.168.1.1"], true), 2.0);
        let f = j.on_neighbors(&[("192.168.1.1".to_string(), "CC:CC:CC:00:00:01".to_string())], 3.0);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].what, NetPathWhat::NewNetwork, "learned, not alarmed");
        assert_eq!(j.known_networks(), 2);
        // Back home: known network, known DNS — quiet.
        j.on_snapshot(&snap(&["192.168.1.1"], true), 4.0);
        assert!(j.on_neighbors(&[("192.168.1.1".to_string(), "AA:AA:AA:00:00:01".to_string())], 5.0).is_empty());
    }

    #[test]
    fn vpn_and_placeholder_dns_are_ignored() {
        let mut j = judge();
        let mut s = snap(&["192.168.1.1", "fec0:0:0:ffff::1"], true);
        s.adapters.push(AdapterInfo { name: "VPN".into(), if_type: 53, gateways: vec!["10.8.0.1".into()], dns: vec!["10.8.0.1".into()],
                                      if_index: 9, ipv6_if_index: 0 });
        j.on_snapshot(&s, 0.0);
        assert_eq!(j.gateways.len(), 1, "the VPN adapter sets its own DNS");
        j.on_neighbors(&[("192.168.1.1".to_string(), "AA:AA:AA:00:00:01".to_string())], 1.0);
        assert_eq!(j.file.networks["AA:AA:AA:00:00:01"].dns, vec!["192.168.1.1".to_string()]);
    }

    #[test]
    fn store_round_trip_and_quarantine() {
        let dir = std::env::temp_dir().join(format!("ts_netpath_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        {
            let mut j = NetPathJudge::new(&dir);
            j.on_snapshot(&snap(&["192.168.1.1"], true), 0.0);
            j.on_neighbors(&[("192.168.1.1".to_string(), "AA:AA:AA:00:00:01".to_string())], 1.0);
            j.save_if_dirty();
        }
        let j2 = NetPathJudge::new(&dir);
        assert_eq!(j2.known_networks(), 1);
        assert!(j2.file.hosts.is_some() && j2.proxy().is_some());
        fs::write(dir.join("netpath.json"), b"{ nope").unwrap();
        let j3 = NetPathJudge::new(&dir);
        assert_eq!(j3.known_networks(), 0);
        assert!(!dir.join("netpath.json").exists(), "moved aside");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Diagnostic: `cargo test --lib live_snapshot -- --ignored --nocapture`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_snapshot_prints() {
        let s = watcher::snapshot(true, true);
        println!("hosts: {:?}", s.hosts.as_ref().map(|h| (h.entries.len(), h.blocking, h.hash)));
        println!("hosts relocated: {:?}", s.hosts_relocated);
        println!("proxy: {:?}", s.proxy);
        for a in &s.adapters { println!("adapter: {:?}", a); }
    }

    #[cfg(windows)]
    #[test]
    fn ffi_layout_and_live_reads_are_sane() {
        assert_eq!(std::mem::size_of::<ffi::Overlapped>(), 32);
        // Live reads must never panic; on any Windows host these return data or empty.
        let _ = watcher::read_proxy();
        let adapters = watcher::read_adapters();
        for a in &adapters { assert!(!a.gateways.is_empty()); }
        // Every adapter with a router has an interface number (IPv4 or IPv6).
        for a in &adapters { assert!(a.if_index != 0 || a.ipv6_if_index != 0, "{a:?}"); }
        let (dir, _) = watcher::hosts_dir();
        assert!(!dir.is_empty());
    }
}
