//! LAN asset inventory + rogue-device detection (ROADMAP.md #9).
//!
//! Passively discovers other devices on the local subnet by reading the OS
//! IP neighbor table (ARP for IPv4, NDP for IPv6) — no active probing, no
//! packets sent. Every MAC address seen is kept in a persisted roster
//! (`data/lan_devices.json`); the first time a MAC shows up it is reported
//! back to the caller so `app.rs` can raise a `SignalKind::NewLanDevice`
//! signal + alert ("new device 192.168.1.57 — unrecognized").
//!
//! **Passive-discovery limitation:** the neighbor table only lists hosts
//! the machine has recently exchanged traffic with, not every device on the
//! subnet — full discovery would need an active ping/connect sweep (noted
//! as a v1.5 enhancement, not built here). MAC randomization (modern phones
//! rotate their MAC per network) is surfaced via `LanDevice::randomized`
//! rather than treated as a fresh device.

use std::collections::HashMap;
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::utils::net::{ipv4_from_raw, ipv6_from_raw};

// ── OUI vendor lookup ────────────────────────────────────────────────

/// Curated OUI-prefix ("AA:BB:CC") -> vendor name, embedded at compile time.
/// See `data/oui_prefixes.tsv` for the format and why it's intentionally small.
static OUI_TABLE: &str = include_str!("../../data/oui_prefixes.tsv");

/// Uppercase, colon-separated MAC form ("AA:BB:CC:DD:EE:FF") from any input
/// separator style (colons, hyphens, or none). Returns a short/malformed
/// string unchanged in hex form — callers check length before use.
fn normalize_mac(mac: &str) -> String {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit())
        .collect::<String>().to_ascii_uppercase();
    hex.as_bytes().chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>().join(":")
}

/// Look up the vendor for a MAC's OUI (first 3 octets) in the curated
/// table, or `None` if the prefix isn't in it.
pub fn oui_vendor(mac: &str) -> Option<&'static str> {
    let norm = normalize_mac(mac);
    if norm.len() < 8 { return None; }
    let prefix = &norm[..8];
    OUI_TABLE.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'))
        .find(|(p, _)| p.eq_ignore_ascii_case(prefix))
        .map(|(_, v)| v)
}

/// True if the MAC's locally-administered bit (bit 1 of the first octet) is
/// set — a strong signal of a randomized/virtual address (modern phones'
/// per-network MAC privacy, VM NICs, some IoT privacy modes) rather than a
/// manufacturer-assigned one. The OUI table is meaningless for these.
pub fn is_locally_administered(mac: &str) -> bool {
    let norm = normalize_mac(mac);
    norm.get(0..2)
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .map(|b| b & 0x02 != 0)
        .unwrap_or(false)
}

// ── Win32 FFI (GetIpNetTable2 / FreeMibTable, iphlpapi.dll) ───────────
//
// Field order/sizes verified against the Windows 10.0.26100.0 SDK
// `netioapi.h` (MIB_IPNET_ROW2) rather than reconstructed from memory:
// SOCKADDR_INET(28) + NET_IFINDEX(4) + NET_LUID(8) + PhysicalAddress[32] +
// PhysicalAddressLength(4) + NL_NEIGHBOR_STATE(4) + Flags union(1, padded)
// + ReachabilityTime union(4) = 88 bytes on x64 (asserted by a unit test).
// MIB_IPNET_TABLE2 is `{ ULONG NumEntries; MIB_IPNET_ROW2 Table[]; }`; since
// the row type needs 8-byte alignment, the compiler pads 4 bytes after
// NumEntries, so the row array starts at byte offset 8, not 4.

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrInet {
    bytes: [u8; 28], // union of SOCKADDR_IN / SOCKADDR_IN6 / si_family
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpNetRow2 {
    address:                 SockaddrInet,
    interface_index:         u32,
    interface_luid:          u64,
    physical_address:        [u8; 32], // IF_MAX_PHYS_ADDRESS_LENGTH
    physical_address_length: u32,
    state:                   i32,      // NL_NEIGHBOR_STATE
    flags:                   u8,       // IsRouter/IsUnreachable bits
    reachability_time:       u32,
}

#[cfg(windows)]
const MIB_IPNET_TABLE2_HEADER_BYTES: usize = 8; // NumEntries(4) + pad(4)

#[cfg(windows)]
const NLNS_UNREACHABLE: i32 = 0;
#[cfg(windows)]
const NLNS_INCOMPLETE: i32 = 1;

#[cfg(windows)]
const AF_UNSPEC: u16 = 0; // both IPv4 and IPv6 neighbors in one call

#[cfg(windows)]
#[link(name = "iphlpapi")]
extern "system" {
    fn GetIpNetTable2(family: u16, table: *mut *mut u8) -> u32;
    fn FreeMibTable(memory: *mut u8);
}

/// One (MAC, IP) neighbor-table row worth keeping.
struct NeighborRow {
    mac: String,
    ip:  String,
    /// The interface it was seen on (NET_IFINDEX).
    if_index: u32,
}

/// Rows on the user's real network(s): interfaces that lead out through a
/// router (`netpath::lan_interfaces`). A WSL / Hyper-V internal / Docker
/// switch gives every VM restart a new MAC, which read as "a new device on
/// your network". Unknown interfaces (`None`) hide nothing.
fn on_lan(rows: Vec<NeighborRow>, lan_ifs: Option<&std::collections::HashSet<u32>>) -> Vec<NeighborRow> {
    match lan_ifs {
        Some(ifs) => rows.into_iter().filter(|r| ifs.contains(&r.if_index)).collect(),
        None => rows,
    }
}

#[cfg(windows)]
fn read_neighbor_table() -> Vec<NeighborRow> {
    let mut out = Vec::new();
    unsafe {
        let mut table_ptr: *mut u8 = std::ptr::null_mut();
        let ret = GetIpNetTable2(AF_UNSPEC, &mut table_ptr);
        if ret != 0 || table_ptr.is_null() {
            return out;
        }

        let num_entries = *(table_ptr as *const u32);
        let rows_ptr = table_ptr.add(MIB_IPNET_TABLE2_HEADER_BYTES) as *const MibIpNetRow2;

        for i in 0..num_entries as usize {
            let row = *rows_ptr.add(i);

            // Only rows with a resolved (not stale/incomplete) link-layer address.
            if row.state == NLNS_UNREACHABLE || row.state == NLNS_INCOMPLETE {
                continue;
            }
            let mac_len = row.physical_address_length as usize;
            if mac_len == 0 || mac_len > row.physical_address.len() {
                continue;
            }
            let mac_bytes = &row.physical_address[..mac_len];
            if mac_bytes.iter().all(|&b| b == 0) || mac_bytes.iter().all(|&b| b == 0xFF) {
                continue; // all-zero or broadcast — not a real neighbor
            }
            // Group (multicast) MACs — 01:00:5E:… (IPv4), 33:33:… (IPv6) — are
            // permanent neighbor-table entries for multicast groups, not
            // devices; they were showing up as "new LAN device" alerts.
            if mac_bytes[0] & 0x01 != 0 {
                continue;
            }
            let mac = mac_bytes.iter().map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>().join(":");

            let family = u16::from_ne_bytes([row.address.bytes[0], row.address.bytes[1]]);
            let ip = match family {
                2 => { // AF_INET
                    let mut b = [0u8; 4];
                    b.copy_from_slice(&row.address.bytes[4..8]);
                    ipv4_from_raw(u32::from_ne_bytes(b)).to_string()
                }
                23 => { // AF_INET6
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&row.address.bytes[8..24]);
                    ipv6_from_raw(b).to_string()
                }
                _ => continue,
            };
            out.push(NeighborRow { mac, ip, if_index: row.interface_index });
        }

        FreeMibTable(table_ptr);
    }
    out
}

#[cfg(not(windows))]
fn read_neighbor_table() -> Vec<NeighborRow> {
    Vec::new()
}

// ── Persisted device roster ────────────────────────────────────────────

/// One known LAN device, keyed by MAC address in `LanMonitor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    pub mac:        String,
    pub ip:         String,
    pub vendor:     String, // OUI vendor, or "unknown"
    pub first_seen: f64,
    pub last_seen:  f64,
    #[serde(default)]
    pub label:      String, // user-assigned nickname, empty if none
    #[serde(default)]
    pub trusted:    bool,
    #[serde(default)]
    pub randomized: bool,   // locally-administered MAC (rotates per network)
}

#[derive(Default, Serialize, Deserialize)]
struct LanStore {
    devices: HashMap<String, LanDevice>, // key: MAC
}

/// Passive LAN device roster + rogue-device detector.
pub struct LanMonitor {
    path:      PathBuf,
    devices:   HashMap<String, LanDevice>,
    dirty:     bool,
    last_poll: f64,
    /// (ip, MAC) rows from the latest poll — the roster keeps one IP per
    /// MAC, which would hide one MAC answering for two addresses (ARP
    /// poisoning), so the raw rows are kept for the roads-out check.
    neighbors: Vec<(String, String)>,
    /// False until the roster holds a baseline. On a fresh install every
    /// device already on the network would otherwise be "new" and the
    /// first launch would open on a false ELEVATED RISK.
    baselined: bool,
    /// Devices learned by the baseline poll, for one calm note (taken once).
    first_learned: Option<usize>,
    /// The last known interfaces with a router (kept while offline, so a
    /// Wi-Fi drop doesn't let virtual-switch VMs in as "new devices").
    lan_ifs: Option<std::collections::HashSet<u32>>,
}

impl LanMonitor {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("lan_devices.json");
        let devices = Self::load(&path);
        let baselined = !devices.is_empty();
        Self { path, devices, dirty: false, last_poll: 0.0, neighbors: Vec::new(),
               baselined, first_learned: None, lan_ifs: None }
    }

    /// How many devices the baseline poll learned, once (None otherwise).
    pub fn take_first_learned(&mut self) -> Option<usize> { self.first_learned.take() }

    fn load(path: &Path) -> HashMap<String, LanDevice> {
        let Some(text) = crate::utils::fsx::read_store(path) else { return HashMap::new() };
        match serde_json::from_str::<LanStore>(&text) {
            // Drop multicast group "devices" (01:00:5E:…, 33:33:…) recorded
            // before the poller learned to skip them.
            Ok(s) => s.devices.into_iter()
                .filter(|(mac, _)| mac.get(..2)
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .map_or(true, |b| b & 0x01 == 0))
                .collect(),
            // Don't let the next save wipe trust labels — keep the file aside.
            Err(_) => { let _ = crate::utils::fsx::quarantine(path); HashMap::new() }
        }
    }

    /// Persist the roster if it changed since the last save.
    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        let store = LanStore { devices: self.devices.clone() };
        if let Ok(json) = serde_json::to_string_pretty(&store) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
        self.dirty = false;
    }

    /// Whether it's time to poll again (call every frame; internally rate-limited).
    pub fn due(&self, now: f64, interval_secs: f64) -> bool {
        now - self.last_poll >= interval_secs || now < self.last_poll
    }

    /// Poll the OS neighbor table, update the roster (first/last-seen, IP,
    /// vendor), and return devices seen for the **first time** this roster's
    /// lifetime — the caller raises a `NewLanDevice` signal for each.
    pub fn poll(&mut self, now: f64) -> Vec<LanDevice> {
        self.last_poll = now;
        let rows = read_neighbor_table();
        // The roads-out check keeps every row; the roster only the real LAN's.
        self.neighbors = rows.iter().map(|r| (r.ip.clone(), r.mac.clone())).collect();
        if let Some(ifs) = crate::core::netpath::lan_interfaces() { self.lan_ifs = Some(ifs); }
        let ifs = self.lan_ifs.clone();
        self.absorb(on_lan(rows, ifs.as_ref()), now)
    }

    /// Roster update behind `poll` (split out so it can be tested without
    /// the OS table). The first non-empty poll on an empty roster is the
    /// baseline: those devices were already here, so none is reported as new.
    fn absorb(&mut self, rows: Vec<NeighborRow>, now: f64) -> Vec<LanDevice> {
        let baseline = !self.baselined && !rows.is_empty();
        let mut new_devices = Vec::new();

        for row in rows {
            let (mac, ip) = (row.mac, row.ip);

            let vendor = oui_vendor(&mac).unwrap_or("unknown").to_string();
            let randomized = is_locally_administered(&mac);
            let is_new = !self.devices.contains_key(&mac);

            let dev = self.devices.entry(mac.clone()).or_insert_with(|| LanDevice {
                mac: mac.clone(), ip: ip.clone(), vendor, first_seen: now, last_seen: now,
                label: String::new(), trusted: false, randomized,
            });
            dev.ip = ip;
            dev.last_seen = now;

            if is_new {
                self.dirty = true;
                new_devices.push(dev.clone());
            }
        }
        // Bounded: a laptop on café or campus Wi-Fi meets thousands of (often
        // randomized) addresses, and each was kept forever. The longest-unseen
        // devices you never named or trusted go first.
        if self.devices.len() > MAX_DEVICES {
            let mut old: Vec<(String, f64)> = self.devices.iter()
                .filter(|(_, d)| !d.trusted && d.label.is_empty())
                .map(|(m, d)| (m.clone(), d.last_seen)).collect();
            old.sort_by(|a, b| a.1.total_cmp(&b.1));
            let over = self.devices.len() - MAX_DEVICES;
            for (mac, _) in old.into_iter().take(over) { self.devices.remove(&mac); }
            self.dirty = true;
        }
        if baseline {
            self.baselined = true;
            self.first_learned = Some(new_devices.len());
            return Vec::new();
        }
        new_devices
    }

    /// All known devices, newest-last-seen first (for the DEVICES panel).
    pub fn devices(&self) -> Vec<&LanDevice> {
        let mut v: Vec<&LanDevice> = self.devices.values().collect();
        v.sort_by(|a, b| b.last_seen.partial_cmp(&a.last_seen).unwrap_or(std::cmp::Ordering::Equal));
        v
    }

    /// (ip, MAC) rows from the latest poll.
    pub fn neighbors(&self) -> &[(String, String)] { &self.neighbors }

    pub fn len(&self) -> usize { self.devices.len() }
    pub fn is_empty(&self) -> bool { self.devices.is_empty() }

    /// Toggle a device's trusted flag (by MAC). No-op if the MAC is unknown.
    pub fn set_trusted(&mut self, mac: &str, trusted: bool) {
        if let Some(d) = self.devices.get_mut(mac) {
            d.trusted = trusted;
            self.dirty = true;
        }
    }

    /// Set a user label for a device (by MAC). No-op if the MAC is unknown.
    pub fn set_label(&mut self, mac: &str, label: impl Into<String>) {
        if let Some(d) = self.devices.get_mut(mac) {
            d.label = label.into();
            self.dirty = true;
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

/// Devices remembered at most (see `absorb`).
const MAX_DEVICES: usize = 2048;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn mib_ipnet_row2_size_matches_sdk_layout() {
        // Guards the hand-written FFI struct against silent ABI drift.
        assert_eq!(std::mem::size_of::<MibIpNetRow2>(), 88);
    }

    #[test]
    fn oui_lookup_known_and_unknown() {
        assert_eq!(oui_vendor("08:00:27:11:22:33"), Some("VirtualBox (Oracle)"));
        assert_eq!(oui_vendor("00-0C-29-AA-BB-CC"), Some("VMware"));
        assert_eq!(oui_vendor("b8:27:eb:00:00:01"), Some("Raspberry Pi Foundation"));
        assert_eq!(oui_vendor("AA:BB:CC:DD:EE:FF"), None);
        assert_eq!(oui_vendor("not-a-mac"), None);
    }

    #[test]
    fn locally_administered_bit_detected() {
        // 0x02 set on the first octet -> locally administered / randomized.
        assert!(is_locally_administered("02:11:22:33:44:55"));
        assert!(is_locally_administered("06:AA:BB:CC:DD:EE"));
        // Real manufacturer OUI (bit clear) -> not randomized.
        assert!(!is_locally_administered("08:00:27:11:22:33"));
        assert!(!is_locally_administered("B8:27:EB:00:00:01"));
    }

    #[test]
    fn mac_normalization_handles_separators() {
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("AA:BB:CC:DD:EE:FF"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("aabbccddeeff"), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn first_poll_on_a_fresh_install_is_a_silent_baseline() {
        let dir = std::env::temp_dir().join(format!("ts_lan_base_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let _ = fs::remove_file(dir.join("lan_devices.json"));
        let row = |mac: &str, ip: &str| NeighborRow { mac: mac.into(), ip: ip.into(), if_index: 7 };

        let mut mon = LanMonitor::new(&dir);
        // An empty table (offline at start) is not the baseline yet.
        assert!(mon.absorb(Vec::new(), 1.0).is_empty());
        assert_eq!(mon.take_first_learned(), None);
        // The devices already on the network are learned, not reported.
        let first = mon.absorb(vec![row("AA:BB:CC:00:00:01", "192.168.1.1"),
                                    row("AA:BB:CC:00:00:02", "192.168.1.20")], 2.0);
        assert!(first.is_empty(), "no false 'new device' on the first launch");
        assert_eq!(mon.take_first_learned(), Some(2));
        assert_eq!(mon.take_first_learned(), None, "the note is given once");
        assert_eq!(mon.len(), 2);
        // After the baseline a device that joins is reported, a known one isn't.
        let later = mon.absorb(vec![row("AA:BB:CC:00:00:02", "192.168.1.20"),
                                    row("AA:BB:CC:00:00:03", "192.168.1.30")], 3.0);
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].mac, "AA:BB:CC:00:00:03");

        // A roster loaded from disk is already a baseline: new devices report at once.
        mon.save_if_dirty();
        let mut again = LanMonitor::new(&dir);
        let joined = again.absorb(vec![row("AA:BB:CC:00:00:04", "192.168.1.40")], 4.0);
        assert_eq!(joined.len(), 1);
        assert_eq!(again.take_first_learned(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A WSL / Hyper-V VM on an internal switch (interface 42, no router) is
    /// not a device on your network; the real LAN (interface 7) is kept.
    #[test]
    fn only_neighbors_on_the_real_network_are_devices() {
        let row = |mac: &str, ip: &str, i: u32| NeighborRow { mac: mac.into(), ip: ip.into(), if_index: i };
        let rows = || vec![row("AA:BB:CC:00:00:01", "192.168.1.1", 7), row("00:15:5D:00:00:02", "172.20.0.2", 42)];
        let lan: std::collections::HashSet<u32> = [7].into_iter().collect();
        let kept = on_lan(rows(), Some(&lan));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].ip, "192.168.1.1");
        assert_eq!(on_lan(rows(), None).len(), 2, "adapters unknown: hide nothing");
    }

    #[test]
    fn new_device_diffing_and_persistence_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ts_lan_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("lan_devices.json");
        let _ = fs::remove_file(&path);

        let mut mon = LanMonitor::new(&dir);
        assert!(mon.is_empty());

        // Simulate a first sighting directly through the roster (no live NIC
        // needed for this test — the FFI path is exercised separately).
        let mac = "AA:BB:CC:00:11:22".to_string();
        let is_new = !mon.devices.contains_key(&mac);
        assert!(is_new);
        mon.devices.insert(mac.clone(), LanDevice {
            mac: mac.clone(), ip: "192.168.1.50".into(), vendor: "unknown".into(),
            first_seen: 100.0, last_seen: 100.0, label: String::new(),
            trusted: false, randomized: false,
        });
        mon.dirty = true;
        mon.save_if_dirty();
        assert!(!mon.dirty);
        assert!(path.is_file());

        // A fresh monitor loads what was just saved.
        let mon2 = LanMonitor::new(&dir);
        assert_eq!(mon2.len(), 1);
        assert_eq!(mon2.devices().first().unwrap().mac, mac);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn trust_and_label_are_no_ops_for_unknown_mac() {
        let dir = std::env::temp_dir().join(format!("ts_lan_test2_{}", std::process::id()));
        let mut mon = LanMonitor::new(&dir);
        mon.set_trusted("00:00:00:00:00:00", true);
        mon.set_label("00:00:00:00:00:00", "nope");
        assert!(mon.is_empty());
        assert!(!mon.dirty);
    }
}
