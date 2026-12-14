//! Shared data models for ThoughtSlayer.

use std::fmt;
use serde::{Deserialize, Serialize};

// ── Classification ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Classification {
    Friend,
    Foe,
    Unknown,
}

impl fmt::Display for Classification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Friend  => write!(f, "FRIEND"),
            Self::Foe     => write!(f, "FOE"),
            Self::Unknown => write!(f, "UNKNWN"),
        }
    }
}

// ── ConnectionKey ──────────────────────────────────────────────────

/// Unique identifier for a network connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct ConnectionKey {
    pub protocol:    String,
    pub local_addr:  String,
    pub local_port:  u16,
    pub remote_addr: String,
    pub remote_port: u16,
    /// UDP only: the process that holds the endpoint. Several programs can
    /// hold one UDP port (5353, 1900), and each gets its own row. 0 for TCP,
    /// where the two ends already name one connection.
    #[serde(default)]
    pub owner:       u32,
}

impl ConnectionKey {
    /// The `owner` a key of `protocol` carries for process `pid`.
    pub fn owner_for(protocol: &str, pid: u32) -> u32 {
        if protocol == "UDP" { pid } else { 0 }
    }
}

// ── GeoInfo ────────────────────────────────────────────────────────

/// Geographic information for an IP address.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoInfo {
    pub country_code: String,
    pub country_name: String,
    pub city:         String,
    pub latitude:     f64,
    pub longitude:    f64,
    pub asn:          String,
    /// GeoIP's own accuracy radius around the point, in km (0 = not given).
    #[serde(default)]
    pub accuracy_km:  u16,
}

impl GeoInfo {
    pub fn display(&self) -> String {
        let mut parts = Vec::new();
        if !self.country_code.is_empty() {
            parts.push(self.country_code.clone());
        }
        if !self.city.is_empty() {
            parts.push(self.city.clone());
        }
        if parts.is_empty() {
            "\u{2014}".to_string()
        } else {
            parts.join(", ")
        }
    }
}

// ── ConnectionRecord ───────────────────────────────────────────────

/// Fully enriched connection record for display.
#[derive(Debug, Clone)]
pub struct ConnectionRecord {
    pub key:                 ConnectionKey,
    pub pid:                 u32,
    pub state:               String,
    pub classification:      Classification,
    pub process_name:        String,
    pub process_path:        String,
    pub parent_process_name: String,
    pub geo:                 GeoInfo,
    pub first_seen:          f64,
    pub last_seen:           f64,
    pub blocked:             bool,
    pub honeypot_suspect:    bool,
    /// Set if classified Foe by threat-intel blocklist.
    pub intel_hit:           bool,
    /// Set if classified Foe by per-process policy rule.
    pub policy_violation:    bool,
    /// Authenticode signature status — false if unsigned or unverifiable.
    pub signed:              bool,
    /// Signature verification is still running on the background worker
    /// (first sight of this binary); `signed`/`signer` are provisional.
    pub sig_pending:         bool,
    /// Certificate subject (empty when unsigned).
    pub signer:              String,
    /// Full ancestor chain: [parent, grandparent, ...], shallowest first.
    pub spawn_chain:         Vec<String>,
    /// Cumulative bytes sent/received, accumulated from ETW Kernel-Network
    /// flow events (core/etw.rs) — 0 if ETW is unavailable on this host.
    pub tx_bytes:            u64,
    pub rx_bytes:            u64,
    /// Accepted by a local listener (the remote peer dialled in) — see
    /// `SnifferConnection::inbound`.
    pub inbound:             bool,
    /// Why the verdict is what it is (the classifier's reason; "" = none).
    pub verdict_reason:      String,
    /// What the program's learned habits said about this destination *when
    /// the connection opened* (before the profile adopted it).
    pub habit:               crate::core::evidence::Habit,
    /// The evidence ledger: every known fact, weighed (INTELLIGENCE_BATCH2 C1/C2).
    pub evidence:            crate::core::evidence::Evidence,
    /// Were you using this program when it connected? (C6)
    pub intent:              crate::core::intent::Intent,
}

// ── Listener ────────────────────────────────────────────────────────────

/// A TCP port a program is waiting on for others to connect (LISTEN). The
/// sniffer reports these as a set, never as connection rows.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Listener {
    pub local_addr: String,
    pub local_port: u16,
    pub pid:        u32,
}

// ── SnifferConnection ──────────────────────────────────────────────

/// Lightweight per-connection snapshot used inside the sniffer thread.
#[derive(Debug, Clone)]
pub struct SnifferConnection {
    pub key:        ConnectionKey,
    pub pid:        u32,
    pub state:      String,
    pub first_seen: f64,
    pub last_seen:  f64,
    /// Accepted by a local listener (the remote peer dialled in). Always false
    /// for UDP endpoints.
    pub inbound:    bool,
}

// ── ClassifyResult ─────────────────────────────────────────────────

/// Extended classification result with optional reason.
#[derive(Debug, Clone)]
pub struct ClassifyResult {
    pub classification: Classification,
    pub reason:         String,
    pub policy_action:  String,
    pub honeypot_score: i32,
    /// True when the Foe verdict came from a threat-intel blocklist (including TOR exit).
    pub is_intel_hit:   bool,
}

impl Default for ClassifyResult {
    fn default() -> Self {
        Self {
            classification: Classification::Unknown,
            reason:         String::new(),
            policy_action:  String::new(),
            honeypot_score: 0,
            is_intel_hit:   false,
        }
    }
}

impl ClassifyResult {
    pub fn new(cls: Classification) -> Self {
        Self { classification: cls, ..Default::default() }
    }

    pub fn with_reason(cls: Classification, reason: impl Into<String>) -> Self {
        Self {
            classification: cls,
            reason: reason.into(),
            ..Default::default()
        }
    }
}
