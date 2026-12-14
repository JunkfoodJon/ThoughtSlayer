//! Structured security-signal bus.
//!
//! Historically every detector pushed a *free-form string* straight to the alert
//! panel (`push_threat_alert`). That is fine for a human reading the log but
//! opaque to code: you cannot correlate related detections into a single
//! incident, or drive an automated response, off unstructured text.
//!
//! `SecuritySignal` is the typed event a detector emits *in addition* to its
//! human-readable alert. Each signal carries a MITRE ATT&CK technique id, a
//! severity, and the process / remote it concerns. The kill-chain correlation
//! engine and the response-playbook engine (both on the roadmap — see
//! `rust/ROADMAP.md`) consume this stream. This module is deliberately
//! dependency-free and side-effect-free so it stays trivially testable.

use std::collections::VecDeque;

/// The class of a security-relevant observation — one variant per detector
/// family. New variants are added as detectors land (DNS-exfil, IOC-hash,
/// new-LAN-device, …); it is `pub` so the library crate treats it as public API
/// and does not dead-code-lint variants only future consumers construct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalKind {
    IntelHit,          // destination in a threat-intel blocklist
    AsnDrop,           // destination AS on Spamhaus ASN-DROP
    Masquerade,        // an unsigned process using a must-be-signed system name
    SpawnChain,        // suspicious parent -> child (Office -> shell tool)
    HoneypotFlag,      // the honeypot scorer crossed its threshold
    Beaconing,         // regular periodic call-outs (C2 cadence)
    BaselineDeviation, // a trained process reached an out-of-profile port
    BehaviorAnomaly,   // UEBA composite anomaly (new ASN/country/off-hours)
    ScanDetected,      // local port scan / sweep
    LateralMovement,   // cross-host private-subnet sweep
    RuleViolation,     // behavioural rule-engine threshold
    PolicyViolation,   // per-process egress policy
    Tripwire,          // an inbound hit on a deception honeyport
    NewListenPort,     // a process opened a new listening port
    DnsExfil,          // DNS tunnelling / exfiltration pattern
    IocHashHit,        // process binary hash matched an IOC feed
    MinerSignature,    // cryptomining / stratum indicators
    NewLanDevice,      // an unrecognised device appeared on the LAN
    KernelBlock,       // WFP kernel callout blocked (or would block) a connect
    DirectIpEgress,    // public connection to an IP no process ever resolved via DNS
    BinarySwap,        // binary at a known path changed signer / lost its signature
    DgaBurst,          // one process: burst of NXDOMAINs for random-looking domains
    CanaryName,        // a process resolved a canary hostname planted by ThoughtSlayer
    ExfilInversion,    // upload-heavy flow from a normally download-heavy process
    IdentityShift,     // a program's name on code that isn't the usual program (impostor)
    FreshDownload,     // an unsigned program downloaded from the internet went online
    NetPathChange,     // hosts file / proxy / DNS servers / gateway hardware changed
    WebServiceAbuse,   // a non-owner program looked up a Telegram bot / webhook / paste / tunnel host
    BrowserDebug,      // a program connected to a browser's remote-debugging port (cookie theft)
    SideloadEgress,    // a signed program went online with an unsigned system-named DLL from its own folder
    RemoteControl,     // a remote-control tool is sending this computer's screen (tech-support scam)
    BrowserSecrets,    // a program other than the browser opened its saved passwords / cookies / key
    ClipboardSwap,     // a background program replaced a copied wallet address (clipper)
    CaptureUpload,     // a hidden, untouched program uses the mic/camera and uploads
    PersistNet,        // a program set itself to start with Windows and reached the internet
    RemovableRun,      // a program running from a USB stick went online
    ArchiveStaging,    // a program packed an archive in a staging place, then uploaded (bus only)
    GhostThread,       // a connection made by a thread that started outside every loaded program file
    PasteTrap,         // a browser put a command on the clipboard that fetches and runs code
    Muzzled,           // a Windows filter cuts security software off from the network
}

impl SignalKind {
    /// Every kind, in declaration order.
    pub const ALL: [SignalKind; 40] = [
        SignalKind::IntelHit, SignalKind::AsnDrop, SignalKind::Masquerade, SignalKind::SpawnChain,
        SignalKind::HoneypotFlag, SignalKind::Beaconing, SignalKind::BaselineDeviation,
        SignalKind::BehaviorAnomaly, SignalKind::ScanDetected, SignalKind::LateralMovement,
        SignalKind::RuleViolation, SignalKind::PolicyViolation, SignalKind::Tripwire,
        SignalKind::NewListenPort, SignalKind::DnsExfil, SignalKind::IocHashHit,
        SignalKind::MinerSignature, SignalKind::NewLanDevice, SignalKind::KernelBlock,
        SignalKind::DirectIpEgress, SignalKind::BinarySwap, SignalKind::DgaBurst,
        SignalKind::CanaryName, SignalKind::ExfilInversion, SignalKind::IdentityShift,
        SignalKind::FreshDownload, SignalKind::NetPathChange, SignalKind::WebServiceAbuse,
        SignalKind::BrowserDebug, SignalKind::SideloadEgress, SignalKind::RemoteControl,
        SignalKind::BrowserSecrets, SignalKind::ClipboardSwap, SignalKind::CaptureUpload,
        SignalKind::PersistNet, SignalKind::RemovableRun, SignalKind::ArchiveStaging,
        SignalKind::GhostThread, SignalKind::PasteTrap, SignalKind::Muzzled,
    ];

    /// The MITRE ATT&CK technique id this signal maps to (best single match).
    /// Returned as a `&'static str` so the mapping costs nothing at runtime.
    pub fn attack_technique(self) -> &'static str {
        match self {
            SignalKind::SpawnChain        => "T1059", // Command & Scripting Interpreter
            SignalKind::Masquerade        => "T1036", // Masquerading
            SignalKind::IntelHit
            | SignalKind::AsnDrop
            | SignalKind::Beaconing
            | SignalKind::HoneypotFlag
            | SignalKind::BehaviorAnomaly
            | SignalKind::RuleViolation
            | SignalKind::PolicyViolation
            | SignalKind::KernelBlock
            | SignalKind::DirectIpEgress  => "T1071", // Application Layer Protocol (C2)
            SignalKind::BaselineDeviation
            | SignalKind::NewListenPort   => "T1571", // Non-Standard Port
            SignalKind::DnsExfil          => "T1048", // Exfiltration Over Alternative Protocol
            SignalKind::LateralMovement   => "T1021", // Remote Services
            SignalKind::ScanDetected
            | SignalKind::Tripwire
            | SignalKind::NewLanDevice    => "T1046", // Network Service Discovery
            SignalKind::MinerSignature    => "T1496", // Resource Hijacking
            SignalKind::IocHashHit        => "T1588", // Obtain Capabilities (known-bad tooling)
            SignalKind::BinarySwap        => "T1554", // Compromise Host Software Binary
            SignalKind::DgaBurst          => "T1568.002", // Dynamic Resolution: DGA
            SignalKind::CanaryName        => "T1552", // Unsecured Credentials (planted decoy)
            SignalKind::ExfilInversion    => "T1041", // Exfiltration Over C2 Channel
            SignalKind::IdentityShift     => "T1036.005", // Masquerading: Match Legitimate Name or Location
            SignalKind::FreshDownload     => "T1204.002", // User Execution: Malicious File
            SignalKind::NetPathChange     => "T1557",     // Adversary-in-the-Middle
            SignalKind::WebServiceAbuse   => "T1567",     // Exfiltration Over Web Service
            SignalKind::BrowserDebug      => "T1539",     // Steal Web Session Cookie
            SignalKind::SideloadEgress    => "T1574.002", // Hijack Execution Flow: DLL Side-Loading
            SignalKind::RemoteControl     => "T1219",     // Remote Access Software
            SignalKind::BrowserSecrets    => "T1555.003", // Credentials from Web Browsers
            SignalKind::ClipboardSwap     => "T1115",     // Clipboard Data
            SignalKind::CaptureUpload     => "T1123",     // Audio Capture (camera: T1125, in the detail)
            SignalKind::PersistNet        => "T1547.001", // Run keys (services T1543.003 / tasks T1053.005 in the detail)
            SignalKind::RemovableRun      => "T1091",     // Replication Through Removable Media
            SignalKind::ArchiveStaging    => "T1560.001", // Archive Collected Data: Archive via Utility
            SignalKind::GhostThread       => "T1055",     // Process Injection
            SignalKind::PasteTrap         => "T1204.004", // User Execution: Malicious Copy and Paste
            SignalKind::Muzzled           => "T1562.004", // Impair Defenses: Disable or Modify System Firewall
        }
    }

    /// Short stable tag for display / logs.
    pub fn tag(self) -> &'static str {
        match self {
            SignalKind::IntelHit          => "INTEL",
            SignalKind::AsnDrop           => "ASN-DROP",
            SignalKind::Masquerade        => "MASQUERADE",
            SignalKind::SpawnChain        => "SPAWN-CHAIN",
            SignalKind::HoneypotFlag      => "HONEYPOT",
            SignalKind::Beaconing         => "BEACON",
            SignalKind::BaselineDeviation => "BASELINE",
            SignalKind::BehaviorAnomaly   => "ANOMALY",
            SignalKind::ScanDetected      => "SCAN",
            SignalKind::LateralMovement   => "LATERAL",
            SignalKind::RuleViolation     => "RULE",
            SignalKind::PolicyViolation   => "POLICY",
            SignalKind::Tripwire          => "TRIPWIRE",
            SignalKind::NewListenPort     => "LISTEN",
            SignalKind::DnsExfil          => "DNS-EXFIL",
            SignalKind::IocHashHit        => "IOC-HASH",
            SignalKind::MinerSignature    => "MINER",
            SignalKind::NewLanDevice      => "LAN-DEVICE",
            SignalKind::KernelBlock       => "KERNEL",
            SignalKind::DirectIpEgress    => "DIRECT-IP",
            SignalKind::BinarySwap        => "BINARY-SWAP",
            SignalKind::DgaBurst          => "DGA",
            SignalKind::CanaryName        => "CANARY",
            SignalKind::ExfilInversion    => "EXFIL",
            SignalKind::IdentityShift     => "IMPOSTOR",
            SignalKind::FreshDownload     => "DOWNLOADED",
            SignalKind::NetPathChange     => "ROADS-OUT",
            SignalKind::WebServiceAbuse   => "WEB-SERVICE",
            SignalKind::BrowserDebug      => "BROWSER-DEBUG",
            SignalKind::SideloadEgress    => "SIDELOAD",
            SignalKind::RemoteControl     => "REMOTE-CONTROL",
            SignalKind::BrowserSecrets    => "BROWSER-SECRETS",
            SignalKind::ClipboardSwap     => "CLIPPER",
            SignalKind::CaptureUpload     => "LISTENING",
            SignalKind::PersistNet        => "PERSIST+NET",
            SignalKind::RemovableRun      => "USB-RUN",
            SignalKind::ArchiveStaging    => "STAGING",
            SignalKind::GhostThread       => "GHOST-THREAD",
            SignalKind::PasteTrap         => "PASTE-TRAP",
            SignalKind::Muzzled           => "MUZZLED",
        }
    }
}

/// One structured security observation.
#[derive(Debug, Clone)]
pub struct SecuritySignal {
    pub ts:       f64,            // unix seconds
    pub pid:      u32,
    pub process:  String,
    pub remote:   Option<String>, // remote IP / peer, if applicable
    pub kind:     SignalKind,
    pub severity: u8,             // 0..=100 (clamped on construction)
    pub detail:   String,         // human-readable, mirrors the alert text
}

impl SecuritySignal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ts: f64,
        pid: u32,
        process: impl Into<String>,
        remote: Option<String>,
        kind: SignalKind,
        severity: u8,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            ts,
            pid,
            process: process.into(),
            remote,
            kind,
            severity: severity.min(100),
            detail: detail.into(),
        }
    }

    /// The ATT&CK technique for this signal's kind (convenience).
    pub fn technique(&self) -> &'static str {
        self.kind.attack_technique()
    }
}

/// A bounded ring buffer of recent signals. The correlation and response engines
/// read from this; the UI can render it as a raw feed. Oldest entries drop once
/// `cap` is exceeded so memory stays bounded on a long-running session.
pub struct SignalLog {
    entries: VecDeque<SecuritySignal>,
    cap:     usize,
    total:   u64, // lifetime count — never resets, for stats
}

impl SignalLog {
    pub fn new(cap: usize) -> Self {
        Self { entries: VecDeque::new(), cap: cap.max(1), total: 0 }
    }

    /// Record a signal, evicting the oldest if at capacity.
    pub fn push(&mut self, sig: SecuritySignal) {
        self.total = self.total.saturating_add(1);
        self.entries.push_back(sig);
        while self.entries.len() > self.cap {
            self.entries.pop_front();
        }
    }

    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    /// Lifetime count of signals ever pushed (not the current buffer length).
    pub fn total(&self) -> u64 { self.total }

    /// Iterate the buffered signals, oldest -> newest.
    pub fn iter(&self) -> impl Iterator<Item = &SecuritySignal> {
        self.entries.iter()
    }

    /// The most-recent `n` signals, newest first.
    pub fn recent(&self, n: usize) -> Vec<&SecuritySignal> {
        self.entries.iter().rev().take(n).collect()
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_clamped_to_100() {
        let s = SecuritySignal::new(1.0, 42, "x.exe", None, SignalKind::Tripwire, 250, "hit");
        assert_eq!(s.severity, 100);
        let s2 = SecuritySignal::new(1.0, 42, "x.exe", None, SignalKind::Tripwire, 30, "hit");
        assert_eq!(s2.severity, 30);
    }

    #[test]
    fn technique_map_is_stable_and_nonempty() {
        // Every kind must map to a non-empty ATT&CK id, and a few known anchors hold.
        let kinds = [
            SignalKind::IntelHit, SignalKind::AsnDrop, SignalKind::Masquerade,
            SignalKind::SpawnChain, SignalKind::HoneypotFlag, SignalKind::Beaconing,
            SignalKind::BaselineDeviation, SignalKind::BehaviorAnomaly,
            SignalKind::ScanDetected, SignalKind::LateralMovement,
            SignalKind::RuleViolation, SignalKind::PolicyViolation, SignalKind::Tripwire,
            SignalKind::NewListenPort, SignalKind::DnsExfil, SignalKind::IocHashHit,
            SignalKind::MinerSignature, SignalKind::NewLanDevice, SignalKind::KernelBlock,
            SignalKind::DirectIpEgress, SignalKind::BinarySwap, SignalKind::DgaBurst,
            SignalKind::CanaryName, SignalKind::ExfilInversion,
            SignalKind::IdentityShift, SignalKind::FreshDownload, SignalKind::NetPathChange,
            SignalKind::WebServiceAbuse, SignalKind::BrowserDebug, SignalKind::SideloadEgress,
            SignalKind::RemoteControl, SignalKind::BrowserSecrets, SignalKind::ClipboardSwap,
            SignalKind::CaptureUpload, SignalKind::PersistNet, SignalKind::RemovableRun,
            SignalKind::ArchiveStaging, SignalKind::GhostThread, SignalKind::PasteTrap, SignalKind::Muzzled,
        ];
        assert_eq!(kinds.len(), SignalKind::ALL.len());
        for k in kinds {
            assert!(k.attack_technique().starts_with('T'), "{:?} has no technique", k);
            assert!(!k.tag().is_empty());
        }
        assert_eq!(SignalKind::SpawnChain.attack_technique(), "T1059");
        assert_eq!(SignalKind::BaselineDeviation.attack_technique(), "T1571");
        assert_eq!(SignalKind::Tripwire.attack_technique(), "T1046");
        assert_eq!(SecuritySignal::new(0.0, 0, "p", None, SignalKind::AsnDrop, 90, "d").technique(), "T1071");
        assert_eq!(SignalKind::DgaBurst.attack_technique(), "T1568.002");
        assert_eq!(SignalKind::BinarySwap.attack_technique(), "T1554");
        assert_eq!(SignalKind::RemoteControl.attack_technique(), "T1219");
        assert_eq!(SignalKind::RemoteControl.tag(), crate::core::remote_control::TAG);
        assert_eq!(SignalKind::BrowserSecrets.tag(), crate::core::secrets_watch::TAG);
        assert_eq!(SignalKind::PersistNet.tag(), crate::core::persistence::TAG);
        assert_eq!(SignalKind::RemovableRun.tag(), crate::core::removable::TAG);
        assert_eq!(SignalKind::ArchiveStaging.tag(), crate::core::staging::TAG);
        // Playbooks match on tag strings, so they must stay unique.
        let mut tags: Vec<&str> = kinds.iter().map(|k| k.tag()).collect();
        tags.sort_unstable();
        let n = tags.len();
        tags.dedup();
        assert_eq!(tags.len(), n, "duplicate tag");
    }

    #[test]
    fn ring_buffer_evicts_oldest_but_counts_all() {
        let mut log = SignalLog::new(3);
        for i in 0..5u32 {
            log.push(SecuritySignal::new(i as f64, i, "p", None, SignalKind::ScanDetected, 10, format!("#{i}")));
        }
        assert_eq!(log.len(), 3, "buffer capped at 3");
        assert_eq!(log.total(), 5, "lifetime total counts every push");
        // Oldest two evicted -> buffer holds #2,#3,#4 (oldest->newest).
        let details: Vec<&str> = log.iter().map(|s| s.detail.as_str()).collect();
        assert_eq!(details, vec!["#2", "#3", "#4"]);
        // recent() is newest-first.
        let recent: Vec<&str> = log.recent(2).iter().map(|s| s.detail.as_str()).collect();
        assert_eq!(recent, vec!["#4", "#3"]);
    }

    #[test]
    fn zero_cap_is_promoted_to_one() {
        let mut log = SignalLog::new(0);
        log.push(SecuritySignal::new(0.0, 1, "p", None, SignalKind::Tripwire, 90, "x"));
        assert_eq!(log.len(), 1);
    }
}

/// Detection kinds that need a sensor that can be off.
const NEEDS_LOOKUPS: usize = 5; // DirectIpEgress, DgaBurst, CanaryName, DnsExfil, WebServiceAbuse (ETW DNS-Client)
const NEEDS_BYTES: usize = 1;   // ExfilInversion (ETW Kernel-Network; Administrator only)
const NEEDS_THREADS: usize = 1; // GhostThread (ETW Winsock-AFD)
const NEEDS_FILES: usize = 1; // BrowserSecrets
const NEEDS_KERNEL: usize = 1; // KernelBlock
/// Every kind of detection ThoughtSlayer has (the variants of `SignalKind`).
pub const DETECTOR_KINDS: usize = 38;

/// How many detectors run with these sensors on (the empty-filter line).
pub fn detectors_running(lookups: bool, bytes: bool, threads: bool, files: bool, kernel: bool) -> usize {
    DETECTOR_KINDS - if lookups { 0 } else { NEEDS_LOOKUPS } - if bytes { 0 } else { NEEDS_BYTES }
        - if threads { 0 } else { NEEDS_THREADS }
        - if files { 0 } else { NEEDS_FILES } - if kernel { 0 } else { NEEDS_KERNEL }
}
