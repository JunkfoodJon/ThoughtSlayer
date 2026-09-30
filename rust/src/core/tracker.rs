//! Connection classification engine — Friend, Foe, or Unknown.
//!
//! Priority chain (highest to lowest):
//!   1. Manual override (user mark)
//!   2. Loopback / reserved addresses    → Friend
//!   3. Private / LAN addresses          → Friend
//!   3.5 LOLBin making non-Microsoft connection → Foe
//!   3.6 DoH bypass: non-browser → public DoH resolver on port 443 → Foe
//!   4. User-defined foe IPs/CIDRs       → Foe
//!   5. Threat intel blocklist match      → Foe (with reason + category)
//!      5a. TOR exit: non-browser process → escalated reason
//!   5.5 Honeypot detection (score-based) → Foe (with reason)
//!   6. Per-process policy violation      → Foe (with reason)
//!   7. User-defined friend IPs/CIDRs    → Friend
//!   8. User-defined friend processes     → Friend, tagged `FRIEND_PROCESS_REASON`
//!      (the app keeps it only while the program's identity checks out)
//!   9. Everything else                   → Unknown

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::core::models::{Classification, ClassifyResult};
use crate::core::threat_intel::ThreatIntel;
use crate::core::process_policy::ProcessPolicyEngine;
use crate::core::honeypot::HoneypotDetector;
use crate::utils::net::{is_local_ip, ip_in_cidr, normalize_ip};

fn unix_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

/// `ClassifyResult::reason` prefix for a FRIEND mark contradicted by a threat list.
pub const CONTESTED_PREFIX: &str = "contested: ";

/// `ClassifyResult::reason` for FRIEND granted by the trusted-programs list.
pub const FRIEND_PROCESS_REASON: &str = "friend-process";

// ── LOLBin list ────────────────────────────────────────────────────

/// Windows binaries that should NEVER make outbound connections to non-Microsoft
/// IPs under normal operating conditions.  Any such connection is strong evidence
/// of malware abuse (certutil file download, mshta C2, regsvr32 squiblydoo, etc.)
const LOL_BINS: &[&str] = &[
    "certutil.exe",   "mshta.exe",     "regsvr32.exe",
    "wscript.exe",    "cscript.exe",   "msiexec.exe",
    "rundll32.exe",   "bitsadmin.exe", "installutil.exe",
    "cmstp.exe",      "ieexec.exe",    "msdeploy.exe",
    "esentutl.exe",   "extrac32.exe",  "odbcconf.exe",
    "pcalua.exe",     "syncappvpublishingserver.exe",
];

/// Microsoft network ranges (a curated subset of Microsoft's published ranges,
/// not exhaustive). They mix Microsoft's own services with **Azure**, where
/// anyone can rent a server or a storage account — so an address in here says
/// "Microsoft's cloud", never "a Microsoft service". A LOLBin reaching one is
/// judged by the name it looked up (`lolbin_destination`), not by the range.
/// A LOLBin reached Microsoft's cloud and no name is known yet: the app
/// decides a few seconds later, once the lookup has arrived (or hasn't).
pub const LOLBIN_PENDING_PREFIX: &str = "lolbin-pending:";

/// Where a LOLBin's connection went, judged by the host name behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LolbinDest {
    /// Microsoft's own services, or a certificate authority's revocation
    /// check (certutil's everyday job).
    Explained(&'static str),
    /// A service where anyone can host files or servers — the reason an
    /// address range can't vouch for a LOLBin.
    CustomerHosted(&'static str),
    /// Some other site, or no name known.
    Other,
}

/// Services on Microsoft's (and GitHub's) network where *customers* put
/// content: checked before the first-party list, since several sit under
/// Microsoft-owned names.
const CUSTOMER_HOSTED: &[(&str, &str)] = &[
    ("blob.core.windows.net", "Azure Blob storage"),
    ("web.core.windows.net", "an Azure static website"),
    ("core.windows.net", "Azure storage"),
    ("servicebus.windows.net", "Azure Service Bus"),
    ("azurewebsites.net", "Azure App Service"),
    ("azurestaticapps.net", "Azure Static Web Apps"),
    ("cloudapp.net", "Azure cloud services"),
    ("cloudapp.azure.com", "an Azure virtual machine"),
    ("azureedge.net", "Azure CDN"),
    ("azurefd.net", "Azure Front Door"),
    ("trafficmanager.net", "Azure Traffic Manager"),
    ("azure-api.net", "Azure API Management"),
    ("sharepoint.com", "SharePoint / OneDrive"),
    ("onedrive.live.com", "OneDrive"),
    ("storage.live.com", "OneDrive"),
    ("docs.live.net", "OneDrive"),
    ("1drv.ms", "a OneDrive share link"),
    ("1drv.com", "OneDrive"),
    ("githubusercontent.com", "GitHub user content"),
    ("github.com", "GitHub"),
];

/// Microsoft's own services and certificate authorities' revocation /
/// certificate hosts.
const FIRST_PARTY: &[(&str, &str)] = &[
    ("windowsupdate.com", "Windows Update"),
    ("microsoft.com", "a Microsoft service"),
    ("windows.com", "a Microsoft service"),
    ("msftconnecttest.com", "Windows' connectivity check"),
    ("msftncsi.com", "Windows' connectivity check"),
    ("msedge.net", "Microsoft's CDN"),
    ("office.com", "Microsoft 365"),
    ("office.net", "Microsoft 365"),
    ("microsoftonline.com", "Microsoft sign-in"),
    ("login.windows.net", "Microsoft sign-in"),
    ("live.com", "a Microsoft account service"),
    ("bing.com", "Bing"),
    ("msn.com", "MSN"),
    ("xboxlive.com", "Xbox Live"),
    ("msocsp.com", "a certificate revocation check"),
    ("digicert.com", "a certificate revocation check"),
    ("verisign.com", "a certificate revocation check"),
    ("symcd.com", "a certificate revocation check"),
    ("symcb.com", "a certificate revocation check"),
    ("sectigo.com", "a certificate revocation check"),
    ("usertrust.com", "a certificate revocation check"),
    ("comodoca.com", "a certificate revocation check"),
    ("globalsign.com", "a certificate revocation check"),
    ("globalsign.net", "a certificate revocation check"),
    ("entrust.net", "a certificate revocation check"),
    ("godaddy.com", "a certificate revocation check"),
    ("identrust.com", "a certificate revocation check"),
    ("lencr.org", "a certificate revocation check"),
    ("pki.goog", "a certificate revocation check"),
    ("amazontrust.com", "a certificate revocation check"),
    ("quovadisglobal.com", "a certificate revocation check"),
];

fn under(host: &str, suffix: &str) -> bool {
    host == suffix || (host.len() > suffix.len() && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

/// Judge a LOLBin's destination by the name it looked up (lower-cased, a
/// trailing dot ignored). Customer-hosted services win over first-party
/// names they sit under.
pub fn lolbin_destination(host: Option<&str>) -> LolbinDest {
    let Some(h) = host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|h| !h.is_empty()) else {
        return LolbinDest::Other;
    };
    if let Some((_, what)) = CUSTOMER_HOSTED.iter().find(|(s, _)| under(&h, s)) { return LolbinDest::CustomerHosted(what); }
    if let Some((_, what)) = FIRST_PARTY.iter().find(|(s, _)| under(&h, s)) { return LolbinDest::Explained(what); }
    LolbinDest::Other
}

const MICROSOFT_CIDRS: &[&str] = &[
    // Azure global
    "13.64.0.0/11",  "13.104.0.0/14",  "13.107.0.0/16",
    "20.0.0.0/11",   "20.33.0.0/16",   "20.36.0.0/14",
    "20.40.0.0/13",  "20.48.0.0/12",   "20.64.0.0/10",
    "20.128.0.0/16", "20.184.0.0/13",  "20.192.0.0/10",
    "23.96.0.0/13",
    // Office 365 / Exchange Online
    "40.64.0.0/10",  "40.112.0.0/13",
    "52.96.0.0/12",  "52.112.0.0/14",
    // Azure Europe
    "51.4.0.0/15",   "51.140.0.0/14",
    // Azure Frontdoor / CDN
    "104.40.0.0/13", "104.146.0.0/15",
    // Microsoft traditional ranges
    "131.107.0.0/16","157.55.0.0/15",  "157.56.0.0/14",
    "168.61.0.0/16", "168.62.0.0/15",
    // Windows Update Akamai edge
    "204.79.197.0/24",
];

// ── DNS-over-HTTPS resolver IPs ────────────────────────────────────

/// Public DoH resolver addresses.  A non-browser process connecting to one of
/// these on port 443 is doing its own encrypted DNS to hide domain lookups
/// from the OS resolver and any monitoring tools.  This is the canonical
/// indicator of C2 beaconing / data-exfil tradecraft.
const DOH_RESOLVERS: &[&str] = &[
    "1.1.1.1",           "1.0.0.1",          // Cloudflare
    "8.8.8.8",           "8.8.4.4",           // Google
    "9.9.9.9",           "149.112.112.112",   // Quad9
    "208.67.222.222",    "208.67.220.220",    // OpenDNS
    "94.140.14.14",      "94.140.15.15",      // AdGuard
    "185.228.168.9",     "185.228.169.9",     // CleanBrowsing
    "76.76.19.19",       "76.223.122.150",    // Alternate DNS
];

// ── Browser process names (for TOR exit special handling) ──────────

const BROWSER_PROCS: &[&str] = &[
    "chrome.exe",   "firefox.exe",    "msedge.exe",   "opera.exe",
    "brave.exe",    "vivaldi.exe",    "waterfox.exe", "iexplore.exe",
    "torbrowser.exe", "firefox-esr",  "chromium.exe",
];

// ── Persistence format ─────────────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
struct FriendsData {
    #[serde(default)]
    friend_ips:       Vec<String>,
    #[serde(default)]
    friend_cidrs:     Vec<String>,
    #[serde(default)]
    friend_processes: Vec<String>,
    #[serde(default)]
    foe_ips:          Vec<String>,
    #[serde(default)]
    foe_cidrs:        Vec<String>,
    /// When each manual mark was made (UNIX seconds) — CONTESTED (C7) says
    /// "you trusted this on <date>".
    #[serde(default)]
    marked_at:        HashMap<String, f64>,
    /// ip → the threat-list generation at which you chose to keep trusting it
    /// despite a hit; the conflict comes back when the lists change.
    #[serde(default)]
    contest_ack:      HashMap<String, u64>,
}

// ── Tracker ────────────────────────────────────────────────────────

pub struct ConnectionTracker {
    data_path:        PathBuf,
    friend_ips:       HashSet<String>,
    friend_cidrs:     Vec<String>,
    friend_processes: HashSet<String>,
    foe_ips:          HashSet<String>,
    foe_cidrs:        Vec<String>,
    manual:           HashMap<String, Classification>,
    marked_at:        HashMap<String, f64>,
    contest_ack:      HashMap<String, u64>,
    /// Pre-parsed Microsoft IP networks (used for LOLBin whitelist checks).
    ms_nets:          Vec<IpNet>,

    // Optional pluggable engines (same pattern as Python version).
    pub threat_intel:    Option<Box<ThreatIntel>>,
    pub process_policy:  Option<Box<ProcessPolicyEngine>>,
    pub honeypot:        Option<Box<HoneypotDetector>>,
}

impl ConnectionTracker {
    pub fn new(data_dir: &Path) -> Self {
        let data_path = data_dir.join("friends.json");
        let ms_nets: Vec<IpNet> = MICROSOFT_CIDRS.iter()
            .filter_map(|c| c.parse().ok())
            .collect();
        let mut tracker = Self {
            data_path,
            friend_ips:       HashSet::new(),
            friend_cidrs:     Vec::new(),
            friend_processes: HashSet::new(),
            foe_ips:          HashSet::new(),
            foe_cidrs:        Vec::new(),
            manual:           HashMap::new(),
            marked_at:        HashMap::new(),
            contest_ack:      HashMap::new(),
            ms_nets,
            threat_intel:     None,
            process_policy:   None,
            honeypot:         None,
        };
        tracker.load();
        tracker
    }

    /// True if the IP is within any Microsoft IP range (used to whitelist LOLBin
    /// connections to Windows Update, Office CDN, etc.)
    fn is_microsoft_ip(&self, ip_str: &str) -> bool {
        let addr: std::net::IpAddr = match ip_str.parse() {
            Ok(a) => a,
            Err(_) => return false,
        };
        self.ms_nets.iter().any(|net| net.contains(&addr))
    }

    // ── Classification ─────────────────────────────────────────────

    /// Convenience wrapper returning only the verdict. The app uses
    /// `classify_ext` (which also carries reason/policy/honeypot data); this
    /// short form is kept as public API for callers that only need the class.
    #[allow(dead_code)]
    pub fn classify(&self, remote_ip: &str, process_name: &str, remote_port: u16) -> Classification {
        self.classify_ext(remote_ip, process_name, remote_port).classification
    }

    pub fn classify_ext(&self, remote_ip: &str, process_name: &str, remote_port: u16) -> ClassifyResult {
        self.classify_ext_host(remote_ip, process_name, remote_port, None)
    }

    /// `classify_ext`, knowing the host name that resolved to `remote_ip`
    /// (DNS provenance) — used by the LOLBin rule to tell Microsoft's own
    /// services from customer content hosted on Microsoft's cloud.
    pub fn classify_ext_host(&self, remote_ip: &str, process_name: &str, remote_port: u16,
                             host: Option<&str>) -> ClassifyResult {
        // Normalize once so all HashSet / Vec lookups use the canonical form.
        // IPv6-mapped v4 addresses (::ffff:x.x.x.x) become plain v4, etc.
        let remote_ip_norm = normalize_ip(remote_ip);
        let remote_ip = remote_ip_norm.as_str();

        // 1. Manual override
        if let Some(cls) = self.manual.get(remote_ip) {
            return ClassifyResult::new(*cls);
        }

        // 2-3. Auto-friend: local / private
        if is_local_ip(remote_ip) {
            return ClassifyResult::new(Classification::Friend);
        }

        // 3.5 LOLBin check — judged by the SERVICE reached, not the address
        // range: Microsoft's ranges include Azure, where anyone can host a
        // payload (a storage account, a VM, a SharePoint share).
        let pname_lower = process_name.to_lowercase();
        let mut lolbin_pending = false;
        if LOL_BINS.contains(&pname_lower.as_str()) {
            match lolbin_destination(host) {
                LolbinDest::Explained(_) => {}
                LolbinDest::CustomerHosted(what) => {
                    return ClassifyResult::with_reason(Classification::Foe, format!(
                        "lolbin: {} fetched from {} \u{2014} {}, where anyone can host files",
                        process_name, host.unwrap_or_default(), what));
                }
                LolbinDest::Other if !self.is_microsoft_ip(remote_ip) => {
                    return ClassifyResult::with_reason(Classification::Foe, match host.filter(|h| !h.is_empty()) {
                        Some(h) => format!("lolbin: {} outbound to non-Microsoft IP ({})", process_name, h),
                        None => format!("lolbin: {} outbound to non-Microsoft IP", process_name),
                    });
                }
                LolbinDest::Other => match host.filter(|h| !h.is_empty()) {
                    Some(h) => return ClassifyResult::with_reason(Classification::Foe, format!(
                        "lolbin: {} fetched from {} \u{2014} hosted on Microsoft's cloud, not a Microsoft service",
                        process_name, h)),
                    // No name yet: decided once the lookup has arrived.
                    None => lolbin_pending = true,
                },
            }
        }

        // 3.6 DoH bypass — non-browser process connecting to a public DoH
        // resolver on port 443.  Encrypted DNS hides C2 domain lookups from
        // the system resolver and host-based monitoring.  Browsers are excluded
        // because the user may have configured DoH intentionally in browser settings.
        if remote_port == 443 && DOH_RESOLVERS.contains(&remote_ip) {
            let is_browser = BROWSER_PROCS.contains(&pname_lower.as_str());
            if !is_browser {
                return ClassifyResult::with_reason(
                    Classification::Foe,
                    format!("doh-bypass: {} direct DNS-over-HTTPS resolver contact", process_name),
                );
            }
        }

        // 4. Explicit foe
        if self.foe_ips.contains(remote_ip) {
            return ClassifyResult::with_reason(Classification::Foe, "user foe list");
        }
        if self.foe_cidrs.iter().any(|c| ip_in_cidr(remote_ip, c)) {
            return ClassifyResult::with_reason(Classification::Foe, "user foe CIDR");
        }

        // 5. Threat intel blocklists (with category tagging + TOR special treatment)
        if let Some(ref ti) = self.threat_intel {
            if ti.is_threat(remote_ip) {
                let source   = ti.match_source(remote_ip)
                    .unwrap_or_else(|| "blocklist".to_string());
                let category = ti.match_category(remote_ip);
                // Browser leniency only when the IP is on Tor-exit lists alone.
                let is_tor   = ti.is_only_tor_exit(remote_ip);

                let reason = if is_tor {
                    let is_browser = BROWSER_PROCS.contains(&pname_lower.as_str());
                    if is_browser {
                        // Browser connecting to Tor exit: note it but keep as Unknown
                        // — user may be browsing through Tor intentionally.
                        return ClassifyResult {
                            classification: Classification::Unknown,
                            reason: format!("tor-exit: browser ({}) — monitor only", process_name),
                            policy_action: String::new(),
                            honeypot_score: 0,
                            is_intel_hit: true,
                        };
                    }
                    format!("tor-exit: non-browser process {}", process_name)
                } else if let Some(cat) = category {
                    format!("{}: {}", cat.replace('-', " "), source)
                } else {
                    format!("blocklist: {}", source)
                };

                return ClassifyResult {
                    classification: Classification::Foe,
                    reason,
                    policy_action: "alert".to_string(),
                    honeypot_score: 0,
                    is_intel_hit: true,
                };
            }
        }

        // 5.5. Honeypot detection
        if let Some(ref hp) = self.honeypot {
            if let Some(score) = hp.check(remote_ip) {
                return ClassifyResult {
                    classification: Classification::Foe,
                    reason: format!("honeypot: {}", score.summary),
                    policy_action: "alert".to_string(),
                    honeypot_score: score.total,
                    is_intel_hit: false,
                };
            }
        }

        // 6. Per-process policy violation
        if let Some(ref pp) = self.process_policy {
            if !process_name.is_empty() && remote_port > 0 {
                if let Some(violation) = pp.check(process_name, remote_ip, remote_port) {
                    return ClassifyResult {
                        classification: Classification::Foe,
                        reason: format!("policy: {}", violation.reason),
                        policy_action: violation.action.clone(),
                        honeypot_score: 0,
                        is_intel_hit: false,
                    };
                }
            }
        }

        // 7-8. Explicit friend
        if self.friend_ips.contains(remote_ip) {
            return ClassifyResult::new(Classification::Friend);
        }
        if self.friend_cidrs.iter().any(|c| ip_in_cidr(remote_ip, c)) {
            return ClassifyResult::new(Classification::Friend);
        }
        // Trusted *by name* — tagged so the caller can hold it to the
        // program's identity (INTELLIGENCE_BATCH2 C3): a name is free to copy,
        // so an unsigned lookalike in Temp must not inherit this trust.
        if !pname_lower.is_empty() && self.friend_processes.contains(&pname_lower) {
            return ClassifyResult::with_reason(Classification::Friend, FRIEND_PROCESS_REASON);
        }

        // 9. Unknown
        if lolbin_pending {
            return ClassifyResult::with_reason(Classification::Unknown, format!(
                "{} {} reached Microsoft's cloud \u{2014} checking which service", LOLBIN_PENDING_PREFIX, process_name));
        }
        ClassifyResult::new(Classification::Unknown)
    }

    /// Check process integrity: masquerade (known-good binary unsigned) and suspicious
    /// spawn-chain (e.g. Office → PowerShell).  Returns `Some(Foe)` if either signal
    /// fires, `None` if the process looks clean.
    ///
    /// This is applied AFTER `classify_ext` in the connection-admission path so that
    /// signing/chain data (which is more expensive to gather) can upgrade Unknown or
    /// even Friend results to Foe when the process itself is compromised.
    pub fn check_process_integrity(
        &self,
        proc_name:  &str,
        signed:     bool,
        spawn_chain: &[String],
    ) -> Option<ClassifyResult> {
        // Windows system + well-known security-sensitive processes.  If the executable
        // claims to be one of these but carries no valid Authenticode signature it is
        // almost certainly a hollowed/masqueraded process.
        //
        // Browsers are intentionally excluded: release builds are always signed, but
        // developer/nightly/portable builds are legitimately unsigned.  The spawn-chain
        // check below already catches malicious "browser-named" processes.
        const MUST_BE_SIGNED: &[&str] = &[
            "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
            "smss.exe",    "wininit.exe",
            "explorer.exe",
            "powershell.exe", "pwsh.exe",   "cmd.exe",
            "wscript.exe",    "cscript.exe", "mshta.exe",
            "rundll32.exe",   "regsvr32.exe",
        ];

        let pname = proc_name.to_lowercase();

        // 1. Masquerade / unsigned system binary
        if !signed && MUST_BE_SIGNED.contains(&pname.as_str()) {
            return Some(ClassifyResult::with_reason(
                Classification::Foe,
                format!("masquerade: unsigned {}", proc_name),
            ));
        }

        // 2. Suspicious spawn-chain: Office / document-rendering app spawned a
        //    shell/script engine that is now making an outbound connection.
        const OFFICE_SPAWNERS: &[&str] = &[
            "winword.exe",  "excel.exe",    "powerpnt.exe", "outlook.exe",
            "onenote.exe",  "acrord32.exe", "acrobat.exe",  "msaccess.exe",
            "visio.exe",    "mspub.exe",
        ];
        const SHELL_TOOLS: &[&str] = &[
            "cmd.exe", "powershell.exe", "pwsh.exe",
            "wscript.exe", "cscript.exe", "mshta.exe",
            "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
        ];

        if SHELL_TOOLS.contains(&pname.as_str()) {
            if let Some(office) = spawn_chain
                .iter()
                .find(|p| OFFICE_SPAWNERS.contains(&p.to_lowercase().as_str()))
            {
                return Some(ClassifyResult::with_reason(
                    Classification::Foe,
                    format!("suspicious spawn chain: {} \u{2192} {}", office, proc_name),
                ));
            }
        }

        None
    }

    // ── Marking ────────────────────────────────────────────────────

    pub fn mark_friend(&mut self, ip: &str) {
        // Normalized so the key matches classify_ext's normalized lookup.
        let ip = &normalize_ip(ip);
        self.marked_at.insert(ip.to_string(), unix_now());
        self.manual.insert(ip.to_string(), Classification::Friend);
        self.friend_ips.insert(ip.to_string());
        self.foe_ips.remove(ip);
        self.save();
    }

    pub fn mark_foe(&mut self, ip: &str) {
        let ip = &normalize_ip(ip);
        self.marked_at.insert(ip.to_string(), unix_now());
        self.contest_ack.remove(ip);
        self.manual.insert(ip.to_string(), Classification::Foe);
        self.foe_ips.insert(ip.to_string());
        self.friend_ips.remove(ip);
        self.save();
    }

    /// Your manual mark on `ip`, if any — lets an action be undone exactly.
    pub fn manual_mark(&self, ip: &str) -> Option<Classification> {
        self.manual.get(&normalize_ip(ip)).copied()
    }

    pub fn mark_unknown(&mut self, ip: &str) {
        let ip = &normalize_ip(ip);
        self.marked_at.remove(ip);
        self.contest_ack.remove(ip);
        self.manual.remove(ip);
        self.friend_ips.remove(ip);
        self.foe_ips.remove(ip);
        self.save();
    }

    // ── Stats ────────────────────────────────────────────────────────────

    /// A token that changes whenever the threat lists change (reload/update).
    pub fn intel_generation(&self) -> u64 {
        self.threat_intel.as_ref().map_or(0, |t| t.total_entries() as u64 ^ ((t.list_count() as u64) << 40))
    }

    /// CONTESTED (C7): your FRIEND mark on `ip` is contradicted by a current
    /// threat-list hit. Your mark still wins — this only makes the conflict
    /// visible. Returns (list, when you marked it); None once you chose to
    /// keep trusting it for the current lists.
    pub fn contest(&self, ip: &str) -> Option<(String, Option<f64>)> {
        let ip = normalize_ip(ip);
        if self.manual.get(&ip) != Some(&Classification::Friend) { return None; }
        let ti = self.threat_intel.as_ref()?;
        if !ti.is_threat(&ip) { return None; }
        if self.contest_ack.get(&ip) == Some(&self.intel_generation()) { return None; }
        let src = ti.match_source(&ip).unwrap_or_else(|| "a threat list".to_string());
        Some((src, self.marked_at.get(&ip).copied()))
    }

    /// Keep trusting `ip` despite the current lists (asked again when they change).
    pub fn keep_trusting(&mut self, ip: &str) {
        let ip = normalize_ip(ip);
        let g = self.intel_generation();
        self.contest_ack.insert(ip, g);
        self.save();
    }

    /// `name` is on the trusted-programs list (by name only — the caller
    /// checks the identity).
    pub fn is_friend_process(&self, name: &str) -> bool {
        let n = name.trim().to_lowercase();
        !n.is_empty() && self.friend_processes.contains(&n)
    }

    pub fn friend_count(&self) -> usize { self.friend_ips.len() }
    pub fn foe_count(&self) -> usize { self.foe_ips.len() }
    pub fn blocklist_entries(&self) -> usize {
        self.threat_intel.as_deref().map(|t| t.total_entries()).unwrap_or(0)
    }
    pub fn blocklist_list_count(&self) -> usize {
        self.threat_intel.as_deref().map(|t| t.list_count()).unwrap_or(0)
    }

    // ── Persistence ────────────────────────────────────────────────

    fn load(&mut self) {
        let content = match fs::read_to_string(&self.data_path) {
            Ok(c) => c,
            Err(_) => {
                self.save();
                return;
            }
        };
        let data: FriendsData = match serde_json::from_str(&content) {
            Ok(d) => d,
            Err(e) => {
                // Never overwrite an unparsable store with empty lists (a typo
                // from hand-editing used to wipe every friend/foe on startup).
                // Move it aside for manual recovery and start empty in memory;
                // the next mark writes a fresh file.
                let bad = crate::utils::fsx::quarantine(&self.data_path);
                log::warn!("friends.json unparsable ({e}); preserved as {:?}", bad);
                return;
            }
        };
        self.friend_ips = data.friend_ips.iter().map(|s| normalize_ip(s)).collect();
        self.friend_cidrs = data.friend_cidrs;
        self.friend_processes = data.friend_processes.into_iter().collect();
        self.foe_ips = data.foe_ips.iter().map(|s| normalize_ip(s)).collect();
        self.foe_cidrs = data.foe_cidrs;
        // Rebuild the manual-override table from the persisted lists. It was
        // in-memory only, so after a restart a user-marked FRIEND fell to the
        // step-7 friend check — *below* blocklists/honeypot/policy — and a
        // trusted IP on some feed flipped back to FOE.
        self.manual.clear();
        for ip in &self.friend_ips { self.manual.insert(ip.clone(), Classification::Friend); }
        for ip in &self.foe_ips { self.manual.insert(ip.clone(), Classification::Foe); }
        self.marked_at = data.marked_at.into_iter().map(|(k, v)| (normalize_ip(&k), v)).collect();
        self.contest_ack = data.contest_ack.into_iter().map(|(k, v)| (normalize_ip(&k), v)).collect();
    }

    fn save(&self) {
        if let Some(parent) = self.data_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let data = FriendsData {
            friend_ips:       self.friend_ips.iter().cloned().collect::<Vec<_>>(),
            friend_cidrs:     self.friend_cidrs.clone(),
            friend_processes: self.friend_processes.iter().cloned().collect::<Vec<_>>(),
            foe_ips:          self.foe_ips.iter().cloned().collect::<Vec<_>>(),
            foe_cidrs:        self.foe_cidrs.clone(),
            marked_at:        self.marked_at.clone(),
            contest_ack:      self.contest_ack.clone(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&data) {
            let _ = crate::utils::fsx::write_atomic(&self.data_path, json);
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A clean, isolated data dir per test (no shared friends.json state).
    fn fresh_tracker(tag: &str) -> ConnectionTracker {
        let dir = std::env::temp_dir().join(format!("ts_tracker_{tag}"));
        let _ = fs::create_dir_all(&dir);
        let _ = fs::remove_file(dir.join("friends.json"));
        ConnectionTracker::new(&dir)
    }

    #[test]
    fn a_friend_mark_on_a_listed_address_is_contested_until_acknowledged() {
        let dir = std::env::temp_dir().join(format!("ts_tracker_contest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bl = dir.join("blocklists");
        fs::create_dir_all(&bl).unwrap();
        fs::write(bl.join("test_list.netset"), "45.33.32.156\n").unwrap();
        let listed = || Some(Box::new(ThreatIntel::new(&bl)));
        let mut t = ConnectionTracker::new(&dir);
        t.threat_intel = listed();
        assert!(t.contest("45.33.32.156").is_none(), "no mark, nothing to contest");
        t.mark_friend("45.33.32.156");
        assert_eq!(t.classify("45.33.32.156", "app.exe", 443), Classification::Friend, "your mark still wins");
        let (src, at) = t.contest("45.33.32.156").expect("contested");
        assert!(!src.is_empty() && at.is_some(), "names the list and when you marked it");
        t.keep_trusting("45.33.32.156");
        assert!(t.contest("45.33.32.156").is_none(), "acknowledged for these lists");
        // Persisted: a restart with the same lists stays quiet.
        let mut t2 = ConnectionTracker::new(&dir);
        t2.threat_intel = listed();
        assert!(t2.contest("45.33.32.156").is_none());
        // New lists → asked again.
        fs::write(bl.join("more.netset"), "198.51.100.1\n203.0.113.0/24\n").unwrap();
        t2.threat_intel = listed();
        assert!(t2.contest("45.33.32.156").is_some(), "the lists changed");
        // Removing the mark removes the question.
        t2.mark_unknown("45.33.32.156");
        assert!(t2.contest("45.33.32.156").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn private_and_loopback_are_friends() {
        let t = fresh_tracker("priv");
        for ip in ["10.0.0.5", "192.168.1.20", "172.16.0.1", "127.0.0.1"] {
            assert_eq!(t.classify(ip, "chrome.exe", 443), Classification::Friend, "{ip}");
        }
    }

    #[test]
    fn public_unknown_by_default() {
        let t = fresh_tracker("unk");
        assert_eq!(t.classify("1.2.3.4", "notepad.exe", 80), Classification::Unknown);
    }

    #[test]
    fn lolbin_to_non_microsoft_is_foe() {
        let t = fresh_tracker("lolbin");
        // certutil.exe reaching a non-Microsoft public IP is a classic abuse.
        assert_eq!(t.classify("1.2.3.4", "certutil.exe", 80), Classification::Foe);
        // ...but a private/LAN destination is caught earlier as Friend.
        assert_eq!(t.classify("10.0.0.9", "certutil.exe", 80), Classification::Friend);
    }

    #[test]
    fn lolbins_are_judged_by_the_service_not_the_azure_range() {
        let t = fresh_tracker("lolbin_svc");
        let azure = "20.60.1.1"; // inside 20.48.0.0/12 (Azure)
        // An attacker's storage account on Azure: FOE, and it says why.
        let r = t.classify_ext_host(azure, "certutil.exe", 443, Some("evil.blob.core.windows.net"));
        assert_eq!(r.classification, Classification::Foe);
        assert!(r.reason.starts_with("lolbin:") && r.reason.contains("Azure Blob storage"), "{}", r.reason);
        // A third-party site hosted on Azure isn't a Microsoft service either.
        let r = t.classify_ext_host(azure, "rundll32.exe", 443, Some("cdn.example.org"));
        assert_eq!(r.classification, Classification::Foe);
        assert!(r.reason.contains("hosted on Microsoft's cloud"));
        // Windows Update: its normal job.
        let r = t.classify_ext_host(azure, "bitsadmin.exe", 443, Some("tlu.dl.delivery.mp.microsoft.com."));
        assert_eq!((r.classification, r.reason.as_str()), (Classification::Unknown, ""));
        // No name yet: pending, decided by the app once the lookup lands.
        let r = t.classify_ext_host(azure, "certutil.exe", 443, None);
        assert_eq!(r.classification, Classification::Unknown);
        assert!(r.reason.starts_with(LOLBIN_PENDING_PREFIX));
        // A certificate revocation check outside Microsoft: no longer a false FOE.
        let r = t.classify_ext_host("93.184.220.29", "certutil.exe", 80, Some("ocsp.digicert.com"));
        assert_ne!(r.classification, Classification::Foe);
        // Non-LOLBins are untouched by any of this.
        assert_eq!(t.classify_ext_host(azure, "chrome.exe", 443, Some("evil.blob.core.windows.net")).classification,
                   Classification::Unknown);
        // Threat lists still run for a pending LOLBin (the flag falls through).
        assert!(t.classify_ext_host(azure, "certutil.exe", 443, None).reason.starts_with(LOLBIN_PENDING_PREFIX));
    }

    #[test]
    fn lolbin_destinations_match_whole_labels() {
        assert_eq!(lolbin_destination(Some("login.microsoftonline.com")), LolbinDest::Explained("Microsoft sign-in"));
        assert_eq!(lolbin_destination(Some("x.sharepoint.com")), LolbinDest::CustomerHosted("SharePoint / OneDrive"));
        assert_eq!(lolbin_destination(Some("onedrive.live.com")), LolbinDest::CustomerHosted("OneDrive"),
            "customer content under a first-party name");
        assert_eq!(lolbin_destination(Some("login.live.com")), LolbinDest::Explained("a Microsoft account service"));
        assert_eq!(lolbin_destination(Some("notmicrosoft.com")), LolbinDest::Other, "suffix must be a whole label");
        assert_eq!(lolbin_destination(Some("microsoft.com.evil.net")), LolbinDest::Other);
        assert_eq!(lolbin_destination(None), LolbinDest::Other);
    }

    #[test]
    fn doh_bypass_non_browser_is_foe_browser_is_not() {
        let t = fresh_tracker("doh");
        // Non-browser process talking DoH to a public resolver on 443 = suspicious.
        assert_eq!(t.classify("1.1.1.1", "powershell.exe", 443), Classification::Foe);
        // A browser may legitimately use DoH — not flagged as Foe.
        assert_ne!(t.classify("1.1.1.1", "chrome.exe", 443), Classification::Foe);
    }

    #[test]
    fn manual_marks_take_priority() {
        let mut t = fresh_tracker("marks");
        t.mark_foe("8.8.8.8");
        assert_eq!(t.classify("8.8.8.8", "chrome.exe", 443), Classification::Foe);
        t.mark_friend("8.8.8.8");
        assert_eq!(t.classify("8.8.8.8", "chrome.exe", 443), Classification::Friend);
        t.mark_unknown("8.8.8.8");
        assert_eq!(t.classify("8.8.8.8", "chrome.exe", 443), Classification::Unknown);
    }

    #[test]
    fn masquerade_unsigned_system_binary_is_foe() {
        let t = fresh_tracker("masq");
        // svchost.exe MUST be signed; an unsigned one is a hollowed masquerade.
        let r = t.check_process_integrity("svchost.exe", false, &[]);
        assert!(matches!(r, Some(cr) if cr.classification == Classification::Foe));
        // A properly-signed svchost is clean.
        assert!(t.check_process_integrity("svchost.exe", true, &[]).is_none());
    }

    #[test]
    fn office_spawn_chain_is_foe() {
        let t = fresh_tracker("spawn");
        // winword.exe → powershell.exe making a connection is a macro-attack tell.
        let chain = vec!["winword.exe".to_string()];
        let r = t.check_process_integrity("powershell.exe", true, &chain);
        assert!(matches!(r, Some(cr) if cr.classification == Classification::Foe));
    }
}
