//! Per-process network policy engine.
//!
//! Checks connections from policy-bound processes against allowed
//! IP ranges and/or port ranges.  Connections outside scope are
//! reported as violations → classified FOE.
//!
//! Two modes per policy:
//! - **Monitor** (default, backward-compatible): an empty allowlist means "allow
//!   anything"; only a violation of a *populated* allowlist is flagged, with the
//!   policy's `action` ("alert" or "block").
//! - **Enforce** (Zero-Trust per-app egress): deny-by-default. An empty allowlist
//!   blocks ALL egress; any connection outside the allowlist is force-blocked
//!   (action = "block", driving the auto-firewall + connection kick in app.rs).
//!   Only public destinations reach here — LAN/loopback are classified Friend
//!   earlier in the pipeline — so Enforce controls *external* egress, not local.
//!
//! Config: data/process_policies.json

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::utils::net::{ip_in_cidr, normalize_ip};

// ── Policy data ────────────────────────────────────────────────────

/// How a policy is enforced. See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyMode {
    Monitor,
    Enforce,
}

#[derive(Debug, Clone)]
pub struct ProcessPolicy {
    pub allowed_cidrs: Vec<String>,
    pub allowed_ports: HashSet<u16>,
    pub action:        String,  // "alert" or "block" (Monitor mode)
    pub mode:          PolicyMode,
}

#[derive(Debug, Clone)]
// process_name/remote_ip/remote_port are context fields retained for consumers
// and logging even though the current caller only reads `reason` + `action`.
#[allow(dead_code)]
pub struct PolicyViolation {
    pub process_name: String,
    pub remote_ip:    String,
    pub remote_port:  u16,
    pub reason:       String,
    pub action:       String,
}

// ── JSON schema ────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct PolicyFile {
    #[serde(default)]
    policies: HashMap<String, PolicyRaw>,
    #[serde(default, rename = "_comment")]
    comment: String,
}

#[derive(Serialize, Deserialize)]
struct PolicyRaw {
    #[serde(default)]
    allowed_cidrs: Vec<String>,
    #[serde(default)]
    allowed_ports: Vec<u16>,
    #[serde(default = "default_action")]
    action: String,
    #[serde(default = "default_mode")]
    mode: String, // "monitor" | "enforce"
}

fn default_action() -> String { "alert".to_string() }
fn default_mode() -> String { "monitor".to_string() }

// ── Engine ─────────────────────────────────────────────────────────

pub struct ProcessPolicyEngine {
    path:     PathBuf,
    policies: HashMap<String, ProcessPolicy>,
    /// The file's `_comment`, preserved when the app rewrites the file.
    comment:  String,
}

/// How `learn` generalizes observed destinations into CIDRs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LearnScope {
    /// Exactly the observed addresses (/32, /128) — tightest.
    Exact,
    /// Their /24 (IPv4) or /48 (IPv6) networks — tolerates CDN/cloud address
    /// rotation within a provider's block, at the cost of a wider allowance.
    Network,
}

impl ProcessPolicyEngine {
    pub fn new(policy_path: &Path) -> Self {
        let mut engine = Self {
            path:     policy_path.to_path_buf(),
            policies: HashMap::new(),
            comment:  String::new(),
        };
        engine.load();
        engine
    }

    // ── Public API ─────────────────────────────────────────────────

    /// Check a connection against policies.  Returns None if no
    /// violation (or no policy exists for this process).
    pub fn check(&self, process_name: &str, remote_ip: &str, remote_port: u16)
        -> Option<PolicyViolation>
    {
        let key = process_name.to_lowercase();
        let policy = self.policies.get(&key)?;
        let norm_ip = normalize_ip(remote_ip);

        // Each non-empty list constrains its dimension; an empty list is
        // "unconstrained" on that dimension.
        let cidr_ok = if policy.allowed_cidrs.is_empty() {
            true
        } else {
            policy.allowed_cidrs.iter().any(|c| ip_in_cidr(&norm_ip, c))
        };
        let port_ok = if policy.allowed_ports.is_empty() {
            true
        } else {
            policy.allowed_ports.contains(&remote_port)
        };
        let both_empty = policy.allowed_cidrs.is_empty() && policy.allowed_ports.is_empty();

        // Monitor: empty allowlist = allow anything. Enforce: empty allowlist =
        // deny everything (Zero-Trust default-deny). The ONLY difference is the
        // both-empty case + the forced action.
        let allowed = match policy.mode {
            PolicyMode::Monitor => cidr_ok && port_ok,
            PolicyMode::Enforce => !both_empty && cidr_ok && port_ok,
        };
        if allowed {
            return None;
        }

        let reason = if policy.mode == PolicyMode::Enforce && both_empty {
            format!("egress {}:{} denied — no allowlist (Zero-Trust default-deny)", norm_ip, remote_port)
        } else {
            let mut parts = Vec::new();
            if !cidr_ok {
                parts.push(format!("IP {} outside allowed CIDRs", norm_ip));
            }
            if !port_ok {
                parts.push(format!("port {} not in allowed ports", remote_port));
            }
            let mut r = parts.join("; ");
            if policy.mode == PolicyMode::Enforce {
                r.push_str(" (Zero-Trust enforce)");
            }
            r
        };

        // In Enforce mode a violation is always blocked, regardless of `action`.
        let action = match policy.mode {
            PolicyMode::Enforce => "block".to_string(),
            PolicyMode::Monitor => policy.action.clone(),
        };

        Some(PolicyViolation {
            process_name: process_name.to_string(),
            remote_ip:    norm_ip,
            remote_port,
            reason,
            action,
        })
    }

    /// Number of policies in Enforce (Zero-Trust default-deny) mode.
    pub fn enforce_count(&self) -> usize {
        self.policies.values().filter(|p| p.mode == PolicyMode::Enforce).count()
    }

    #[allow(dead_code)] // public API — policy-existence probe
    pub fn has_policy(&self, process_name: &str) -> bool {
        self.policies.contains_key(&process_name.to_lowercase())
    }

    pub fn policy_count(&self) -> usize { self.policies.len() }

    // ── In-app editing (the Zero-Trust workbench) ──────────────────
    // Each mutator persists immediately (atomic write). Building an allowlist
    // used to require hand-editing process_policies.json.

    /// All policies, sorted by process name.
    pub fn list(&self) -> Vec<(String, ProcessPolicy)> {
        let mut v: Vec<(String, ProcessPolicy)> =
            self.policies.iter().map(|(k, p)| (k.clone(), p.clone())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    pub fn get(&self, process_name: &str) -> Option<&ProcessPolicy> {
        self.policies.get(&process_name.to_lowercase())
    }

    fn entry(&mut self, process_name: &str) -> &mut ProcessPolicy {
        self.policies.entry(process_name.to_lowercase()).or_insert_with(|| ProcessPolicy {
            allowed_cidrs: Vec::new(),
            allowed_ports: HashSet::new(),
            action:        default_action(),
            mode:          PolicyMode::Monitor, // new policies never start enforcing
        })
    }

    /// Allow `process` to reach `ip` (as an exact /32 or /128) and/or `port`.
    /// Creates a Monitor-mode policy if the process has none. Returns whether
    /// anything changed.
    ///
    /// Note the policy semantics: a non-empty CIDR list and a non-empty port
    /// list are BOTH required to match, so allowing "port only" on a policy
    /// that already lists CIDRs still requires one of those CIDRs.
    pub fn allow(&mut self, process_name: &str, ip: Option<&str>, port: Option<u16>) -> bool {
        if process_name.trim().is_empty() || (ip.is_none() && port.is_none()) { return false; }
        let cidr = match ip.map(|i| exact_cidr(i)) {
            Some(None) => return false, // not an IP
            Some(Some(c)) => Some(c),
            None => None,
        };
        let pol = self.entry(process_name);
        let mut changed = false;
        if let Some(c) = cidr {
            if !pol.allowed_cidrs.contains(&c) { pol.allowed_cidrs.push(c); changed = true; }
        }
        if let Some(p) = port {
            changed |= pol.allowed_ports.insert(p);
        }
        if changed { self.save(); }
        changed
    }

    /// Fold observed (ip, port) destinations into `process`'s allowlist
    /// (creating a Monitor policy if needed). Unparsable IPs are skipped.
    /// Returns (cidrs added, ports added).
    pub fn learn(&mut self, process_name: &str, observed: &[(String, u16)], scope: LearnScope) -> (usize, usize) {
        if process_name.trim().is_empty() || observed.is_empty() { return (0, 0); }
        let pol = self.entry(process_name);
        let (mut nc, mut np) = (0, 0);
        for (ip, port) in observed {
            let cidr = match scope {
                LearnScope::Exact => exact_cidr(ip),
                LearnScope::Network => network_cidr(ip),
            };
            if let Some(c) = cidr {
                if !pol.allowed_cidrs.contains(&c) { pol.allowed_cidrs.push(c); nc += 1; }
            }
            if *port != 0 && pol.allowed_ports.insert(*port) { np += 1; }
        }
        pol.allowed_cidrs.sort();
        self.save();
        (nc, np)
    }

    /// Would `process` → ip:port be allowed if its policy were in ENFORCE mode?
    /// (Used to preview what switching to Enforce would block.)
    pub fn allows_under_enforce(&self, process_name: &str, remote_ip: &str, remote_port: u16) -> bool {
        let Some(pol) = self.policies.get(&process_name.to_lowercase()) else { return false };
        if pol.allowed_cidrs.is_empty() && pol.allowed_ports.is_empty() { return false; }
        let ip = normalize_ip(remote_ip);
        (pol.allowed_cidrs.is_empty() || pol.allowed_cidrs.iter().any(|c| ip_in_cidr(&ip, c)))
            && (pol.allowed_ports.is_empty() || pol.allowed_ports.contains(&remote_port))
    }

    /// Switch a policy between Monitor and Enforce. No-op if absent.
    pub fn set_mode(&mut self, process_name: &str, mode: PolicyMode) -> bool {
        match self.policies.get_mut(&process_name.to_lowercase()) {
            Some(p) if p.mode != mode => { p.mode = mode; self.save(); true }
            _ => false,
        }
    }

    /// Remove all allowlist entries (the policy stays, in its current mode —
    /// note an EMPTY Enforce policy blocks all external egress).
    pub fn clear_allowlist(&mut self, process_name: &str) -> bool {
        match self.policies.get_mut(&process_name.to_lowercase()) {
            Some(p) => { p.allowed_cidrs.clear(); p.allowed_ports.clear(); self.save(); true }
            None => false,
        }
    }

    /// Remove `ip` (its exact /32 or /128) from `process_name`'s allow-list —
    /// the inverse of `allow(process, Some(ip), _)`. Returns whether anything
    /// changed.
    pub fn disallow(&mut self, process_name: &str, ip: &str) -> bool {
        let Some(c) = exact_cidr(ip) else { return false };
        let changed = match self.policies.get_mut(&process_name.to_lowercase()) {
            Some(p) => {
                let before = p.allowed_cidrs.len();
                p.allowed_cidrs.retain(|x| *x != c);
                p.allowed_cidrs.len() != before
            }
            None => false,
        };
        if changed { self.save(); }
        changed
    }

    /// Delete a process's policy entirely.
    pub fn remove(&mut self, process_name: &str) -> bool {
        let removed = self.policies.remove(&process_name.to_lowercase()).is_some();
        if removed { self.save(); }
        removed
    }

    /// Persist the current policies (atomic write, `_comment` preserved).
    pub fn save(&self) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut policies = HashMap::new();
        for (name, p) in &self.policies {
            let mut ports: Vec<u16> = p.allowed_ports.iter().copied().collect();
            ports.sort_unstable();
            policies.insert(name.clone(), PolicyRaw {
                allowed_cidrs: p.allowed_cidrs.clone(),
                allowed_ports: ports,
                action:        p.action.clone(),
                mode:          match p.mode { PolicyMode::Enforce => "enforce", PolicyMode::Monitor => "monitor" }.to_string(),
            });
        }
        let file = PolicyFile { policies, comment: self.comment.clone() };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }

    // ── Persistence ────────────────────────────────────────────────

    pub fn load(&mut self) {
        if !self.path.is_file() {
            self.policies = HashMap::new();
            self.save_template();
            return;
        }
        let content = match fs::read_to_string(&self.path) {
            Ok(c) => c,
            Err(_) => { self.policies = HashMap::new(); return; }
        };
        let data: PolicyFile = match serde_json::from_str(&content) {
            Ok(d) => d,
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); self.policies = HashMap::new(); return; }
        };

        self.comment = data.comment.clone();
        let mut policies = HashMap::new();
        for (proc, raw) in data.policies {
            let mode = if raw.mode.eq_ignore_ascii_case("enforce") {
                PolicyMode::Enforce
            } else {
                PolicyMode::Monitor
            };
            policies.insert(proc.to_lowercase(), ProcessPolicy {
                allowed_cidrs: raw.allowed_cidrs,
                allowed_ports: raw.allowed_ports.into_iter().collect(),
                action:        raw.action,
                mode,
            });
        }
        self.policies = policies;
    }

    fn save_template(&self) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let template = PolicyFile {
            comment: "Per-process network policies for ThoughtSlayer. \
                      Each key is a process name (case-insensitive). \
                      allowed_cidrs: list of CIDR ranges the process may connect to. \
                      allowed_ports: list of allowed remote ports. \
                      action: 'alert' (flag as FOE) or 'block' (flag + auto-block). \
                      mode: 'monitor' (default — empty allowlist allows anything) or \
                      'enforce' (Zero-Trust default-deny — empty allowlist blocks ALL external \
                      egress and anything outside the allowlist is force-blocked). Build the \
                      allowlist in monitor mode first, then switch to enforce.".to_string(),
            policies: HashMap::new(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&template) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

/// `ip` as a single-host CIDR (/32 or /128), or None if it is not an IP.
fn exact_cidr(ip: &str) -> Option<String> {
    match normalize_ip(ip).parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(a) => Some(format!("{}/32", a)),
        std::net::IpAddr::V6(a) => Some(format!("{}/128", a)),
    }
}

/// `ip`'s /24 (IPv4) or /48 (IPv6) network, or None if it is not an IP.
fn network_cidr(ip: &str) -> Option<String> {
    match normalize_ip(ip).parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(a) => {
            let o = a.octets();
            Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
        }
        std::net::IpAddr::V6(a) => {
            let s = a.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0);
            Some(format!("{}/48", net))
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(tag: &str, json: &str) -> ProcessPolicyEngine {
        let dir = std::env::temp_dir().join(format!("ts_policy_{tag}"));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("process_policies.json");
        fs::write(&p, json).unwrap();
        ProcessPolicyEngine::new(&p)
    }

    #[test]
    fn workbench_edits_persist_and_take_effect() {
        let mut e = engine("workbench", r#"{"policies":{},"_comment":"keep me"}"#);
        // Learn two destinations exactly, then enforce.
        let (c, p) = e.learn("App.exe", &[("1.2.3.4".into(), 443), ("1.2.3.9".into(), 443)], LearnScope::Exact);
        assert_eq!((c, p), (2, 1));
        assert!(e.set_mode("app.exe", PolicyMode::Enforce));
        assert!(e.check("app.exe", "1.2.3.4", 443).is_none(), "learned destination allowed");
        let v = e.check("app.exe", "1.2.3.5", 443).expect("unlearned host denied");
        assert_eq!(v.action, "block");
        // Allow one more exact destination in-app.
        assert!(e.allow("app.exe", Some("1.2.3.5"), None));
        assert!(e.check("app.exe", "1.2.3.5", 443).is_none());
        assert!(!e.allow("app.exe", Some("not-an-ip"), None));
        // Reload from disk: everything (and the comment) survived.
        let path = e.path.clone();
        let e2 = ProcessPolicyEngine::new(&path);
        assert_eq!(e2.get("APP.EXE").map(|p| p.mode), Some(PolicyMode::Enforce));
        assert_eq!(e2.get("app.exe").map(|p| p.allowed_cidrs.len()), Some(3));
        assert_eq!(e2.comment, "keep me");
        // Network scope + removal.
        let mut e3 = engine("workbench_net", r#"{"policies":{}}"#);
        e3.learn("b.exe", &[("9.8.7.6".into(), 80), ("2001:db8:1:2::5".into(), 443)], LearnScope::Network);
        let pol = e3.get("b.exe").unwrap();
        assert!(pol.allowed_cidrs.contains(&"9.8.7.0/24".to_string()));
        assert!(pol.allowed_cidrs.contains(&"2001:db8:1::/48".to_string()));
        assert_eq!(pol.mode, PolicyMode::Monitor, "learning never starts enforcing");
        assert!(e3.remove("b.exe"));
        assert!(e3.get("b.exe").is_none());
    }

    #[test]
    fn no_policy_means_no_violation() {
        let e = engine("nopol", r#"{"policies":{}}"#);
        assert!(e.check("chrome.exe", "1.2.3.4", 443).is_none());
    }

    #[test]
    fn monitor_empty_allowlist_allows_anything() {
        let e = engine("mon_empty", r#"{"policies":{"app.exe":{"action":"alert"}}}"#);
        assert!(e.check("app.exe", "8.8.8.8", 4444).is_none(),
            "monitor + empty allowlist = allow anything (backward-compatible)");
    }

    #[test]
    fn monitor_populated_allowlist_flags_outside() {
        let e = engine("mon_pop",
            r#"{"policies":{"app.exe":{"allowed_cidrs":["10.0.0.0/8"],"action":"alert"}}}"#);
        assert!(e.check("app.exe", "10.1.2.3", 443).is_none(), "inside CIDR is allowed");
        let v = e.check("app.exe", "8.8.8.8", 443).expect("outside CIDR flagged");
        assert_eq!(v.action, "alert");
    }

    #[test]
    fn enforce_empty_allowlist_denies_all() {
        let e = engine("enf_empty", r#"{"policies":{"app.exe":{"mode":"enforce"}}}"#);
        let v = e.check("app.exe", "8.8.8.8", 443).expect("enforce + empty = deny all");
        assert_eq!(v.action, "block", "enforce violations are force-blocked");
        assert!(v.reason.contains("default-deny"));
        assert_eq!(e.enforce_count(), 1);
    }

    #[test]
    fn enforce_allowlist_permits_matches_and_blocks_others() {
        let e = engine("enf_allow",
            r#"{"policies":{"app.exe":{"mode":"enforce","allowed_cidrs":["1.2.3.0/24"],"allowed_ports":[443]}}}"#);
        // Matches both allowed CIDR and allowed port → permitted.
        assert!(e.check("app.exe", "1.2.3.9", 443).is_none());
        // Right CIDR, disallowed port → blocked.
        assert_eq!(e.check("app.exe", "1.2.3.9", 22).unwrap().action, "block");
        // Disallowed CIDR → blocked.
        assert!(e.check("app.exe", "9.9.9.9", 443).is_some());
    }

    #[test]
    fn mode_defaults_to_monitor_when_absent() {
        // Backward compat: a policy file with no `mode` field behaves as before.
        let e = engine("mode_default",
            r#"{"policies":{"app.exe":{"allowed_cidrs":["10.0.0.0/8"]}}}"#);
        assert_eq!(e.enforce_count(), 0);
        assert_eq!(e.check("app.exe", "8.8.8.8", 443).unwrap().action, "alert");
    }

    #[test]
    fn disallow_undoes_allow() {
        let p = std::env::temp_dir().join(format!("ts_policy_disallow_{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let mut e = ProcessPolicyEngine::new(&p);
        assert!(e.allow("App.exe", Some("5.6.7.8"), None));
        assert!(e.get("app.exe").unwrap().allowed_cidrs.contains(&"5.6.7.8/32".to_string()));
        assert!(e.disallow("app.exe", "5.6.7.8"));
        assert!(e.get("app.exe").unwrap().allowed_cidrs.is_empty());
        assert!(!e.disallow("app.exe", "5.6.7.8"), "nothing left to remove");
        assert!(!e.disallow("nobody.exe", "5.6.7.8"));
        let _ = std::fs::remove_file(&p);
    }
}
