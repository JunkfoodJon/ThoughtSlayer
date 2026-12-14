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
//! **Down the process tree (BATCH4 I-2).** A program held to an allowlist
//! must not escape it by starting `powershell` or `curl`. A child is held to
//! every policied ancestor's policy (up to `INHERIT_DEPTH` levels), each in
//! its own mode, unless that ancestor's policy says `"children": "free"`
//! (one click in the workbench, undoable); the strictest violation wins.
//! Windows' own and shell processes never pass a policy down
//! (`passes_to_children`): one on explorer.exe holds explorer.exe only.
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
    /// Programs it starts are NOT held to this policy (default: they are).
    pub children_free: bool,
}

/// How many ancestors up a child inherits a policy from: the whole chain
/// the resolver keeps (`cmd → cmd → cmd → curl` must not slip out).
pub const INHERIT_DEPTH: usize = 6;

/// Whether a policy on `process_name` holds the programs it starts. Never
/// for Windows' own and shell processes (explorer, svchost, services,
/// wininit, userinit, sihost and the rest `is_protected_process` names):
/// nearly every program descends from one, so inheriting from it would put
/// the whole PC on that one allowlist. A policy on one of them applies to
/// that process only (Protect: never lock the user out).
pub fn passes_to_children(process_name: &str) -> bool {
    !(crate::core::action_center::is_protected_process(process_name)
        || process_name.trim().eq_ignore_ascii_case("userinit.exe"))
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
    /// "inherit" (default): programs it starts are held to it; "free": they aren't.
    #[serde(default = "default_children", skip_serializing_if = "is_inherit")]
    children: String,
}

fn default_children() -> String { "inherit".to_string() }
fn is_inherit(s: &String) -> bool { !s.eq_ignore_ascii_case("free") }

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

    /// A program started (directly or up to `INHERIT_DEPTH` levels) by ones
    /// with a policy: checked against EVERY such ancestor's policy that holds
    /// its children, and the strictest violation wins (a block over an
    /// alert; the nearest of equals). An ancestor that frees its children
    /// frees them from its own policy only, and the program's own policy
    /// (the tracker checks that) never loosens an ancestor's. `chain` is the
    /// ancestors' names, nearest first. Returns (ancestor, violation).
    pub fn check_inherited(&self, process_name: &str, chain: &[String], remote_ip: &str, remote_port: u16)
        -> Option<(String, PolicyViolation)>
    {
        if process_name.is_empty() { return None; }
        let me = process_name.to_lowercase();
        let mut worst: Option<(String, PolicyViolation)> = None;
        for anc in chain.iter().take(INHERIT_DEPTH) {
            let key = anc.to_lowercase();
            if key == me || !passes_to_children(&key) { continue; }
            let Some(pol) = self.policies.get(&key) else { continue };
            if pol.children_free { continue; }
            let Some(v) = self.check(anc, remote_ip, remote_port) else { continue };
            let stricter = worst.as_ref().map_or(true, |(_, w)| v.action == "block" && w.action != "block");
            if stricter { worst = Some((anc.clone(), v)); }
        }
        let (anc, mut v) = worst?;
        v.reason = format!("{} (inherited from {}, which started it)", v.reason, anc);
        v.process_name = process_name.to_string();
        Some((anc, v))
    }

    /// Free (or hold) the programs `process_name` starts. No-op if absent.
    pub fn set_children_free(&mut self, process_name: &str, free: bool) -> bool {
        match self.policies.get_mut(&process_name.to_lowercase()) {
            Some(p) if p.children_free != free => { p.children_free = free; self.save(); true }
            _ => false,
        }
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
            children_free: false,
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

    /// What `allow(process, Some(ip), port)` would add right now: (the
    /// address is new, the port is new). Lets an undo take back only that.
    pub fn would_add(&self, process_name: &str, ip: &str, port: Option<u16>) -> (bool, bool) {
        let pol = self.policies.get(&process_name.to_lowercase());
        let cidr_new = exact_cidr(ip).map_or(false, |c| pol.map_or(true, |p| !p.allowed_cidrs.contains(&c)));
        let port_new = port.map_or(false, |pt| pol.map_or(true, |p| !p.allowed_ports.contains(&pt)));
        (cidr_new, port_new)
    }

    /// Take back what one "allow" added: the address and/or the port, and
    /// nothing that was on the list before it. Returns whether anything changed.
    pub fn unallow(&mut self, process_name: &str, ip: Option<&str>, port: Option<u16>) -> bool {
        let cidr = ip.and_then(exact_cidr);
        let changed = match self.policies.get_mut(&process_name.to_lowercase()) {
            Some(p) => {
                let before = (p.allowed_cidrs.len(), p.allowed_ports.len());
                if let Some(c) = cidr { p.allowed_cidrs.retain(|x| *x != c); }
                if let Some(pt) = port { p.allowed_ports.remove(&pt); }
                (p.allowed_cidrs.len(), p.allowed_ports.len()) != before
            }
            None => false,
        };
        if changed { self.save(); }
        changed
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
                children:      if p.children_free { "free" } else { "inherit" }.to_string(),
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
            // The file is there but can't be read as text. It used to load as
            // "no policies" (Enforce silently off) and the next change saved
            // over it. Set it aside like an unparsable one; ALERTS says so.
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); self.policies = HashMap::new(); return; }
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
                children_free: raw.children.eq_ignore_ascii_case("free"),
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

    #[test]
    fn undoing_an_allow_takes_back_only_what_it_added() {
        let path = std::env::temp_dir().join(format!("ts_policy_unallow_{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut e = ProcessPolicyEngine::new(&path);
        // The policy already allows 5.6.7.8 on 443.
        assert!(e.allow("app.exe", Some("5.6.7.8"), Some(443)));
        // Allowing it from a :8443 violation adds only the port.
        assert_eq!(e.would_add("App.exe", "5.6.7.8", Some(8443)), (false, true));
        assert!(e.allow("app.exe", Some("5.6.7.8"), Some(8443)));
        // The undo removes the port and leaves the address that was there before.
        assert!(e.unallow("app.exe", None, Some(8443)));
        assert!(e.check("app.exe", "5.6.7.8", 443).is_none(), "the address it had is still allowed");
        assert!(e.check("app.exe", "5.6.7.8", 8443).is_some(), "the added port is gone");
        // A new address on a listed port: only the address comes back out.
        assert_eq!(e.would_add("app.exe", "9.9.9.9", Some(443)), (true, false));
        assert!(e.allow("app.exe", Some("9.9.9.9"), Some(443)));
        assert!(e.unallow("app.exe", Some("9.9.9.9"), None));
        assert!(e.check("app.exe", "5.6.7.8", 443).is_none(), "port 443 was not touched");
        let _ = std::fs::remove_file(&path);
    }

    fn engine(tag: &str, json: &str) -> ProcessPolicyEngine {
        let dir = std::env::temp_dir().join(format!("ts_policy_{tag}"));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("process_policies.json");
        fs::write(&p, json).unwrap();
        ProcessPolicyEngine::new(&p)
    }

    #[test]
    fn programs_a_policied_program_starts_are_held_to_its_policy() {
        let mut e = engine("inherit", r#"{"policies":{"app.exe":{"allowed_cidrs":["1.2.3.4/32"],"mode":"enforce"}}}"#);
        let chain = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // powershell started by app.exe: held to app.exe's allowlist, blocked like it.
        let (anc, v) = e.check_inherited("powershell.exe", &chain(&["app.exe", "explorer.exe"]), "45.9.9.9", 443).expect("held");
        assert_eq!(anc, "app.exe");
        assert_eq!(v.action, "block");
        assert!(v.reason.contains("inherited from app.exe"), "{}", v.reason);
        assert!(e.check_inherited("powershell.exe", &chain(&["app.exe"]), "1.2.3.4", 443).is_none(), "the parent's allowlist applies");
        // Grandchild (cmd → curl), up to INHERIT_DEPTH levels; not beyond.
        assert!(e.check_inherited("curl.exe", &chain(&["cmd.exe", "app.exe"]), "45.9.9.9", 443).is_some());
        assert!(e.check_inherited("curl.exe", &chain(&["cmd.exe", "cmd.exe", "cmd.exe", "app.exe"]), "45.9.9.9", 443).is_some(), "nested shells don't escape");
        assert!(e.check_inherited("curl.exe", &chain(&["a.exe", "b.exe", "c.exe", "d.exe", "e.exe", "f.exe", "app.exe"]), "45.9.9.9", 443).is_none());
        // A process of the same name as its parent isn't "a child".
        assert!(e.check_inherited("app.exe", &chain(&["app.exe"]), "45.9.9.9", 443).is_none());
        // Freed children go free, persisted; held again with the same switch.
        assert!(e.set_children_free("APP.exe", true));
        assert!(e.check_inherited("powershell.exe", &chain(&["app.exe"]), "45.9.9.9", 443).is_none());
        let again = ProcessPolicyEngine::new(&e.path);
        assert!(again.get("app.exe").unwrap().children_free, "survives a restart");
        assert!(e.set_children_free("app.exe", false));
        assert!(e.check_inherited("powershell.exe", &chain(&["app.exe"]), "45.9.9.9", 443).is_some());
        // A Monitor policy with an empty allowlist allows anything — children too.
        let m = engine("inherit_mon", r#"{"policies":{"tool.exe":{}}}"#);
        assert!(m.check_inherited("child.exe", &chain(&["tool.exe"]), "45.9.9.9", 443).is_none());
    }

    /// BATCH4 second audit #21: every policied ancestor counts, not only the
    /// nearest, and the strictest violation wins.
    #[test]
    fn every_policied_ancestor_counts_and_the_strictest_wins() {
        let e = engine("inherit_all", r#"{"policies":{
            "app.exe":{"allowed_cidrs":["1.2.3.4/32"],"mode":"enforce"},
            "helper.exe":{"allowed_cidrs":["9.9.9.0/24"],"children":"free"},
            "cmd.exe":{},
            "mon.exe":{"allowed_cidrs":["5.5.5.5/32"],"action":"alert"}}}"#);
        let chain = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // helper frees its children from ITS policy; app.exe above still holds them.
        let (anc, v) = e.check_inherited("curl.exe", &chain(&["helper.exe", "app.exe"]), "45.9.9.9", 443).expect("app.exe holds it");
        assert_eq!((anc.as_str(), v.action.as_str()), ("app.exe", "block"));
        // A child with its own allow-anything Monitor policy is still held to the Enforce parent.
        let (anc, _) = e.check_inherited("cmd.exe", &chain(&["app.exe"]), "45.9.9.9", 443).expect("held");
        assert_eq!(anc, "app.exe");
        // A nearer Monitor alert does not hide a farther Enforce block.
        let (anc, v) = e.check_inherited("curl.exe", &chain(&["mon.exe", "app.exe"]), "45.9.9.9", 443).expect("held");
        assert_eq!((anc.as_str(), v.action.as_str()), ("app.exe", "block"));
        // Allowed by every ancestor that holds it: no violation.
        assert!(e.check_inherited("curl.exe", &chain(&["helper.exe", "app.exe"]), "1.2.3.4", 443).is_none());
    }

    /// Round 2, N4: an Enforce policy on explorer/svchost/userinit holds that
    /// process only — what it starts is never held to it.
    #[test]
    fn shell_and_windows_processes_never_pass_a_policy_down() {
        let e = engine("inherit_shell", r#"{"policies":{
            "explorer.exe":{"allowed_cidrs":["1.2.3.4/32"],"mode":"enforce"},
            "svchost.exe":{"mode":"enforce"},
            "userinit.exe":{"mode":"enforce"},
            "app.exe":{"allowed_cidrs":["1.2.3.4/32"],"mode":"enforce"}}}"#);
        let chain = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for parent in ["explorer.exe", "Explorer.EXE", "svchost.exe", "userinit.exe"] {
            assert!(e.check_inherited("chrome.exe", &chain(&[parent]), "45.9.9.9", 443).is_none(), "{parent}");
        }
        assert!(e.check("explorer.exe", "45.9.9.9", 443).is_some(), "explorer itself is still held");
        // A real parent below explorer still passes its policy down.
        let (anc, _) = e.check_inherited("curl.exe", &chain(&["app.exe", "explorer.exe", "userinit.exe"]), "45.9.9.9", 443).expect("app.exe");
        assert_eq!(anc, "app.exe");
        assert!(!passes_to_children("sihost.exe") && !passes_to_children("wininit.exe") && !passes_to_children("services.exe"));
        assert!(passes_to_children("app.exe"));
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
