//! Windows Firewall management and TCP connection termination.
//!
//! Uses:
//!   - netsh advfirewall — add / remove firewall rules
//!   - SetTcpEntry (iphlpapi.dll) — kill live TCP connections
//!
//! All rules prefixed with "ThoughtSlayer_" for safe cleanup.

use std::net::{Ipv4Addr, Ipv6Addr};
use crate::utils::proc::quiet_command;

const RULE_PREFIX: &str = "ThoughtSlayer_";

// ── Win32 FFI for SetTcpEntry ──────────────────────────────────────

#[cfg(windows)]
#[repr(C)]
struct MibTcpRow {
    state:       u32,
    local_addr:  u32,
    local_port:  u32,
    remote_addr: u32,
    remote_port: u32,
}

#[cfg(windows)]
#[link(name = "iphlpapi")]
extern "system" {
    fn SetTcpEntry(row: *mut MibTcpRow) -> u32;
}

/// MIB_TCP_STATE_DELETE_TCB — instructs the kernel to kill the connection.
const DELETE_TCB: u32 = 12;

// ── FirewallManager ────────────────────────────────────────────────

pub struct FirewallManager;

impl FirewallManager {
    pub fn new() -> Self { Self }

    // ── Block / unblock ────────────────────────────────────────────

    pub fn block_ip(&self, ip: &str, direction: &str) -> (bool, String) {
        if let Err(why) = Self::blockable(ip) {
            return (false, why);
        }
        let mut results = Vec::new();
        if direction == "in" || direction == "both" {
            results.push(("inbound", self.add_rule(ip, "in")));
        }
        if direction == "out" || direction == "both" {
            results.push(("outbound", self.add_rule(ip, "out")));
        }
        let all_ok = results.iter().all(|(_, (ok, _))| *ok);
        let msgs: Vec<String> = results.iter()
            .map(|(dir, (_, msg))| format!("{}: {}", dir, msg))
            .collect();
        (all_ok, msgs.join("; "))
    }

    /// Block OUTBOUND traffic to `ip` for one executable only (Zero-Trust
    /// per-app egress). The netsh rule carries `program=<path>`, so other apps
    /// can still reach the address — policy blocks used to add a machine-wide
    /// rule, so one Enforce policy on e.g. notepad.exe firewalled a shared CDN
    /// IP for every program on the PC.
    pub fn block_ip_for_program(&self, ip: &str, program: &str) -> (bool, String) {
        if let Err(why) = Self::blockable(ip) {
            return (false, why);
        }
        if program.is_empty() || !std::path::Path::new(program).is_absolute() {
            return (false, format!("per-app block needs the executable's full path (got {:?})", program));
        }
        let name = format!("{}block_{}_out{}", RULE_PREFIX, ip, app_tag(program));
        let (ok, msg) = self.add_named_rule(&name, "out", ip, Some(program));
        (ok, format!("outbound for {}: {}", exe_name(program), msg))
    }

    /// Network jail (FREEZE, INTELLIGENCE_BATCH2 A1): block ALL traffic in and
    /// out for one executable. Other programs are unaffected; THAW removes it.
    pub fn jail_program(&self, program: &str) -> (bool, String) {
        if program.is_empty() || !std::path::Path::new(program).is_absolute() {
            return (false, format!("a network jail needs the executable's full path (got {:?})", program));
        }
        let base = jail_rule_base(program);
        let (ok_o, m_o) = self.add_program_rule(&format!("{}_out", base), "out", program);
        let (ok_i, m_i) = self.add_program_rule(&format!("{}_in", base), "in", program);
        (ok_o && ok_i, format!("{} out: {}; in: {}", exe_name(program), m_o, m_i))
    }

    /// Lift a network jail (both rules). A rule already gone counts as lifted.
    pub fn unjail_program(&self, program: &str) -> (bool, String) {
        let base = jail_rule_base(program);
        let (ok_o, m_o) = self.delete_rule(&format!("{}_out", base));
        let (ok_i, m_i) = self.delete_rule(&format!("{}_in", base));
        let gone = |ok: bool, m: &str| ok || m.to_ascii_lowercase().contains("no rules match");
        (gone(ok_o, &m_o) && gone(ok_i, &m_i), format!("{} out: {}; in: {}", exe_name(program), m_o, m_i))
    }

    pub fn unblock_ip(&self, ip: &str) -> (bool, String) {
        // Same validation as block_ip: only real, blockable addresses ever get a
        // rule, so anything else has nothing to delete (and must not reach netsh).
        if let Err(why) = Self::blockable(ip) {
            return (false, why);
        }
        let (ok1, m1) = self.delete_rule(&format!("{}block_{}_in", RULE_PREFIX, ip));
        let (ok2, m2) = self.delete_rule(&format!("{}block_{}_out", RULE_PREFIX, ip));
        // Per-app (Zero-Trust) rules for this IP carry an app tag in their
        // name, so find them in the live rule list.
        let mut app_removed = 0usize;
        for rule in self.list_rules() {
            if parse_rule_name(&rule).map_or(false, |(rip, app)| rip == ip && app.is_some())
                && self.delete_rule(&rule).0
            {
                app_removed += 1;
            }
        }
        let mut msg = format!("in: {}; out: {}", m1, m2);
        if app_removed > 0 { msg.push_str(&format!("; {} per-app rule(s) removed", app_removed)); }
        (ok1 || ok2 || app_removed > 0, msg)
    }

    // ── Kick (terminate) connection ────────────────────────────────

    #[cfg(windows)]
    pub fn kick_connection(
        &self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> (bool, String) {
        if remote_ip.contains(':') {
            self.kick_connection_v6(local_ip, local_port, remote_ip, remote_port)
        } else {
            self.kick_connection_v4(local_ip, local_port, remote_ip, remote_port)
        }
    }

    #[cfg(windows)]
    fn kick_connection_v4(
        &self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> (bool, String) {
        let local_addr: Ipv4Addr = match local_ip.parse() {
            Ok(a) => a,
            Err(e) => return (false, format!("Invalid local IP: {}", e)),
        };
        let remote_addr: Ipv4Addr = match remote_ip.parse() {
            Ok(a) => a,
            Err(e) => return (false, format!("Invalid remote IP: {}", e)),
        };

        let mut row = MibTcpRow {
            state:       DELETE_TCB,
            local_addr:  u32::from_ne_bytes(local_addr.octets()),
            local_port:  0,
            remote_addr: u32::from_ne_bytes(remote_addr.octets()),
            remote_port: 0,
        };

        // Port encoding: Windows expects network byte order in a DWORD.
        row.local_port  = (local_port as u32).swap_bytes() >> 16;
        row.remote_port = (remote_port as u32).swap_bytes() >> 16;

        let ret = unsafe { SetTcpEntry(&mut row) };
        Self::interpret_tcp_error(ret)
    }

    #[cfg(windows)]
    fn kick_connection_v6(
        &self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> (bool, String) {
        // Strip zone ID (e.g. "fe80::1%eth0" → "fe80::1")
        let local_stripped  = local_ip.split('%').next().unwrap_or(local_ip);
        let remote_stripped = remote_ip.split('%').next().unwrap_or(remote_ip);

        let local_v6: Ipv6Addr = match local_stripped.parse() {
            Ok(a) => a,
            Err(e) => return (false, format!("Invalid local IPv6: {}", e)),
        };
        let remote_v6: Ipv6Addr = match remote_stripped.parse() {
            Ok(a) => a,
            Err(e) => return (false, format!("Invalid remote IPv6: {}", e)),
        };

        // If these are IPv4-mapped IPv6 addresses (::ffff:a.b.c.d), extract the
        // IPv4 part and use SetTcpEntry — the OS may have registered it that way.
        if let (Some(local_v4), Some(remote_v4)) = (local_v6.to_ipv4_mapped(), remote_v6.to_ipv4_mapped()) {
            let mut row = MibTcpRow {
                state:       DELETE_TCB,
                local_addr:  u32::from_ne_bytes(local_v4.octets()),
                local_port:  0,
                remote_addr: u32::from_ne_bytes(remote_v4.octets()),
                remote_port: 0,
            };
            row.local_port  = (local_port as u32).swap_bytes() >> 16;
            row.remote_port = (remote_port as u32).swap_bytes() >> 16;
            let ret = unsafe { SetTcpEntry(&mut row) };
            return Self::interpret_tcp_error(ret);
        }

        // Pure IPv6 — Windows does not expose a public SetTcp6Entry API.
        // Direct RST injection is not available. The firewall block path
        // (kick_and_block) will handle these via netsh.
        (false, format!(
            "Direct IPv6 TCP kill not supported by Windows. Use Block to drop traffic from {}.",
            remote_stripped
        ))
    }

    #[cfg(windows)]
    fn interpret_tcp_error(ret: u32) -> (bool, String) {
        match ret {
            0  => (true,  "Connection terminated".to_string()),
            5  => (false, "Access denied \u{2014} run as administrator".to_string()),
            65 => (false, "Connection not found (may have already closed)".to_string()),
            _  => (false, format!("SetTcp(6)Entry error code {}", ret)),
        }
    }

    #[cfg(not(windows))]
    pub fn kick_connection(
        &self, _local_ip: &str, _local_port: u16,
        _remote_ip: &str, _remote_port: u16,
    ) -> (bool, String) {
        (false, "Connection termination requires Windows".to_string())
    }

    pub fn kick_and_block(
        &self,
        local_ip: &str, local_port: u16,
        remote_ip: &str, remote_port: u16,
    ) -> (bool, String) {
        let (kick_ok, kick_msg) = self.kick_connection(
            local_ip, local_port, remote_ip, remote_port);
        let (block_ok, block_msg) = self.block_ip(remote_ip, "both");
        (kick_ok && block_ok, format!("Kick: {} | Block: {}", kick_msg, block_msg))
    }

    // ── Rule management ────────────────────────────────────────────

    pub fn list_rules(&self) -> Vec<String> {
        let output = match quiet_command("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=all"])
            .output()
        {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout.lines()
            .filter(|line| line.starts_with("Rule Name:") && line.contains(RULE_PREFIX))
            .filter_map(|line| line.split_once(':').map(|(_, v)| v.trim().to_string()))
            .collect()
    }

    pub fn clear_all_rules(&self) -> (bool, String) {
        let rules = self.list_rules();
        if rules.is_empty() {
            return (true, "No rules to remove".to_string());
        }
        let total = rules.len();
        let failed: Vec<_> = rules.iter()
            .filter(|r| !self.delete_rule(r).0)
            .collect();
        if !failed.is_empty() {
            (false, format!("Failed to remove {} of {} rules", failed.len(), total))
        } else {
            (true, format!("Removed {} rules", total))
        }
    }

    // ── Internal helpers ───────────────────────────────────────────

    /// Refuse targets that must never be firewalled: unparsable strings,
    /// loopback, unspecified and multicast addresses. (A SOAR playbook or
    /// tripwire acting on a 127.0.0.1 "hit" could otherwise block loopback.)
    fn blockable(ip: &str) -> Result<(), String> {
        let norm = crate::utils::net::normalize_ip(ip);
        match norm.parse::<std::net::IpAddr>() {
            Ok(a) if a.is_loopback() || a.is_unspecified() || a.is_multicast() =>
                Err(format!("refusing to block special address {}", ip)),
            Ok(_) => Ok(()),
            Err(_) => Err(format!("not an IP address: {:?}", ip)),
        }
    }

    fn add_rule(&self, ip: &str, direction: &str) -> (bool, String) {
        let tag = if direction == "in" { "in" } else { "out" };
        let name = format!("{}block_{}_{}", RULE_PREFIX, ip, tag);
        self.add_named_rule(&name, tag, ip, None)
    }

    fn add_named_rule(&self, name: &str, dir: &str, ip: &str, program: Option<&str>) -> (bool, String) {
        // Idempotent: netsh happily adds a second rule with the same name, so
        // repeated blocks (auto-block per connection, re-clicks) piled up
        // duplicates. Drop any existing copy first (a miss is fine).
        let _ = self.delete_rule(name);
        let mut args: Vec<String> = vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name={}", name),
            format!("dir={}", dir),
            "action=block".into(),
            format!("remoteip={}", ip),
            "protocol=any".into(),
            "enable=yes".into(),
        ];
        // std::process quotes an argument containing spaces as a whole
        // ("program=C:\Program Files\…"), which netsh accepts.
        if let Some(p) = program { args.push(format!("program={}", p)); }
        match quiet_command("netsh")
            .args(&args)
            .output()
        {
            Ok(o) if o.status.success() => (true, "Rule added".to_string()),
            Ok(o) => {
                let msg = String::from_utf8_lossy(&o.stderr);
                let msg = if msg.is_empty() { String::from_utf8_lossy(&o.stdout) } else { msg };
                (false, msg.trim().to_string())
            }
            Err(e) => (false, e.to_string()),
        }
    }

    /// A block rule for every address, scoped to one program.
    fn add_program_rule(&self, name: &str, dir: &str, program: &str) -> (bool, String) {
        let _ = self.delete_rule(name);
        let args: Vec<String> = vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name={}", name),
            format!("dir={}", dir),
            "action=block".into(),
            "protocol=any".into(),
            "enable=yes".into(),
            format!("program={}", program),
        ];
        match quiet_command("netsh").args(&args).output() {
            Ok(o) if o.status.success() => (true, "Rule added".to_string()),
            Ok(o) => {
                let msg = String::from_utf8_lossy(&o.stderr);
                let msg = if msg.is_empty() { String::from_utf8_lossy(&o.stdout) } else { msg };
                (false, msg.trim().to_string())
            }
            Err(e) => (false, e.to_string()),
        }
    }

    // ── Doors (EXPOSURE fixes, core::door_fix) ─────────────────────

    /// Close a door: its inbound block rules for `scope` (idempotent — an
    /// existing copy of each rule is replaced, never duplicated).
    pub fn close_door(&self, t: &crate::core::door_fix::Target, scope: crate::core::door_fix::Scope) -> (bool, String) {
        let specs = crate::core::door_fix::rules(t, scope);
        if specs.is_empty() { return (false, "nothing to close".into()); }
        let mut all_ok = true;
        let mut msgs = Vec::new();
        for s in &specs {
            let _ = self.delete_rule(&s.name);
            let (ok, m) = Self::netsh(&s.add_args());
            all_ok &= ok;
            msgs.push(format!("{} {}: {}", s.protocol, s.ports, m));
        }
        (all_ok, msgs.join("; "))
    }

    /// Reopen a door: remove its rules for `scope`. A rule already gone counts
    /// as removed.
    pub fn open_door(&self, t: &crate::core::door_fix::Target, scope: crate::core::door_fix::Scope) -> (bool, String) {
        let mut removed = 0;
        let mut failed = Vec::new();
        for name in crate::core::door_fix::rule_names(t, scope) {
            let (ok, m) = self.delete_rule(&name);
            if ok { removed += 1; }
            else if !m.to_ascii_lowercase().contains("no rules match") { failed.push(m); }
        }
        if failed.is_empty() { (true, format!("{} rule(s) removed", removed)) }
        else { (false, failed.join("; ")) }
    }

    fn netsh(args: &[String]) -> (bool, String) {
        match quiet_command("netsh").args(args).output() {
            Ok(o) if o.status.success() => (true, "Rule added".to_string()),
            Ok(o) => {
                let msg = String::from_utf8_lossy(&o.stderr);
                let msg = if msg.is_empty() { String::from_utf8_lossy(&o.stdout) } else { msg };
                (false, msg.trim().to_string())
            }
            Err(e) => (false, e.to_string()),
        }
    }

    fn delete_rule(&self, rule_name: &str) -> (bool, String) {
        match quiet_command("netsh")
            .args([
                "advfirewall", "firewall", "delete", "rule",
                &format!("name={}", rule_name),
            ])
            .output()
        {
            Ok(o) if o.status.success() => (true, "Rule removed".to_string()),
            Ok(o) => {
                let msg = String::from_utf8_lossy(&o.stderr);
                let msg = if msg.is_empty() { String::from_utf8_lossy(&o.stdout) } else { msg };
                (false, msg.trim().to_string())
            }
            Err(e) => (false, e.to_string()),
        }
    }
}

// ── Rule naming ────────────────────────────────────────────────────

/// Executable file name of a path (for display).
fn exe_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

/// `_app-<exe>-<hash6>` suffix identifying a per-app rule: a readable exe name
/// (sanitized to `[A-Za-z0-9._-]`) plus a short FNV-1a hash of the full
/// lowercased path so two different `app.exe`s never share a rule name.
fn app_tag(program: &str) -> String {
    let mut h: u32 = 0x811c9dc5;
    for b in program.to_lowercase().bytes() { h ^= b as u32; h = h.wrapping_mul(0x01000193); }
    let exe: String = exe_name(program).chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .take(40).collect();
    format!("_app-{}-{:06x}", exe, h & 0xFF_FFFF)
}

/// `ThoughtSlayer_jail_app-<exe>-<hash6>` — the base of a program's two jail
/// rules (`_in` / `_out`). Never parses as an IP block rule.
pub fn jail_rule_base(program: &str) -> String {
    format!("{}jail{}", RULE_PREFIX, app_tag(program))
}

/// Parse a ThoughtSlayer rule name into (ip, Some(exe) for per-app rules).
/// Forms: `ThoughtSlayer_block_<ip>_<in|out>` and
///        `ThoughtSlayer_block_<ip>_out_app-<exe>-<hash6>`.
pub fn parse_rule_name(rule: &str) -> Option<(String, Option<String>)> {
    let rest = rule.strip_prefix("ThoughtSlayer_block_")?;
    let (base, app) = match rest.find("_app-") {
        Some(i) => {
            let tag = &rest[i + 5..];
            let exe = tag.rfind('-').map(|j| tag[..j].to_string()).unwrap_or_else(|| tag.to_string());
            (&rest[..i], Some(exe))
        }
        None => (rest, None),
    };
    let us = base.rfind('_')?;
    let dir = &base[us + 1..];
    if dir != "in" && dir != "out" { return None; }
    Some((base[..us].to_string(), app))
}

// ── Background firewall worker ─────────────────────────────────────

/// Why a firewall change was requested. Carried through the worker so the UI
/// can word the completion alert exactly as the old synchronous code did.
#[derive(Debug, Clone)]
pub enum FwOrigin {
    /// Table / map / toast context-menu action.
    Manual,
    /// Table "Kick & Block": the kick already ran inline (fast syscall).
    KickAndBlock { kick_ok: bool, kick_msg: String },
    /// SOAR playbook action (completion is written to the SOAR audit log).
    Soar { playbook: String },
    /// Deception tripwire auto-block.
    Tripwire,
    /// Process-policy / Zero-Trust auto-block (kick already ran inline).
    Policy { zero_trust: bool, kick_msg: String },
    /// Unblock button in the ALERTS-tab firewall rule viewer.
    RuleViewer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FwOp {
    Block,
    Unblock,
    /// Remove EVERY ThoughtSlayer-managed rule (machine-wide and per-app).
    ClearAll,
    /// Network jail for one program (`FwJob::program`): all traffic, in + out.
    Jail,
    /// Lift a program's network jail.
    Unjail,
    /// Close a door (EXPOSURE): inbound block rules for `FwJob::door`.
    CloseDoor,
    /// Reopen a door: remove those rules.
    OpenDoor,
}

/// The door a `CloseDoor` / `OpenDoor` job is about.
#[derive(Debug, Clone)]
pub struct DoorJob {
    pub target: crate::core::door_fix::Target,
    pub scope:  crate::core::door_fix::Scope,
}

#[derive(Debug, Clone)]
pub struct FwJob {
    pub op:     FwOp,
    pub ip:     String,
    /// Block only this executable's outbound traffic (Zero-Trust per-app).
    /// None = machine-wide in + out rules.
    pub program: Option<String>,
    pub origin: FwOrigin,
    /// Door jobs only.
    pub door:   Option<DoorJob>,
}

impl FwJob {
    /// Dedup / bookkeeping key: the IP, plus the program for per-app blocks;
    /// the door and scope for door jobs.
    pub fn target_key(&self) -> String {
        if let Some(d) = &self.door { return format!("door|{}|{:?}", d.target.key, d.scope); }
        match &self.program {
            Some(p) => format!("{}|{}", self.ip, p.to_lowercase()),
            None => self.ip.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FwOutcome {
    pub job: FwJob,
    pub ok:  bool,
    pub msg: String,
}

/// Runs every `netsh` rule change on a dedicated thread.
///
/// Each block/unblock spawns `netsh` twice (in + out rule, ~100–300 ms each),
/// and they used to run on the UI thread — from `process_sniffer` for policy /
/// Zero-Trust auto-blocks (per matching connection), SOAR, tripwires and the
/// context menus — so a burst of blocked connections froze the window for
/// seconds. Jobs run in submission order.
///
/// Dedup is against the LAST queued operation per IP: a repeat Block while a
/// Block is still the newest request is dropped, but Block → Unblock → Block
/// queues all three (so the user's final intent wins).
///
/// Fails closed: if the worker thread cannot be spawned or has died, jobs
/// run synchronously on the caller (slow, but never silently skipped).
pub struct FirewallWorker {
    tx:       Option<std::sync::mpsc::Sender<FwJob>>,
    rx:       Option<std::sync::mpsc::Receiver<FwOutcome>>,
    /// ip → (newest queued op, jobs still outstanding for this ip)
    inflight: std::collections::HashMap<String, (FwOp, usize)>,
    /// Outcomes produced synchronously by the fallback path.
    sync_out: Vec<FwOutcome>,
}

impl FirewallWorker {
    pub fn spawn() -> Self {
        let (job_tx, job_rx) = std::sync::mpsc::channel::<FwJob>();
        let (out_tx, out_rx) = std::sync::mpsc::channel::<FwOutcome>();
        let spawned = std::thread::Builder::new()
            .name("firewall_worker".into())
            .spawn(move || {
                let fw = FirewallManager::new();
                for job in job_rx {
                    let (ok, msg) = Self::run(&fw, &job);
                    if out_tx.send(FwOutcome { job, ok, msg }).is_err() {
                        break; // UI side dropped — app is exiting
                    }
                    crate::utils::wake::wake(); // the user is waiting on this result
                }
            });
        let (tx, rx) = match spawned {
            Ok(_) => (Some(job_tx), Some(out_rx)),
            Err(e) => {
                log::error!("firewall worker could not start ({e}); running netsh synchronously");
                (None, None)
            }
        };
        Self { tx, rx, inflight: std::collections::HashMap::new(), sync_out: Vec::new() }
    }

    fn run(fw: &FirewallManager, job: &FwJob) -> (bool, String) {
        match (job.op, &job.program) {
            (FwOp::Block, Some(p)) => fw.block_ip_for_program(&job.ip, p),
            (FwOp::Block, None)    => fw.block_ip(&job.ip, "both"),
            (FwOp::Unblock, _)     => fw.unblock_ip(&job.ip),
            (FwOp::ClearAll, _)    => fw.clear_all_rules(),
            (FwOp::Jail, Some(p))  => fw.jail_program(p),
            (FwOp::Unjail, Some(p)) => fw.unjail_program(p),
            (FwOp::Jail | FwOp::Unjail, None) => (false, "no program given".to_string()),
            (FwOp::CloseDoor | FwOp::OpenDoor, _) => match &job.door {
                Some(d) if job.op == FwOp::CloseDoor => fw.close_door(&d.target, d.scope),
                Some(d) => fw.open_door(&d.target, d.scope),
                None => (false, "no door given".to_string()),
            },
        }
    }

    /// Queue a machine-wide job. Returns false (and queues nothing) if the
    /// newest pending request for this target is already the same operation.
    pub fn submit(&mut self, op: FwOp, ip: &str, origin: FwOrigin) -> bool {
        self.submit_job(FwJob { op, ip: ip.to_string(), program: None, origin, door: None })
    }

    /// Queue removal of every ThoughtSlayer-managed rule.
    pub fn submit_clear_all(&mut self, origin: FwOrigin) -> bool {
        self.submit_job(FwJob { op: FwOp::ClearAll, ip: String::new(), program: None, origin, door: None })
    }

    /// Queue a network jail / its removal for one program (FREEZE / THAW).
    pub fn submit_program_op(&mut self, op: FwOp, program: &str, origin: FwOrigin) -> bool {
        self.submit_job(FwJob { op, ip: String::new(), program: Some(program.to_string()), origin, door: None })
    }

    /// Queue a per-app outbound block (see `FirewallManager::block_ip_for_program`).
    pub fn submit_for_program(&mut self, ip: &str, program: &str, origin: FwOrigin) -> bool {
        self.submit_job(FwJob { op: FwOp::Block, ip: ip.to_string(),
                                program: Some(program.to_string()), origin, door: None })
    }

    /// Queue closing (`FwOp::CloseDoor`) or reopening (`FwOp::OpenDoor`) a door.
    pub fn submit_door(&mut self, op: FwOp, target: crate::core::door_fix::Target,
                       scope: crate::core::door_fix::Scope, origin: FwOrigin) -> bool {
        self.submit_job(FwJob { op, ip: String::new(), program: None, origin, door: Some(DoorJob { target, scope }) })
    }

    fn submit_job(&mut self, job: FwJob) -> bool {
        let op = job.op;
        let key = job.target_key();
        if let Some((last, _)) = self.inflight.get(&key) {
            if *last == op { return false; }
        }
        let ip = key.as_str();
        let job = match &self.tx {
            Some(tx) => match tx.send(job) {
                Ok(()) => {
                    let e = self.inflight.entry(ip.to_string()).or_insert((op, 0));
                    e.0 = op;
                    e.1 += 1;
                    return true;
                }
                Err(std::sync::mpsc::SendError(job)) => {
                    // Worker died (panic) — fall back to synchronous from now on.
                    log::error!("firewall worker is gone; running netsh synchronously");
                    self.tx = None;
                    job
                }
            },
            None => job,
        };
        let (ok, msg) = Self::run(&FirewallManager::new(), &job);
        self.sync_out.push(FwOutcome { job, ok, msg });
        true
    }

    /// Whether `op` is the newest pending machine-wide request for `ip`.
    pub fn is_pending(&self, op: FwOp, ip: &str) -> bool {
        self.inflight.get(ip).map_or(false, |(last, _)| *last == op)
    }

    /// Jobs submitted but not yet drained.
    pub fn outstanding(&self) -> usize {
        self.inflight.values().map(|(_, n)| *n).sum()
    }

    /// Completed jobs since the last call (non-blocking).
    pub fn drain(&mut self) -> Vec<FwOutcome> {
        let mut out = std::mem::take(&mut self.sync_out);
        if let Some(rx) = &self.rx {
            while let Ok(o) = rx.try_recv() {
                let key = o.job.target_key();
                if let Some(e) = self.inflight.get_mut(&key) {
                    e.1 = e.1.saturating_sub(1);
                    if e.1 == 0 { self.inflight.remove(&key); }
                }
                out.push(o);
            }
        }
        out
    }

    /// Wait (up to `timeout`) for queued jobs to finish — used on quit so a
    /// SOAR / tripwire / policy block queued just before exit is still applied.
    /// Returns what completed.
    pub fn flush(&mut self, timeout: std::time::Duration) -> Vec<FwOutcome> {
        let deadline = std::time::Instant::now() + timeout;
        let mut out = self.drain();
        while self.outstanding() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(25));
            out.extend(self.drain());
        }
        out
    }
}

#[cfg(test)]
mod worker_tests {
    use super::*;

    #[test]
    fn rule_names_round_trip() {
        assert_eq!(parse_rule_name("ThoughtSlayer_block_1.2.3.4_in"), Some(("1.2.3.4".into(), None)));
        assert_eq!(parse_rule_name("ThoughtSlayer_block_2001:db8::1_out"), Some(("2001:db8::1".into(), None)));
        let tag = app_tag(r"C:\Program Files\My App\my app.exe");
        let name = format!("ThoughtSlayer_block_5.6.7.8_out{}", tag);
        assert_eq!(parse_rule_name(&name), Some(("5.6.7.8".into(), Some("my_app.exe".into()))));
        assert_ne!(app_tag(r"C:\a\app.exe"), app_tag(r"C:\b\app.exe"), "same exe name, different path");
        assert_eq!(parse_rule_name("SomethingElse_block_1.2.3.4_in"), None);
        assert_eq!(parse_rule_name("ThoughtSlayer_block_1.2.3.4_sideways"), None);
        // Jail rules never read as IP blocks (the rule viewer lists IPs).
        let jail = jail_rule_base(r"C:\Users\a\AppData\Local\Temp\evil app.exe");
        assert!(jail.starts_with("ThoughtSlayer_jail_app-evil_app.exe-"), "{jail}");
        assert_eq!(parse_rule_name(&format!("{jail}_out")), None);
    }

    /// Uses an address netsh would never be asked about: `blockable` rejects
    /// loopback before any process is spawned, so this runs unelevated and
    /// exercises the full submit → worker → drain round trip + dedup.
    #[test]
    fn worker_round_trip_and_dedup() {
        let mut w = FirewallWorker::spawn();
        assert!(w.submit(FwOp::Block, "127.0.0.1", FwOrigin::Manual));
        // In-flight entries clear only on drain(), so this is deterministic.
        assert!(w.is_pending(FwOp::Block, "127.0.0.1"));
        let mut got = Vec::new();
        for _ in 0..200 {
            got.extend(w.drain());
            if !got.is_empty() { break; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(got.len(), 1);
        assert!(!got[0].ok, "loopback must be refused");
        assert!(got[0].msg.contains("refusing"));
        assert!(!w.is_pending(FwOp::Block, "127.0.0.1"));
        // Dedup: two identical submissions before draining → one job.
        let mut w2 = FirewallWorker::spawn();
        assert!(w2.submit(FwOp::Block, "::1", FwOrigin::Tripwire));
        assert!(!w2.submit(FwOp::Block, "::1", FwOrigin::Tripwire), "duplicate must be rejected");
        assert!(!w2.is_pending(FwOp::Unblock, "::1"), "pending state is per operation");
        // Block → Unblock → Block: the final Block must be accepted (dedup is
        // against the newest queued op only).
        let mut w3 = FirewallWorker::spawn();
        assert!(w3.submit(FwOp::Block, "127.0.0.2", FwOrigin::Manual));
        assert!(w3.submit(FwOp::Unblock, "127.0.0.2", FwOrigin::Manual));
        assert!(w3.submit(FwOp::Block, "127.0.0.2", FwOrigin::Manual));
        assert_eq!(w3.outstanding(), 3);
        let done = w3.flush(std::time::Duration::from_secs(20));
        assert_eq!(done.len(), 3);
        assert_eq!(w3.outstanding(), 0);
    }
}
