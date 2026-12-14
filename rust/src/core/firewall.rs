//! Blocks and TCP connection termination.
//!
//! Uses:
//!   - the Windows Filtering Platform (`core::wfp`) — address and program
//!     blocks; automatic ones end with the app, the user's stay
//!   - netsh advfirewall — doors (port rules), rules made by earlier versions,
//!     and the fallback when the filtering engine refuses
//!
//! An automatic block never takes the place of a lasting one of the same name.
//!   - SetTcpEntry (iphlpapi.dll) — kill live TCP connections
//!
//! All rules prefixed with "ThoughtSlayer_" for safe cleanup.

use std::net::{Ipv4Addr, Ipv6Addr};
use crate::core::wfp::{self, Added, Life};
use crate::utils::proc::quiet_command;

const RULE_PREFIX: &str = "ThoughtSlayer_";

/// Words in a block's result that the app reads back.
const UNTIL_CLOSE: &str = "until ThoughtSlayer closes";
const STAYS: &str = "stays until lifted";
const ALREADY_LASTING: &str = "your block already covers it";

/// The block ends with the app. False if any part of it was added as a
/// Windows Firewall rule, which stays.
pub fn is_temporary(msg: &str) -> bool { msg.contains(UNTIL_CLOSE) && !msg.contains(STAYS) }

/// An automatic block found your lasting one there and left it in charge.
pub fn kept_lasting(msg: &str) -> bool { msg.contains(ALREADY_LASTING) }

/// ThoughtSlayer's rule names in `netsh … show rule name=all` output.
/// netsh prints its labels in Windows' language ("Rule Name:", "Regelname:",
/// "Nom de la règle :"), so the label is not read: a rule line is any line
/// whose value, after the first colon, starts with our prefix. (Matching the
/// English label found nothing elsewhere: "remove all rules" then reported
/// success with every rule still in force.)
fn rule_names_from(stdout: &str) -> Vec<String> {
    stdout.lines()
        .filter_map(|line| line.split_once(':').map(|(_, v)| v.trim()))
        .filter(|v| v.starts_with(RULE_PREFIX))
        .map(str::to_string)
        .collect()
}

/// Are all these rules gone? Each is `(name, delete succeeded)`; `live` is the
/// current rule list, None when it couldn't be read.
fn all_gone(rules: &[(&String, bool)], live: Option<&[String]>) -> bool {
    rules.iter().all(|(name, deleted)| {
        *deleted || live.map_or(false, |l| !l.iter().any(|r| r.eq_ignore_ascii_case(name)))
    })
}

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
        self.block_ip_as(ip, direction, Life::Persistent)
    }

    /// `block_ip` with a lifetime: `Life::Session` for blocks the app makes on
    /// its own, so a mistake can't outlive it.
    pub fn block_ip_as(&self, ip: &str, direction: &str, life: Life) -> (bool, String) {
        if let Err(why) = Self::blockable(ip) {
            return (false, why);
        }
        let mut results = Vec::new();
        if direction == "in" || direction == "both" {
            results.push(("inbound", self.add_rule(ip, "in", life)));
        }
        if direction == "out" || direction == "both" {
            results.push(("outbound", self.add_rule(ip, "out", life)));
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
    pub fn block_ip_for_program(&self, ip: &str, program: &str, life: Life) -> (bool, String) {
        if let Err(why) = Self::blockable(ip) {
            return (false, why);
        }
        if program.is_empty() || !std::path::Path::new(program).is_absolute() {
            return (false, format!("per-app block needs the executable's full path (got {:?})", program));
        }
        let name = format!("{}block_{}_out{}", RULE_PREFIX, ip, app_tag(program));
        let (ok, msg) = self.add_named_rule(&name, "out", ip, Some(program), life);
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

    /// "Block this program": the same two rules as a jail, under their own
    /// names, so a FREEZE / THAW of the same program never lifts the block.
    pub fn block_program(&self, program: &str) -> (bool, String) {
        if program.is_empty() || !std::path::Path::new(program).is_absolute() {
            return (false, format!("blocking a program needs its full path (got {:?})", program));
        }
        let base = program_block_rule_base(program);
        let (ok_o, m_o) = self.add_program_rule(&format!("{}_out", base), "out", program);
        let (ok_i, m_i) = self.add_program_rule(&format!("{}_in", base), "in", program);
        (ok_o && ok_i, format!("{} out: {}; in: {}", exe_name(program), m_o, m_i))
    }

    /// Lift a program block (both rules). A rule already gone counts as lifted.
    pub fn unblock_program(&self, program: &str) -> (bool, String) {
        self.lift_program_rules(&program_block_rule_base(program), program)
    }

    /// Lift a network jail (both rules). A rule already gone counts as lifted.
    pub fn unjail_program(&self, program: &str) -> (bool, String) {
        self.lift_program_rules(&jail_rule_base(program), program)
    }

    /// Delete a program's `_out` / `_in` rules; lifted when neither is left.
    fn lift_program_rules(&self, base: &str, program: &str) -> (bool, String) {
        let names = [format!("{}_out", base), format!("{}_in", base)];
        let (ok_o, m_o) = self.delete_rule(&names[0]);
        let (ok_i, m_i) = self.delete_rule(&names[1]);
        let gone = (ok_o && ok_i)
            || all_gone(&[(&names[0], ok_o), (&names[1], ok_i)], self.try_list_rules().as_deref());
        (gone, format!("{} out: {}; in: {}", exe_name(program), m_o, m_i))
    }

    pub fn unblock_ip(&self, ip: &str) -> (bool, String) {
        // Same validation as block_ip: only real, blockable addresses ever get a
        // rule, so anything else has nothing to delete (and must not reach netsh).
        if let Err(why) = Self::blockable(ip) {
            return (false, why);
        }
        let (ok_wide, mut msg) = self.unblock_ip_wide(ip);
        // Per-app (Zero-Trust) rules for this IP carry an app tag in their
        // name, so find them in the live rule list.
        let Some(live) = self.try_list_rules() else {
            msg.push_str("; couldn't check for per-app rules");
            return (false, msg);
        };
        let (mut removed, mut left) = (0usize, 0usize);
        for rule in live {
            if parse_rule_name(&rule).map_or(false, |(rip, app)| rip == ip && app.is_some()) {
                if self.delete_rule(&rule).0 { removed += 1; } else { left += 1; }
            }
        }
        if removed > 0 { msg.push_str(&format!("; {} per-app rule(s) removed", removed)); }
        if left > 0 { msg.push_str(&format!("; {} per-app rule(s) still there", left)); }
        (ok_wide && left == 0, msg)
    }

    /// Remove only the address-wide in/out rules for `ip`; per-app
    /// (Zero-Trust) rules for it stay. The undo of a fresh address block.
    /// Lifted only when neither direction is left.
    pub fn unblock_ip_wide(&self, ip: &str) -> (bool, String) {
        if let Err(why) = Self::blockable(ip) {
            return (false, why);
        }
        let names = [format!("{}block_{}_in", RULE_PREFIX, ip), format!("{}block_{}_out", RULE_PREFIX, ip)];
        let (ok1, m1) = self.delete_rule(&names[0]);
        let (ok2, m2) = self.delete_rule(&names[1]);
        let gone = (ok1 && ok2)
            || all_gone(&[(&names[0], ok1), (&names[1], ok2)], self.try_list_rules().as_deref());
        // Nothing to delete is lifted too (an automatic block ends with the
        // app, so its timed removal can arrive after it is already gone).
        if gone && !ok1 && !ok2 {
            return (true, "no block was left to remove".to_string());
        }
        (gone, format!("in: {}; out: {}", m1, m2))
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

    /// Every ThoughtSlayer block, from both places, as far as each can be read.
    pub fn list_rules(&self) -> Vec<String> {
        let mut all = self.netsh_rules().unwrap_or_default();
        all.extend(wfp::names().unwrap_or_default());
        all.sort();
        all.dedup();
        all
    }

    /// Both lists, or None when either can't be read — which must never be
    /// taken to mean "there are none".
    fn try_list_rules(&self) -> Option<Vec<String>> {
        let mut all = self.netsh_rules()?;
        all.extend(wfp::names().ok()?);
        Some(all)
    }

    /// How many ThoughtSlayer rules there are; None when either list can't
    /// be read.
    pub fn rule_count(&self) -> Option<usize> { self.try_list_rules().map(|r| r.len()) }

    fn netsh_rules(&self) -> Option<Vec<String>> {
        let output = quiet_command("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=all"])
            .output()
            .ok()?;
        output.status.success().then(|| rule_names_from(&String::from_utf8_lossy(&output.stdout)))
    }

    /// Remove every ThoughtSlayer rule. Success only when the lists were read
    /// and nothing of ours is left in them.
    pub fn clear_all_rules(&self) -> (bool, String) {
        let netsh = self.netsh_rules();
        let filters = wfp::names();
        let unread = netsh.is_none() || filters.is_err();
        let netsh = netsh.unwrap_or_default();
        let filters = filters.unwrap_or_default();
        let mut all: Vec<&String> = netsh.iter().chain(filters.iter()).collect();
        all.sort();
        all.dedup();
        let total = all.len();
        if total == 0 {
            return if unread { (false, "Couldn't read the block list, so nothing was removed".to_string()) }
                   else { (true, "No rules to remove".to_string()) };
        }
        // One pass over the filters; netsh only for the rules it really holds.
        if !filters.is_empty() { let _ = wfp::delete_many(&filters); }
        for rule in &netsh { let _ = self.delete_netsh_rule(rule); }
        match self.try_list_rules() {
            None => (false, "Removal was asked for, but the list can't be read to confirm it".to_string()),
            Some(left) if left.is_empty() => (true, format!("Removed {} rules", total)),
            Some(left) => (false, format!("{} of {} rules are still there", left.len(), total)),
        }
    }

    /// Lift a program block or network jail by its rules' base name — for the
    /// rule list, which knows the names but not the program's full path.
    pub fn lift_rules(&self, base: &str) -> (bool, String) {
        match program_rule(&format!("{base}_out")) {
            Some(r) => self.lift_program_rules(base, &r.exe),
            None => (false, "not a ThoughtSlayer program rule".to_string()),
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

    fn add_rule(&self, ip: &str, direction: &str, life: Life) -> (bool, String) {
        let tag = if direction == "in" { "in" } else { "out" };
        let name = format!("{}block_{}_{}", RULE_PREFIX, ip, tag);
        self.add_named_rule(&name, tag, ip, None, life)
    }

    /// A filtering-platform block, or (if the engine refuses) a netsh rule,
    /// which lasts until lifted whatever was asked, and says so.
    fn filter_or_netsh(&self, spec: wfp::Spec, life: Life, netsh_args: Vec<String>) -> (bool, String) {
        let kept = || (true, format!("Already blocked \u{2014} {}", ALREADY_LASTING));
        // A lasting rule netsh holds (the fallback's, or an earlier version's)
        // stays in charge: a session block beside it would only get a lift
        // promised that removes it too.
        if life == Life::Session && self.netsh_rule_exists(spec.name) { return kept(); }
        let refused = match wfp::add(&spec, life) {
            Ok(Added::AlreadyLasting) => return kept(),
            Ok(Added::New) => return (true, match life {
                Life::Session => format!("Blocked ({})", UNTIL_CLOSE),
                Life::Persistent => "Blocked".to_string(),
            }),
            Err(e) => e,
        };
        // netsh adds a second rule under one name rather than replacing it.
        let _ = self.delete_netsh_rule(spec.name);
        let (ok, msg) = Self::netsh(&netsh_args);
        if ok { (true, format!("Added as a Windows Firewall rule that {} ({})", STAYS, refused)) }
        else { (false, format!("{}; {}", refused, msg)) }
    }

    fn netsh_rule_exists(&self, name: &str) -> bool {
        quiet_command("netsh").args(["advfirewall", "firewall", "show", "rule", &format!("name={}", name)])
            .output().map_or(false, |o| o.status.success())
    }

    fn add_named_rule(&self, name: &str, dir: &str, ip: &str, program: Option<&str>, life: Life) -> (bool, String) {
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
        let Ok(addr) = crate::utils::net::normalize_ip(ip).parse() else { return (false, format!("not an IP address: {:?}", ip)) };
        let spec = wfp::Spec { name, outbound: dir == "out", ip: Some(addr), program };
        self.filter_or_netsh(spec, life, args)
    }

    /// A block rule for every address, scoped to one program.
    fn add_program_rule(&self, name: &str, dir: &str, program: &str) -> (bool, String) {
        let args: Vec<String> = vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name={}", name),
            format!("dir={}", dir),
            "action=block".into(),
            "protocol=any".into(),
            "enable=yes".into(),
            format!("program={}", program),
        ];
        let spec = wfp::Spec { name, outbound: dir == "out", ip: None, program: Some(program) };
        self.filter_or_netsh(spec, Life::Persistent, args)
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
            let _ = self.delete_netsh_rule(&s.name);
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
        let mut failed: Vec<(String, String)> = Vec::new();
        for name in crate::core::door_fix::rule_names(t, scope) {
            let (ok, m) = self.delete_netsh_rule(&name);
            if ok { removed += 1; } else { failed.push((name, m)); }
        }
        // A delete that failed because there was nothing to delete is fine:
        // ask the rule list, since netsh's wording follows Windows' language.
        if !failed.is_empty() {
            if let Some(live) = self.netsh_rules() {
                failed.retain(|(name, _)| live.iter().any(|r| r.eq_ignore_ascii_case(name)));
            }
        }
        if failed.is_empty() { (true, format!("{} rule(s) removed", removed)) }
        else { (false, failed.into_iter().map(|(_, m)| m).collect::<Vec<_>>().join("; ")) }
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

    /// Remove a block of this name from both places. Done when something was
    /// removed and nothing refused; filters that couldn't be checked are a
    /// failure, whatever netsh said.
    fn delete_rule(&self, rule_name: &str) -> (bool, String) {
        let filters = wfp::delete(rule_name);
        let netsh = self.delete_netsh_rule(rule_name);
        match filters {
            Ok(n) if n > 0 => (true, "Block removed".to_string()),
            Err(e) => (false, e),
            _ => netsh,
        }
    }

    fn delete_netsh_rule(&self, rule_name: &str) -> (bool, String) {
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

/// `ThoughtSlayer_progblock_app-<exe>-<hash6>` — the base of a blocked
/// program's two rules (`_in` / `_out`).
pub fn program_block_rule_base(program: &str) -> String {
    format!("{}progblock{}", RULE_PREFIX, app_tag(program))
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

/// A program's block or network jail, read from a rule name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramRule {
    /// A network jail (FREEZE) rather than "Block this program".
    pub jail: bool,
    /// File name, sanitised as the rule name carries it.
    pub exe:  String,
    /// The two rules' shared name, without `_in` / `_out`.
    pub base: String,
}

/// `ThoughtSlayer_<progblock|jail>_app-<exe>-<hash6>_<in|out>`.
pub fn program_rule(rule: &str) -> Option<ProgramRule> {
    let base = rule.strip_suffix("_in").or_else(|| rule.strip_suffix("_out"))?;
    let rest = base.strip_prefix(RULE_PREFIX)?;
    let (jail, tag) = match (rest.strip_prefix("progblock_app-"), rest.strip_prefix("jail_app-")) {
        (Some(t), _) => (false, t),
        (_, Some(t)) => (true, t),
        _ => return None,
    };
    let (exe, hash) = tag.rsplit_once('-')?;
    if exe.is_empty() || hash.len() != 6 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    Some(ProgramRule { jail, exe: exe.to_string(), base: base.to_string() })
}

/// One entry per program block / jail in a rule list.
pub fn program_rules(rules: &[String]) -> Vec<ProgramRule> {
    let mut out: Vec<ProgramRule> = rules.iter().filter_map(|r| program_rule(r)).collect();
    out.sort_by(|a, b| (a.jail, &a.exe, &a.base).cmp(&(b.jail, &b.exe, &b.base)));
    out.dedup();
    out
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
    /// "Block this program" (a network jail without the pause): the alert
    /// names it as a block, not a freeze.
    ProgramBlock,
}

impl FwOrigin {
    /// A block the app makes on its own ends when the app does; one you asked
    /// for stays until you lift it.
    pub fn life(&self) -> Life {
        match self {
            FwOrigin::Soar { .. } | FwOrigin::Tripwire | FwOrigin::Policy { .. } => Life::Session,
            FwOrigin::Manual | FwOrigin::KickAndBlock { .. } | FwOrigin::RuleViewer | FwOrigin::ProgramBlock => Life::Persistent,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FwOp {
    Block,
    /// Remove every rule for the address: address-wide and per-app.
    Unblock,
    /// Remove only the address-wide rules (per-app ones stay).
    UnblockWide,
    /// Remove EVERY ThoughtSlayer-managed rule (machine-wide and per-app).
    ClearAll,
    /// Network jail for one program (`FwJob::program`): all traffic, in + out.
    Jail,
    /// Lift a program's network jail.
    Unjail,
    /// Block one program, in and out ("Block this program").
    BlockProgram,
    /// Lift that block.
    UnblockProgram,
    /// Lift a program block or jail from the rule list: `FwJob::program` holds
    /// the rules' base name, not a path.
    LiftRules,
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
            (FwOp::Block, Some(p)) => fw.block_ip_for_program(&job.ip, p, job.origin.life()),
            (FwOp::Block, None)    => fw.block_ip_as(&job.ip, "both", job.origin.life()),
            (FwOp::Unblock, _)     => fw.unblock_ip(&job.ip),
            (FwOp::UnblockWide, _) => fw.unblock_ip_wide(&job.ip),
            (FwOp::ClearAll, _)    => fw.clear_all_rules(),
            (FwOp::Jail, Some(p))  => fw.jail_program(p),
            (FwOp::Unjail, Some(p)) => fw.unjail_program(p),
            (FwOp::BlockProgram, Some(p)) => fw.block_program(p),
            (FwOp::UnblockProgram, Some(p)) => fw.unblock_program(p),
            (FwOp::LiftRules, Some(base)) => fw.lift_rules(base),
            (FwOp::Jail | FwOp::Unjail | FwOp::BlockProgram | FwOp::UnblockProgram | FwOp::LiftRules, None) => (false, "no program given".to_string()),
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
    fn rule_names_are_read_in_any_windows_language() {
        let en = "Rule Name:                            ThoughtSlayer_block_1.2.3.4_in\r\nEnabled:                              Yes\r\nRule Name:                            Core Networking - DNS (UDP-Out)\r\n";
        assert_eq!(rule_names_from(en), vec!["ThoughtSlayer_block_1.2.3.4_in"]);
        let de = "Regelname:                            ThoughtSlayer_block_1.2.3.4_out\r\nAktiviert:                            Ja\r\n";
        assert_eq!(rule_names_from(de), vec!["ThoughtSlayer_block_1.2.3.4_out"]);
        // French puts a space before the colon; the accent may arrive mangled.
        let fr = "Nom de la r\u{FFFD}gle :                   ThoughtSlayer_close_rdp_any\r\nActiv\u{FFFD} :                             Oui\r\n";
        assert_eq!(rule_names_from(fr), vec!["ThoughtSlayer_close_rdp_any"]);
        // A description that merely mentions the app is not a rule.
        assert!(rule_names_from("Description:    made by ThoughtSlayer_\r\n").is_empty());
    }

    #[test]
    fn a_failed_delete_counts_only_when_the_rule_is_not_listed() {
        let (a, b) = ("ThoughtSlayer_jail_app-x_out".to_string(), "ThoughtSlayer_jail_app-x_in".to_string());
        let live = vec![b.to_uppercase()];
        assert!(all_gone(&[(&a, false)], Some(&live)), "not listed: already gone");
        assert!(!all_gone(&[(&a, true), (&b, false)], Some(&live)), "still listed: not lifted");
        assert!(!all_gone(&[(&a, false)], None), "an unreadable list proves nothing");
        assert!(all_gone(&[(&a, true), (&b, true)], None), "both deletes succeeded");
    }

    #[test]
    fn only_your_own_blocks_outlive_the_app() {
        for o in [FwOrigin::Tripwire, FwOrigin::Soar { playbook: "p".into() },
                  FwOrigin::Policy { zero_trust: true, kick_msg: String::new() }] {
            assert_eq!(o.life(), Life::Session, "{o:?}");
        }
        for o in [FwOrigin::Manual, FwOrigin::RuleViewer, FwOrigin::ProgramBlock,
                  FwOrigin::KickAndBlock { kick_ok: true, kick_msg: String::new() }] {
            assert_eq!(o.life(), Life::Persistent, "{o:?}");
        }
    }

    #[test]
    fn program_blocks_and_jails_are_read_back_from_their_names() {
        let p = r"C:\Program Files\My App\my app.exe";
        let (block, jail) = (program_block_rule_base(p), jail_rule_base(p));
        let names: Vec<String> = [&block, &jail].iter().flat_map(|b| [format!("{b}_in"), format!("{b}_out")]).collect();
        let got = program_rules(&names);
        assert_eq!(got.len(), 2, "one per block, not one per direction: {got:?}");
        assert_eq!((got[0].jail, got[0].exe.as_str(), got[0].base.as_str()), (false, "my_app.exe", block.as_str()));
        assert_eq!((got[1].jail, got[1].base.as_str()), (true, jail.as_str()));
        // Address blocks, doors and other programs' rules are not program rules.
        for other in ["ThoughtSlayer_block_1.2.3.4_in", "ThoughtSlayer_close_rdp_any", "ThoughtSlayer_jail_app-x_out", "Core Networking_out"] {
            assert_eq!(program_rule(other), None, "{other}");
        }
        assert!(!FirewallManager::new().lift_rules("ThoughtSlayer_block_1.2.3.4").0, "only program rules lift this way");
    }

    #[test]
    fn a_blocks_result_says_how_long_it_lasts() {
        assert!(is_temporary("inbound: Blocked (until ThoughtSlayer closes); outbound: Blocked (until ThoughtSlayer closes)"));
        assert!(!is_temporary("inbound: Blocked (until ThoughtSlayer closes); outbound: Added as a Windows Firewall rule that stays until lifted (x)"));
        assert!(!is_temporary("inbound: Blocked; outbound: Blocked"));
        assert!(kept_lasting("inbound: Already blocked \u{2014} your block already covers it"));
        assert!(!kept_lasting("inbound: Blocked"));
    }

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

    /// The address-only unblock (a block's undo) validates like the others:
    /// a special address never reaches netsh.
    #[test]
    fn address_only_unblock_refuses_special_addresses() {
        let fw = FirewallManager::new();
        for ip in ["127.0.0.1", "0.0.0.0", "::1", "224.0.0.1", "not-an-ip"] {
            let (ok, msg) = fw.unblock_ip_wide(ip);
            assert!(!ok && (msg.starts_with("refusing") || msg.starts_with("not an IP")), "{ip}: {msg}");
        }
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

    /// Elevated live check of the block paths (BATCH5 audit). Skips itself
    /// if this PC already has any ThoughtSlayer rule, so none of yours is
    /// touched; blocks only 203.0.113.250 (a documentation address) and this
    /// test program.
    #[test]
    #[ignore]
    fn live_elevated_block_paths() {
        let fw = FirewallManager::new();
        match fw.rule_count() {
            Some(0) => {}
            Some(n) => return println!("SKIPPED: {n} ThoughtSlayer rule(s) on this PC, which this test must not touch"),
            None => panic!("couldn't read the rule lists (run as Administrator)"),
        }
        let ip = "203.0.113.250";
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check { ($what:expr, $ok:expr, $detail:expr) => {{
            let ok: bool = $ok;
            println!("{} {} \u{2014} {}", if ok { "PASS" } else { "FAIL" }, $what, $detail);
            if !ok { fails.push($what.to_string()); }
        }}; }
        let count = |fw: &FirewallManager| fw.rule_count();

        let (ok, m) = fw.block_ip(ip, "both");
        check!("your block goes in", ok && !is_temporary(&m) && count(&fw) == Some(2), m);
        let (ok, m) = fw.block_ip_as(ip, "both", Life::Session);
        check!("an automatic block leaves yours alone", ok && kept_lasting(&m) && count(&fw) == Some(2), m);
        let (ok, m) = fw.unblock_ip(ip);
        check!("unblock removes it", ok && count(&fw) == Some(0), m);

        let (ok, m) = fw.block_ip_as(ip, "both", Life::Session);
        check!("automatic block goes in", ok && is_temporary(&m) && count(&fw) == Some(2), m);
        let (ok, m) = fw.block_ip(ip, "both");
        check!("your block takes its place", ok && !is_temporary(&m) && count(&fw) == Some(2), m);
        let (ok, m) = fw.unblock_ip_wide(ip);
        check!("address-wide unblock", ok && count(&fw) == Some(0), m);
        let (ok, m) = fw.unblock_ip_wide(ip);
        check!("unblocking nothing counts as lifted", ok && m.contains("no block"), m);

        let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let (ok, m) = fw.block_program(&exe);
        let listed = program_rules(&fw.list_rules());
        check!("program block is listed", ok && listed.len() == 1 && !listed[0].jail, format!("{m}; {listed:?}"));
        let (ok, m) = fw.lift_rules(&program_block_rule_base(&exe));
        check!("and lifted from the list", ok && count(&fw) == Some(0), m);

        // A rule netsh holds (the fallback's, or an earlier version's).
        let name = format!("{RULE_PREFIX}block_{ip}_out");
        let (ok, m) = FirewallManager::netsh(&["advfirewall", "firewall", "add", "rule", &format!("name={name}"), "dir=out",
            "action=block", &format!("remoteip={ip}"), "protocol=any", "enable=yes"].map(str::to_string));
        check!("netsh rule added", ok, m);
        let (ok, m) = fw.block_ip_as(ip, "out", Life::Session);
        check!("an automatic block leaves the netsh rule alone", ok && kept_lasting(&m), m);
        let (ok, _) = fw.block_program(&exe);
        check!("remove all: netsh rule and filters", ok && count(&fw) == Some(3), format!("{:?}", fw.list_rules()));
        let (ok, m) = fw.clear_all_rules();
        check!("remove all", ok && count(&fw) == Some(0), m);

        assert!(fails.is_empty(), "failed: {fails:?}");
    }

    /// Elevated live check of the actions that change this PC (run as
    /// Administrator; user-approved 2026-10-29): close the SMB door on public
    /// networks, turn the Server service off, block 1.1.1.1, freeze + jail a
    /// test program (`TS_PROBE_PID`, `TS_PROBE_PATH`: a probe that connects to
    /// 1.1.1.1:80) — each checked from outside and undone straight after.
    /// Nothing panics before every undo has run.
    #[test]
    #[ignore]
    fn live_elevated_actions() {
        use crate::core::{containment, door_fix, feature_switch};
        use std::time::Duration;
        let fw = FirewallManager::new();
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check { ($what:expr, $ok:expr, $detail:expr) => {{
            let ok: bool = $ok;
            println!("{} {} \u{2014} {}", if ok { "PASS" } else { "FAIL" }, $what, $detail);
            if !ok { fails.push($what.to_string()); }
        }}; }
        let rule = |name: &str| quiet_command("netsh").args(["advfirewall", "firewall", "show", "rule", &format!("name={}", name)])
            .output().map_or(false, |o| o.status.success());
        let reach = || (0..3).any(|i| {
            if i > 0 { std::thread::sleep(Duration::from_secs(1)); }
            std::net::TcpStream::connect_timeout(&"1.1.1.1:80".parse().unwrap(), Duration::from_secs(4)).is_ok()
        });
        let svc = || {
            let sc = |a: &str| quiet_command("sc").args([a, "LanmanServer"]).output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
            (feature_switch::parse_running(&sc("query")), feature_switch::parse_start(&sc("qc")))
        };

        // 1. Door: close SMB on public networks, then reopen.
        let smb = door_fix::Target::for_door(true, 445);
        let names: Vec<String> = door_fix::rules(&smb, door_fix::Scope::Public).into_iter().map(|s| s.name).collect();
        let (ok, msg) = fw.close_door(&smb, door_fix::Scope::Public);
        check!("door closed", ok && names.iter().all(|n| rule(n)), format!("{msg} [{}]", names.join(", ")));
        let (ok, msg) = fw.open_door(&smb, door_fix::Scope::Public);
        check!("door reopened (undo)", ok && !names.iter().any(|n| rule(n)), msg);

        // 2. Feature: turn the Server service off, then put back exactly what was there.
        let before = svc();
        let f = feature_switch::for_door(&smb, "", &[]).expect("SMB has a feature");
        let (ok, priors, msg) = feature_switch::turn_off(&f);
        let off = svc();
        check!("feature off", ok && off == (Some(false), Some(feature_switch::Start::Disabled)), format!("{msg}; was {before:?}, now {off:?}; priors {priors:?}"));
        let (ok, msg) = feature_switch::restore(&priors);
        let mut back = svc();
        for _ in 0..15 { if back == before { break; } std::thread::sleep(Duration::from_secs(1)); back = svc(); }
        check!("feature restored (undo)", ok && back == before, format!("{msg}; now {back:?}"));

        // 3. Address block: 1.1.1.1 both ways, then the undo's address-only unblock.
        let ip = "1.1.1.1";
        let names = [format!("{RULE_PREFIX}block_{ip}_in"), format!("{RULE_PREFIX}block_{ip}_out")];
        let was = reach();
        let (ok, msg) = fw.block_ip(ip, "both");
        let cut = !reach();
        check!("address blocked", ok && names.iter().all(|n| rule(n)) && cut, format!("{msg}; reachable before {was}, cut now {cut}"));
        let (ok, msg) = fw.unblock_ip_wide(ip);
        let again = reach();
        check!("address unblocked (undo)", ok && !names.iter().any(|n| rule(n)) && again == was, format!("{msg}; reachable again {again}"));

        // 4. Freeze: suspend the probe and jail its program; a second copy of
        //    the program must be cut off, every other program not. Then thaw.
        let pid: Option<u32> = std::env::var("TS_PROBE_PID").ok().and_then(|v| v.parse().ok());
        let path = std::env::var("TS_PROBE_PATH").unwrap_or_default();
        if let (Some(pid), false) = (pid, path.is_empty()) {
            let copy_connects = || quiet_command(&path).args([ip, "80", "1"]).output()
                .map_or(false, |o| String::from_utf8_lossy(&o.stdout).contains("connected"));
            let dir = std::env::temp_dir().join("ts_live_elevated");
            let _ = std::fs::create_dir_all(&dir);
            let mut fr = containment::Freezer::new(&dir);
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            let frozen = fr.freeze(pid, "tsprobe.exe", &path, None, 0, now);
            let (jok, jmsg) = fw.jail_program(&path);
            let base = jail_rule_base(&path);
            let jailed = [format!("{base}_in"), format!("{base}_out")];
            let copy_cut = !copy_connects();
            let others = reach();
            println!("(probe {pid} paused for 8 s: the watcher should show it PAUSED)");
            std::thread::sleep(Duration::from_secs(8));
            check!("frozen and jailed", frozen.is_ok() && jok && jailed.iter().all(|n| rule(n)) && copy_cut && others,
                format!("suspend {frozen:?}; {jmsg}; another copy cut off {copy_cut}; other programs still reach {ip} {others}"));
            let thawed = fr.thaw(pid);
            let (uok, umsg) = fw.unjail_program(&path);
            let copy_back = copy_connects();
            check!("thawed (undo)", thawed.is_ok() && uok && !jailed.iter().any(|n| rule(n)) && copy_back,
                format!("resume {:?}; {umsg}; a copy connects again {copy_back}", thawed.map(|f| f.pid)));
            let _ = std::fs::remove_dir_all(&dir);
        } else {
            check!("freeze", false, "TS_PROBE_PID / TS_PROBE_PATH not set".to_string());
        }

        println!("{} failed", fails.len());
        assert!(fails.is_empty(), "failed: {fails:?}");
    }
}
