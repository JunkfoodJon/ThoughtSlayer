//! Connection monitor via OS connection-table polling (Windows).
//!
//! Uses `GetExtendedTcpTable` to enumerate active TCP connections with
//! their owning PIDs.  Runs in a background thread and sends diffs
//! (new / closed / state-changed) through an `mpsc` channel.
//!
//! Adaptive polling: 500 ms base, 200 ms burst for 5 s after any change.

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::core::models::{ConnectionKey, Listener, SnifferConnection};
use crate::utils::net::{ipv4_from_raw, ipv6_from_raw, normalize_ip, port_from_raw};

// ── Constants ──────────────────────────────────────────────────────

const BASE_INTERVAL_MS: u64 = 500;
const BURST_INTERVAL_MS: u64 = 200;
const BURST_DURATION: Duration = Duration::from_secs(5);

// TCP table class: TCP_TABLE_OWNER_PID_ALL = 5
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
// UDP table class: UDP_TABLE_OWNER_PID = 1
const UDP_TABLE_OWNER_PID: u32 = 1;
// Address families
const AF_INET:  u32 = 2;
const AF_INET6: u32 = 23;
// NOTE: connection-killing (MIB_TCP_STATE_DELETE_TCB via SetTcpEntry) lives in
// core/firewall.rs, which owns the kick path — the sniffer is read-only.

// ── Win32 FFI ──────────────────────────────────────────────────────

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    state:       u32,
    local_addr:  u32,
    local_port:  u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid:  u32,
}

/// MIB_TCP6ROW_OWNER_PID — one row from the IPv6 TCP owner table.
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcp6RowOwnerPid {
    local_addr:   [u8; 16],
    local_scope:  u32,
    local_port:   u32,
    remote_addr:  [u8; 16],
    remote_scope: u32,
    remote_port:  u32,
    state:        u32,
    owning_pid:   u32,
}

/// MIB_UDPROW_OWNER_PID — one row from the IPv4 UDP owner table.
/// UDP is connectionless: only the local bind + PID are known, there is no
/// remote peer in the OS table.
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdpRowOwnerPid {
    local_addr: u32,
    local_port: u32,
    owning_pid: u32,
}

/// MIB_UDP6ROW_OWNER_PID — one row from the IPv6 UDP owner table.
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdp6RowOwnerPid {
    local_addr:     [u8; 16],
    local_scope_id: u32,
    local_port:     u32,
    owning_pid:     u32,
}

#[cfg(windows)]
#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        table: *mut u8,
        size: *mut u32,
        order: i32,
        af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;

    fn GetExtendedUdpTable(
        table: *mut u8,
        size: *mut u32,
        order: i32,
        af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

// ── Table fetch helper ─────────────────────────────────────────────

/// Call a `GetExtended{Tcp,Udp}Table`-style API (size-probe, then fetch) until
/// it succeeds, growing the buffer when the table grew between calls
/// (ERROR_INSUFFICIENT_BUFFER = 122). Returns the table in a u64-backed buffer
/// (8-byte aligned, so the u32 header and DWORD-aligned rows are read aligned),
/// or None on any other error.
#[cfg(windows)]
fn fetch_table(mut call: impl FnMut(*mut u8, *mut u32) -> u32) -> Option<Vec<u64>> {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size: u32 = 0;
    let probe = call(std::ptr::null_mut(), &mut size);
    if probe != ERROR_INSUFFICIENT_BUFFER && probe != 0 { return None; }
    for _ in 0..5 {
        // Headroom so a few sockets opening mid-call don't force a retry.
        let want = (size as usize).max(64) + (size as usize) / 4 + 512;
        let mut buf = vec![0u64; want.div_ceil(8)];
        let mut sz = (buf.len() * 8) as u32;
        match call(buf.as_mut_ptr() as *mut u8, &mut sz) {
            0 => return Some(buf),
            ERROR_INSUFFICIENT_BUFFER => { size = sz; }
            _ => return None,
        }
    }
    None
}

// ── Direction ──────────────────────────────────────────────────────

/// `(local_port, pid)` of every LISTEN row (`MIB_TCP_STATE_LISTEN` = 2) in a
/// TCP table. A connected row whose owner also listens on its local port was
/// accepted by that listener — i.e. the *remote* side dialled in. Outbound
/// sockets sit on an ephemeral port nobody listens on.
fn listening_set(rows: impl Iterator<Item = (u32, u16, u32)>) -> std::collections::HashSet<(u16, u32)> {
    rows.filter(|&(state, _, _)| state == 2)
        .map(|(_, port, pid)| (port, pid))
        .collect()
}

// ── TCP state name mapping ─────────────────────────────────────────

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1  => "CLOSED",
        2  => "LISTEN",
        3  => "SYN_SENT",
        4  => "SYN_RECV",
        5  => "ESTABLISHED",
        6  => "FIN_WAIT1",
        7  => "FIN_WAIT2",
        8  => "CLOSE_WAIT",
        9  => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _  => "UNKNOWN",
    }
}

// ── Sniffer diff ───────────────────────────────────────────────────

/// A single poll-cycle diff emitted by the sniffer thread.
#[derive(Debug)]
pub struct SnifferDiff {
    pub new:     Vec<SnifferConnection>,
    pub closed:  Vec<ConnectionKey>,
    pub updated: Vec<SnifferConnection>,
    /// Every TCP port something is waiting on (sorted), sent only when the
    /// set changed since the last diff — the EXPOSURE view's source. Never
    /// connection rows: a listener has no one on the other end.
    pub listeners: Option<Vec<Listener>>,
}

// ── Sniffer ────────────────────────────────────────────────────────

/// Background connection sniffer.
///
/// Polls the OS TCP table in a background thread and sends diffs
/// through an `mpsc` channel that the UI thread drains each frame.
pub struct Sniffer {
    rx:       Receiver<SnifferDiff>,
    running:  Arc<AtomicBool>,
    handle:   Option<JoinHandle<()>>,
    is_burst: Arc<AtomicBool>,
}

impl Sniffer {
    /// Create and start the sniffer background thread.
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let running = Arc::new(AtomicBool::new(true));
        let is_burst = Arc::new(AtomicBool::new(false));

        let run_flag = running.clone();
        let burst_flag = is_burst.clone();

        let handle = thread::spawn(move || {
            Self::poll_loop(tx, run_flag, burst_flag);
        });

        Self {
            rx,
            running,
            handle: Some(handle),
            is_burst,
        }
    }

    /// Drain all pending diffs from the channel.
    pub fn drain(&self) -> Vec<SnifferDiff> {
        let mut diffs = Vec::new();
        while let Ok(diff) = self.rx.try_recv() {
            diffs.push(diff);
        }
        diffs
    }

    /// Whether the sniffer is in burst (high-frequency) mode.
    pub fn is_burst_mode(&self) -> bool {
        self.is_burst.load(Ordering::Relaxed)
    }

    /// Stop the sniffer thread gracefully.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    // ── Poll loop (runs in background thread) ──────────────────────

    #[cfg(windows)]
    fn poll_loop(
        tx: Sender<SnifferDiff>,
        running: Arc<AtomicBool>,
        is_burst: Arc<AtomicBool>,
    ) {
        let mut connections: HashMap<ConnectionKey, SnifferConnection> = HashMap::new();
        let mut burst_until = Instant::now();
        // Last good result per table (tcp4, tcp6, udp4, udp6) + consecutive
        // failure counts. A table that fails transiently reuses its last good
        // snapshot (so its connections aren't reported closed), and one that
        // has never succeeded — e.g. AF_INET6 on a host without an IPv6 stack —
        // counts as empty instead of stalling ALL monitoring.
        let mut last_good: [Option<HashMap<ConnectionKey, SnifferConnection>>; 4] = [None, None, None, None];
        let mut fails = [0u32; 4];
        const TABLE_NAMES: [&str; 4] = ["TCPv4", "TCPv6", "UDPv4", "UDPv6"];
        // TCP LISTEN sockets per table (v4, v6), last good read; and the set
        // last sent, so an unchanged set costs nothing downstream.
        let mut last_listen: [Option<Vec<Listener>>; 2] = [None, None];
        let mut sent_listen: Option<Vec<Listener>> = None;

        while running.load(Ordering::SeqCst) {
            let now_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();

            // Merge IPv4 and IPv6 TCP tables; IPv4 entries take precedence on key collision.
            // UDP endpoints (connectionless — local bind + PID only, no remote peer).
            // Keys carry an empty remote_addr, so downstream IP-based analysis
            // (geo, scan/honeypot detectors, map/graph) skips them by design.
            // If ANY table could not be read, skip this cycle entirely: diffing a
            // partial snapshot would report the missing half as closed.
            // C6: who has the user's input — two cheap calls riding this poll
            // (no wake-ups of its own).
            crate::core::intent::sample(now_epoch);
            let (mut l4, mut l6) = (Vec::new(), Vec::new());
            let polled = [Self::poll_tcp(now_epoch, &mut l4), Self::poll_tcp6(now_epoch, &mut l6),
                          Self::poll_udp(now_epoch), Self::poll_udp6(now_epoch)];
            // A table that failed keeps its last good listeners (same rule as
            // its connections).
            if polled[0].is_some() { last_listen[0] = Some(l4); }
            if polled[1].is_some() { last_listen[1] = Some(l6); }
            let mut listeners: Vec<Listener> = last_listen.iter().flatten().flatten().cloned().collect();
            listeners.sort();
            listeners.dedup();
            let listen_changed = sent_listen.as_ref() != Some(&listeners);
            for (i, table) in polled.into_iter().enumerate() {
                match table {
                    Some(t) => { last_good[i] = Some(t); fails[i] = 0; }
                    None => {
                        fails[i] = fails[i].saturating_add(1);
                        if fails[i] == 10 {
                            log::warn!("sniffer: {} table unreadable for 10 consecutive polls \
                                        — using last good snapshot / treating as empty", TABLE_NAMES[i]);
                        }
                    }
                }
            }
            let mut snapshot: HashMap<ConnectionKey, SnifferConnection> = HashMap::new();
            for t in last_good.iter().flatten() {
                for (k, v) in t {
                    snapshot.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
            let snapshot = snapshot;
            let snap_keys: std::collections::HashSet<_> =
                snapshot.keys().cloned().collect();
            let current_keys: std::collections::HashSet<_> =
                connections.keys().cloned().collect();

            // New connections
            let added: Vec<_> = snap_keys.difference(&current_keys).cloned().collect();
            let mut new_conns = Vec::new();
            for k in &added {
                if let Some(sc) = snapshot.get(k) {
                    connections.insert(k.clone(), sc.clone());
                    new_conns.push(sc.clone());
                }
            }

            // Closed connections
            let removed: Vec<_> = current_keys.difference(&snap_keys).cloned().collect();
            let closed: Vec<ConnectionKey> = removed.clone();
            for k in &removed {
                connections.remove(k);
            }

            // State changes
            let continuing: Vec<_> = current_keys.intersection(&snap_keys).cloned().collect();
            let mut updated = Vec::new();
            for k in &continuing {
                if let (Some(existing), Some(incoming)) =
                    (connections.get_mut(k), snapshot.get(k))
                {
                    existing.last_seen = now_epoch;
                    if existing.state != incoming.state {
                        existing.state = incoming.state.clone();
                        updated.push(existing.clone());
                    }
                }
            }

            // Emit if anything changed
            if !new_conns.is_empty() || !closed.is_empty() || !updated.is_empty() || listen_changed {
                if !new_conns.is_empty() || !closed.is_empty() || !updated.is_empty() {
                    burst_until = Instant::now() + BURST_DURATION;
                }
                let listeners = if listen_changed {
                    sent_listen = Some(listeners.clone());
                    Some(listeners)
                } else {
                    None
                };
                let diff = SnifferDiff { new: new_conns, closed, updated, listeners };
                if tx.send(diff).is_err() {
                    break; // receiver dropped
                }
                // Something changed: show it now, not at the next heartbeat.
                crate::utils::wake::wake();
            }

            let in_burst = Instant::now() < burst_until;
            is_burst.store(in_burst, Ordering::Relaxed);

            let interval = if in_burst {
                BURST_INTERVAL_MS
            } else {
                BASE_INTERVAL_MS
            };
            thread::sleep(Duration::from_millis(interval));
        }
    }

    #[cfg(windows)]
    fn poll_tcp(now: f64, listeners: &mut Vec<Listener>) -> Option<HashMap<ConnectionKey, SnifferConnection>> {
        let mut result = HashMap::new();

        unsafe {
            // Size-probe + fetch with retry: a socket opening between the two
            // calls makes the fetch fail with ERROR_INSUFFICIENT_BUFFER; the old
            // code then returned an EMPTY table, which the diff read as "every
            // connection closed" (then all "new" next poll — duplicate alerts,
            // klaxons, log rows, inflated TOTAL). Failure now yields None.
            let buf = fetch_table(|p, sz| GetExtendedTcpTable(p, sz, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0))?;
            let base = buf.as_ptr() as *const u8;
            let cap = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibTcpRowOwnerPid>();
            let num_entries = (*(base as *const u32)).min(cap as u32);
            let rows_ptr = base.add(4) as *const MibTcpRowOwnerPid;
            let listening = listening_set((0..num_entries as usize).map(|i| {
                let r = *rows_ptr.add(i);
                (r.state, port_from_raw(r.local_port), r.owning_pid)
            }));

            for i in 0..num_entries as usize {
                let row = *rows_ptr.add(i);

                // LISTEN sockets have no remote endpoint: not a connection
                // row, but recorded for EXPOSURE.
                if row.state == 2 {
                    listeners.push(Listener {
                        local_addr: ipv4_from_raw(row.local_addr).to_string(),
                        local_port: port_from_raw(row.local_port),
                        pid:        row.owning_pid,
                    });
                    continue;
                }

                let remote_addr = ipv4_from_raw(row.remote_addr);
                // Skip wildcard remote addresses (0.0.0.0)
                if remote_addr.is_unspecified() {
                    continue;
                }

                let local_addr = ipv4_from_raw(row.local_addr);
                let local_port = port_from_raw(row.local_port);
                let remote_port = port_from_raw(row.remote_port);

                let key = ConnectionKey {
                    protocol:    "TCP".to_string(),
                    local_addr:  local_addr.to_string(),
                    local_port,
                    remote_addr: remote_addr.to_string(),
                    remote_port,
                };

                let sc = SnifferConnection {
                    key: key.clone(),
                    pid: row.owning_pid,
                    state: tcp_state_name(row.state).to_string(),
                    first_seen: now,
                    last_seen: now,
                    inbound: listening.contains(&(local_port, row.owning_pid)),
                };

                result.insert(key, sc);
            }
        }

        Some(result)
    }

    #[cfg(windows)]
    fn poll_tcp6(now: f64, listeners: &mut Vec<Listener>) -> Option<HashMap<ConnectionKey, SnifferConnection>> {
        let mut result = HashMap::new();

        unsafe {
            // Size-probe + fetch with retry: a socket opening between the two
            // calls makes the fetch fail with ERROR_INSUFFICIENT_BUFFER; the old
            // code then returned an EMPTY table, which the diff read as "every
            // connection closed" (then all "new" next poll — duplicate alerts,
            // klaxons, log rows, inflated TOTAL). Failure now yields None.
            let buf = fetch_table(|p, sz| GetExtendedTcpTable(p, sz, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0))?;
            let base = buf.as_ptr() as *const u8;
            let cap = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibTcp6RowOwnerPid>();
            let num_entries = (*(base as *const u32)).min(cap as u32);
            let rows_ptr = base.add(4) as *const MibTcp6RowOwnerPid;
            let listening = listening_set((0..num_entries as usize).map(|i| {
                let r = *rows_ptr.add(i);
                (r.state, port_from_raw(r.local_port), r.owning_pid)
            }));

            for i in 0..num_entries as usize {
                let row = *rows_ptr.add(i);

                if row.state == 2 { // LISTEN → EXPOSURE, not a connection row
                    listeners.push(Listener {
                        local_addr: normalize_ip(&ipv6_from_raw(row.local_addr).to_string()),
                        local_port: port_from_raw(row.local_port),
                        pid:        row.owning_pid,
                    });
                    continue;
                }

                let remote_v6 = ipv6_from_raw(row.remote_addr);
                if remote_v6.is_unspecified() { continue; }

                let local_v6 = ipv6_from_raw(row.local_addr);
                let local_port  = port_from_raw(row.local_port);
                let remote_port = port_from_raw(row.remote_port);

                // normalize_ip converts ::ffff:x.x.x.x → plain IPv4
                let remote_str = normalize_ip(&remote_v6.to_string());
                let local_str  = normalize_ip(&local_v6.to_string());

                let key = ConnectionKey {
                    protocol:    "TCP".to_string(),
                    local_addr:  local_str,
                    local_port,
                    remote_addr: remote_str,
                    remote_port,
                };

                let sc = SnifferConnection {
                    key: key.clone(),
                    pid: row.owning_pid,
                    state: tcp_state_name(row.state).to_string(),
                    first_seen: now,
                    last_seen:  now,
                    inbound: listening.contains(&(local_port, row.owning_pid)),
                };

                result.insert(key, sc);
            }
        }

        Some(result)
    }

    /// Enumerate IPv4 UDP endpoints. UDP has no remote peer in the OS table, so
    /// each row becomes a local-endpoint record (empty remote). Loopback-only
    /// binds are skipped as local-IPC noise.
    #[cfg(windows)]
    fn poll_udp(now: f64) -> Option<HashMap<ConnectionKey, SnifferConnection>> {
        let mut result = HashMap::new();
        unsafe {
            // Size-probe + fetch with retry: a socket opening between the two
            // calls makes the fetch fail with ERROR_INSUFFICIENT_BUFFER; the old
            // code then returned an EMPTY table, which the diff read as "every
            // connection closed" (then all "new" next poll — duplicate alerts,
            // klaxons, log rows, inflated TOTAL). Failure now yields None.
            let buf = fetch_table(|p, sz| GetExtendedUdpTable(p, sz, 0, AF_INET, UDP_TABLE_OWNER_PID, 0))?;
            let base = buf.as_ptr() as *const u8;
            let cap = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibUdpRowOwnerPid>();
            let num_entries = (*(base as *const u32)).min(cap as u32);
            let rows_ptr = base.add(4) as *const MibUdpRowOwnerPid;

            for i in 0..num_entries as usize {
                let row = *rows_ptr.add(i);
                let local_addr = ipv4_from_raw(row.local_addr);
                if local_addr.is_loopback() { continue; }
                let local_port = port_from_raw(row.local_port);

                let key = ConnectionKey {
                    protocol:    "UDP".to_string(),
                    local_addr:  local_addr.to_string(),
                    local_port,
                    remote_addr: String::new(),
                    remote_port: 0,
                };
                let sc = SnifferConnection {
                    key: key.clone(),
                    pid: row.owning_pid,
                    state: "UDP".to_string(),
                    first_seen: now,
                    last_seen: now,
                    inbound: false,
                };
                result.insert(key, sc);
            }
        }
        Some(result)
    }

    /// Enumerate IPv6 UDP endpoints (see `poll_udp`).
    #[cfg(windows)]
    fn poll_udp6(now: f64) -> Option<HashMap<ConnectionKey, SnifferConnection>> {
        let mut result = HashMap::new();
        unsafe {
            // Size-probe + fetch with retry: a socket opening between the two
            // calls makes the fetch fail with ERROR_INSUFFICIENT_BUFFER; the old
            // code then returned an EMPTY table, which the diff read as "every
            // connection closed" (then all "new" next poll — duplicate alerts,
            // klaxons, log rows, inflated TOTAL). Failure now yields None.
            let buf = fetch_table(|p, sz| GetExtendedUdpTable(p, sz, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0))?;
            let base = buf.as_ptr() as *const u8;
            let cap = (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MibUdp6RowOwnerPid>();
            let num_entries = (*(base as *const u32)).min(cap as u32);
            let rows_ptr = base.add(4) as *const MibUdp6RowOwnerPid;

            for i in 0..num_entries as usize {
                let row = *rows_ptr.add(i);
                let local_v6 = ipv6_from_raw(row.local_addr);
                if local_v6.is_loopback() { continue; }
                let local_str  = normalize_ip(&local_v6.to_string());
                let local_port = port_from_raw(row.local_port);

                let key = ConnectionKey {
                    protocol:    "UDP".to_string(),
                    local_addr:  local_str,
                    local_port,
                    remote_addr: String::new(),
                    remote_port: 0,
                };
                let sc = SnifferConnection {
                    key: key.clone(),
                    pid: row.owning_pid,
                    state: "UDP".to_string(),
                    first_seen: now,
                    last_seen:  now,
                    inbound: false,
                };
                result.insert(key, sc);
            }
        }
        Some(result)
    }

    // ── Non-Windows stub ───────────────────────────────────────────

    #[cfg(not(windows))]
    fn poll_loop(
        _tx: Sender<SnifferDiff>,
        running: Arc<AtomicBool>,
        _is_burst: Arc<AtomicBool>,
    ) {
        log::warn!("Sniffer: connection monitoring requires Windows");
        while running.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_secs(1));
        }
    }
}

impl Drop for Sniffer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_sockets_are_inbound_ephemeral_ones_are_not() {
        // (state, local_port, pid): pid 10 listens on 8443 and has accepted a
        // client there; its outbound socket sits on an ephemeral port.
        let rows = [(2u32, 8443u16, 10u32), (5, 8443, 10), (5, 51000, 10), (2, 3389, 20)];
        let l = listening_set(rows.iter().copied());
        assert!(l.contains(&(8443, 10)));
        assert!(!l.contains(&(51000, 10)), "outbound ephemeral port");
        assert!(!l.contains(&(8443, 20)), "a different owner's listener doesn't count");
        assert_eq!(l.len(), 2);
    }
}
