//! Which Windows services live in which process.
//!
//! `svchost.exe` is one name for dozens of different jobs: SSDP discovery,
//! DNS client, Windows Update, Delivery Optimization… The MONITOR used to show
//! 37 identical "svchost.exe" rows with nothing to tell them apart. The Service
//! Control Manager knows which service runs in which PID
//! (`EnumServicesStatusExW`, `SC_ENUM_PROCESS_INFO`), and asking it needs no
//! Administrator rights.
//!
//! The snapshot is taken on a background thread (~300 services, a few ms of
//! SCM round-trips — never on the UI thread) and only when a PID the last
//! snapshot didn't cover shows up, at most once per `MIN_REFRESH_SECS`. When
//! nothing new appears, nothing runs.
//!
//! Local only: one OS call, nothing leaves the machine.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender};

/// Never re-enumerate more often than this.
pub const MIN_REFRESH_SECS: f64 = 5.0;
/// A PID the last snapshot said runs no service is re-checked after this long
/// (a service can start later inside an existing svchost).
const RECHECK_SECS: f64 = 120.0;
/// Bound on PIDs tracked (a machine runs a few hundred processes).
const MAX_PIDS: usize = 4096;

/// One running service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// Key name ("SSDPSRV"); per-user instances lose their "_1a2b3" suffix.
    pub name:    String,
    /// Friendly name ("SSDP Discovery").
    pub display: String,
}

/// PID → the services it hosts (sorted by name, stable for display).
pub type ServiceMap = HashMap<u32, Vec<Service>>;

/// "SSDP Discovery" · "DCOM Server Process Launcher +3" — the short label the
/// connection table shows after the program name.
pub fn label(services: &[Service]) -> String {
    match services {
        [] => String::new(),
        [one] => pick_name(one).to_string(),
        [first, rest @ ..] => format!("{} +{}", pick_name(first), rest.len()),
    }
}

/// The friendly name unless it is empty or just repeats the key.
fn pick_name(s: &Service) -> &str {
    if s.display.trim().is_empty() { &s.name } else { &s.display }
}

/// Per-user service instances are named "<Service>_<LUID hex>" (e.g.
/// "CDPUserSvc_aa927"); the suffix means nothing to a person.
fn strip_instance_suffix(s: &str) -> String {
    match s.rfind('_') {
        Some(i) if i > 0 && s.len() - i - 1 >= 4
            && s[i + 1..].bytes().all(|b| b.is_ascii_hexdigit()) => s[..i].trim_end().to_string(),
        _ => s.to_string(),
    }
}

/// Group a raw snapshot (`(pid, name, display, type)`) into a `ServiceMap`.
/// Pure — the part the tests exercise.
pub fn build_map(raw: Vec<(u32, String, String, u32)>) -> ServiceMap {
    const USERSERVICE_INSTANCE: u32 = 0x80;
    let mut map: ServiceMap = HashMap::new();
    for (pid, name, display, ty) in raw {
        if pid == 0 || name.is_empty() { continue; } // stopped / not a process
        let (name, display) = if ty & USERSERVICE_INSTANCE != 0 {
            (strip_instance_suffix(&name), strip_instance_suffix(&display))
        } else {
            (name, display)
        };
        map.entry(pid).or_default().push(Service { name, display });
    }
    for v in map.values_mut() {
        v.sort_by(|a, b| a.display.to_ascii_lowercase().cmp(&b.display.to_ascii_lowercase()));
        v.dedup();
    }
    map
}

/// Keeps a PID → services snapshot fresh with the least work: the app calls
/// `observe(pid)` when a connection from a PID appears and `drain()` every
/// frame. With no new PIDs, nothing is enumerated.
pub struct ServiceWatcher {
    map:         ServiceMap,
    /// PIDs a finished snapshot covered (with or without services) → when.
    checked:     HashMap<u32, f64>,
    /// Observed, not yet covered by a request.
    pending:     HashSet<u32>,
    /// Covered by the request in flight.
    covering:    HashSet<u32>,
    last_req:    f64,
    in_flight:   bool,
    want:        bool,
    tx:          Option<Sender<()>>,
    rx:          Option<Receiver<Result<Vec<(u32, String, String, u32)>, String>>>,
    /// Bumped whenever the map changes (the table re-reads it then).
    pub gen:     u64,
    /// The last failure, for the log (None = working).
    pub error:   Option<String>,
}

impl Default for ServiceWatcher {
    fn default() -> Self { Self::new() }
}

impl ServiceWatcher {
    pub fn new() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<()>();
        let (res_tx, res_rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("services".into())
            .spawn(move || {
                while req_rx.recv().is_ok() {
                    // Coalesce requests queued while the last one ran.
                    while req_rx.try_recv().is_ok() {}
                    if res_tx.send(enumerate()).is_err() { break; }
                }
            })
            .is_ok();
        Self {
            map: HashMap::new(),
            checked: HashMap::new(),
            pending: HashSet::new(),
            covering: HashSet::new(),
            last_req: f64::MIN,
            in_flight: false,
            want: true, // first snapshot as soon as the app starts
            tx: spawned.then_some(req_tx),
            rx: spawned.then_some(res_rx),
            gen: 0,
            error: None,
        }
    }

    /// Note a PID seen on the wire; asks for a new snapshot if no snapshot
    /// covered it yet (or one covered it long ago without finding a service —
    /// a service can start later inside an existing process).
    pub fn observe(&mut self, pid: u32, now: f64) {
        if pid <= 4 || self.map.contains_key(&pid) { return; }
        if let Some(&t) = self.checked.get(&pid) {
            if now - t < RECHECK_SECS { return; }
        }
        if self.pending.len() < MAX_PIDS && self.pending.insert(pid) {
            self.want = true;
        }
    }

    /// Services hosted by `pid` (empty when none / not known yet).
    pub fn for_pid(&self, pid: u32) -> &[Service] {
        self.map.get(&pid).map_or(&[], |v| v.as_slice())
    }

    pub fn map(&self) -> &ServiceMap { &self.map }

    fn apply(&mut self, raw: Vec<(u32, String, String, u32)>, now: f64) -> bool {
        let map = build_map(raw);
        // Every PID this snapshot answered for is "checked" — including the
        // ones hosting nothing, so a browser with 30 child PIDs costs one
        // snapshot, not one per child.
        for p in std::mem::take(&mut self.covering) { self.checked.insert(p, now); }
        for &p in map.keys() { self.checked.insert(p, now); }
        if self.checked.len() > MAX_PIDS {
            let mut v: Vec<(u32, f64)> = self.checked.iter().map(|(&p, &t)| (p, t)).collect();
            v.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            v.truncate(MAX_PIDS);
            self.checked = v.into_iter().collect();
        }
        if map != self.map {
            self.map = map;
            self.gen = self.gen.wrapping_add(1);
            true
        } else {
            false
        }
    }

    /// Send a pending request (rate-limited) and apply a finished snapshot.
    /// Returns true when the map changed.
    pub fn drain(&mut self, now: f64) -> bool {
        let mut changed = false;
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(Ok(raw)) => {
                    self.in_flight = false;
                    self.error = None;
                    changed = self.apply(raw, now);
                }
                Ok(Err(e)) => {
                    self.in_flight = false;
                    // Don't retry the same PIDs in a loop: they count as
                    // checked (asked again after RECHECK_SECS).
                    for p in std::mem::take(&mut self.covering) { self.checked.insert(p, now); }
                    self.error = Some(e);
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.in_flight = false;
                    self.rx = None;
                    self.tx = None;
                    self.want = true;
                    let c = std::mem::take(&mut self.covering);
                    self.pending.extend(c);
                }
            }
        }
        if self.want && !self.in_flight && now - self.last_req >= MIN_REFRESH_SECS {
            self.last_req = now;
            self.want = false;
            let p: Vec<u32> = self.pending.drain().collect();
            self.covering.extend(p);
            let sent = self.tx.as_ref().map_or(false, |tx| tx.send(()).is_ok());
            if sent {
                self.in_flight = true;
            } else {
                // Worker gone — ask synchronously (rare; slower but never stuck).
                match enumerate() {
                    Ok(raw) => changed |= self.apply(raw, now),
                    Err(e) => {
                        for p in std::mem::take(&mut self.covering) { self.checked.insert(p, now); }
                        self.error = Some(e);
                    }
                }
            }
        }
        changed
    }

    /// Forget PIDs that no longer have connections, so a reused PID is never
    /// labelled with the services of the process that used to own it.
    /// Returns true when the map changed.
    pub fn retain_pids(&mut self, live: &HashSet<u32>) -> bool {
        self.checked.retain(|p, _| live.contains(p));
        self.pending.retain(|p| live.contains(p));
        let before = self.map.len();
        self.map.retain(|p, _| live.contains(p));
        if self.map.len() != before {
            self.gen = self.gen.wrapping_add(1);
            true
        } else {
            false
        }
    }
}

// ── FFI ────────────────────────────────────────────────────────────

/// One `EnumServicesStatusExW` snapshot: (pid, name, display, service type).
#[cfg(windows)]
pub fn enumerate() -> Result<Vec<(u32, String, String, u32)>, String> {
    ffi::enumerate()
}

#[cfg(not(windows))]
pub fn enumerate() -> Result<Vec<(u32, String, String, u32)>, String> {
    Ok(Vec::new())
}

#[cfg(windows)]
mod ffi {
    type Handle = isize;

    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SC_ENUM_PROCESS_INFO: u32 = 0;
    /// SERVICE_WIN32 (own + share process). Per-user service instances
    /// (type 0xF0) carry the share bit, so they are included.
    const SERVICE_WIN32: u32 = 0x30;
    const SERVICE_ACTIVE: u32 = 0x1;
    const ERROR_MORE_DATA: u32 = 234;

    /// `SERVICE_STATUS_PROCESS` — 36 bytes (winsvc.h, SDK 10.0.26100 probe).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct ServiceStatusProcess {
        pub service_type:        u32,
        pub current_state:       u32,
        pub controls_accepted:   u32,
        pub win32_exit_code:     u32,
        pub specific_exit_code:  u32,
        pub check_point:         u32,
        pub wait_hint:           u32,
        pub process_id:          u32,
        pub service_flags:       u32,
    }

    /// `ENUM_SERVICE_STATUS_PROCESSW` — 56 bytes on x64: two string pointers,
    /// then the status at offset 16 (probe-verified).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EnumServiceStatusProcessW {
        pub service_name: *const u16,
        pub display_name: *const u16,
        pub status:       ServiceStatusProcess,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
        fn EnumServicesStatusExW(scm: Handle, info_level: u32, service_type: u32, state: u32,
                                 buf: *mut u8, buf_size: u32, needed: *mut u32, returned: *mut u32,
                                 resume: *mut u32, group: *const u16) -> i32;
        fn CloseServiceHandle(h: Handle) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    /// Read a NUL-terminated UTF-16 string that must lie inside `buf`
    /// (the SCM points into the buffer it filled; anything else is refused).
    unsafe fn wstr_in(p: *const u16, buf: &[u64]) -> String {
        if p.is_null() { return String::new(); }
        let start = buf.as_ptr() as usize;
        let end = start + buf.len() * 8;
        let a = p as usize;
        if a < start || a >= end || a % 2 != 0 { return String::new(); }
        let max = (end - a) / 2;
        let mut n = 0;
        while n < max && *p.add(n) != 0 { n += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    pub(super) fn enumerate() -> Result<Vec<(u32, String, String, u32)>, String> {
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
            if scm == 0 { return Err(format!("OpenSCManager failed ({})", GetLastError())); }
            let mut out = Vec::new();
            let mut resume: u32 = 0;
            // u64 backing store: the entries hold pointers and need 8-byte alignment.
            let mut buf: Vec<u64> = vec![0; 64 * 1024 / 8];
            let result = loop {
                let mut needed: u32 = 0;
                let mut returned: u32 = 0;
                let ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                    buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32,
                    &mut needed, &mut returned, &mut resume, std::ptr::null());
                let err = if ok == 0 { GetLastError() } else { 0 };
                if ok == 0 && err != ERROR_MORE_DATA {
                    break Err(format!("EnumServicesStatusEx failed ({})", err));
                }
                let entry = std::mem::size_of::<EnumServiceStatusProcessW>();
                let cap = buf.len() * 8 / entry;
                let n = (returned as usize).min(cap);
                let entries = std::slice::from_raw_parts(buf.as_ptr() as *const EnumServiceStatusProcessW, n);
                for e in entries {
                    out.push((e.status.process_id,
                              wstr_in(e.service_name, &buf),
                              wstr_in(e.display_name, &buf),
                              e.status.service_type));
                }
                if ok != 0 { break Ok(out); }
                // More to come: continue from `resume`; grow if nothing fit.
                if returned == 0 {
                    let want = (needed as usize + 7) / 8 + 512;
                    if want > 4 * 1024 * 1024 / 8 { break Err("service list too large".into()); }
                    buf = vec![0; want.max(buf.len() * 2)];
                }
                if out.len() > 20_000 { break Err("service list did not terminate".into()); }
            };
            CloseServiceHandle(scm);
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_layout_matches_sdk() {
        #[cfg(windows)]
        {
            assert_eq!(std::mem::size_of::<ffi::ServiceStatusProcess>(), 36);
            assert_eq!(std::mem::size_of::<ffi::EnumServiceStatusProcessW>(), 56);
            let e = std::mem::MaybeUninit::<ffi::EnumServiceStatusProcessW>::uninit();
            let base = e.as_ptr() as usize;
            let status = unsafe { std::ptr::addr_of!((*e.as_ptr()).status) } as usize;
            let pid = unsafe { std::ptr::addr_of!((*e.as_ptr()).status.process_id) } as usize;
            assert_eq!(status - base, 16);
            assert_eq!(pid - base, 44);
        }
    }

    #[test]
    fn user_instance_suffix_is_stripped() {
        assert_eq!(strip_instance_suffix("CDPUserSvc_aa927"), "CDPUserSvc");
        assert_eq!(strip_instance_suffix("Connected Devices Platform User Service_aa927"),
                   "Connected Devices Platform User Service");
        // Not a hex instance id — untouched.
        assert_eq!(strip_instance_suffix("Some_Service"), "Some_Service");
        assert_eq!(strip_instance_suffix("wlan_svc"), "wlan_svc");
        assert_eq!(strip_instance_suffix("_abcd"), "_abcd");
    }

    #[test]
    fn map_groups_by_pid_and_labels() {
        let m = build_map(vec![
            (7800, "SSDPSRV".into(), "SSDP Discovery".into(), 0x30),
            (900, "RpcSs".into(), "Remote Procedure Call (RPC)".into(), 0x20),
            (900, "DcomLaunch".into(), "DCOM Server Process Launcher".into(), 0x20),
            (8444, "CDPUserSvc_aa927".into(), "Connected Devices Platform User Service_aa927".into(), 0xF0),
            (0, "Stopped".into(), "Not running".into(), 0x10),
        ]);
        assert_eq!(label(&m[&7800]), "SSDP Discovery");
        assert_eq!(label(&m[&900]), "DCOM Server Process Launcher +1");
        assert_eq!(m[&8444][0].name, "CDPUserSvc");
        assert!(!m.contains_key(&0));
        assert_eq!(label(&[]), "");
    }

    #[test]
    fn live_enumeration_finds_services() {
        // Unelevated is enough (SC_MANAGER_ENUMERATE_SERVICE).
        let raw = enumerate().expect("SCM enumeration");
        #[cfg(windows)]
        assert!(raw.iter().any(|(pid, name, _, _)| *pid > 4 && !name.is_empty()),
            "a running Windows always has services in some process");
        let _ = raw;
    }

    #[test]
    fn watcher_only_refreshes_for_new_pids() {
        let mut w = ServiceWatcher::new();
        // First drain sends the start-up request.
        w.drain(100.0);
        // Wait (bounded) for the worker's answer.
        let mut got = false;
        for _ in 0..200 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            w.drain(100.5);
            if !w.in_flight { got = true; break; }
        }
        assert!(got, "worker answered");
        assert!(!w.want);
        // A PID the snapshot covered asks for nothing.
        if let Some(&pid) = w.map().keys().next() {
            w.observe(pid, 101.0);
            assert!(!w.want);
        }
        // A brand-new PID asks — but not before the rate limit.
        w.observe(4_000_000_000, 101.0);
        assert!(w.want);
        w.drain(101.0);
        assert!(!w.in_flight, "rate-limited: no second request within 5 s");
        // After the limit it is asked for once, then counts as checked even
        // though it hosts nothing — observing it again costs nothing.
        w.drain(106.0);
        assert!(w.in_flight);
        for _ in 0..200 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            w.drain(106.5);
            if !w.in_flight { break; }
        }
        assert!(!w.in_flight);
        w.observe(4_000_000_000, 107.0);
        assert!(!w.want, "a covered PID with no services doesn't re-trigger");
        w.observe(4_000_000_000, 107.0 + RECHECK_SECS + 1.0);
        assert!(w.want, "re-checked after RECHECK_SECS");
        // PIDs that lost their connections are forgotten.
        w.retain_pids(&HashSet::new());
        assert!(w.map().is_empty());
    }
}
