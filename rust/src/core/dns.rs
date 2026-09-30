//! Reverse-DNS (PTR) resolver — turns remote IPs into hostnames.
//!
//! `std::net` offers no reverse lookup, so on Windows we call `getnameinfo`
//! from ws2_32 directly via FFI (no extra crate).  Lookups run on a single
//! background worker thread and results are delivered over a channel; the UI
//! thread never blocks on DNS.
//!
//! A lookup only happens for IPs the caller explicitly requests (typically
//! public, non-private addresses), so an offline / air-gapped host that never
//! reaches a resolver simply gets empty results — no behavioural change.
//!
//! **The user can switch lookups off** (ACTIONS → TOOLS, saved in
//! `data/reverse_dns.json`). A PTR query ends up at the name server of whoever
//! owns the address, so looking up an attacker's address can tell them that
//! someone checked. Off means no request is queued, and the worker drops
//! whatever was already waiting; `sent` counts the lookups actually made, so
//! the UI can show that none went out while off. Names programs looked up
//! themselves still appear (ETW DNS events, read locally).

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

/// Where the on/off choice is kept, in the data folder.
pub const SETTINGS_FILE: &str = "reverse_dns.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct Settings { enabled: bool }

/// The saved choice. No file (a fresh install) means on. A file that can't be
/// read is moved aside and lookups stay **off** until the user chooses again:
/// an unreadable choice must never switch network use back on. The note says so.
pub fn load_enabled(data_dir: &Path) -> (bool, Option<String>) {
    let path = data_dir.join(SETTINGS_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (true, None),
        Err(e) => return (false, Some(format!(
            "Hostname lookups kept OFF: {} can't be read ({}). Choose again in ACTIONS \u{2192} TOOLS.", SETTINGS_FILE, e))),
    };
    match serde_json::from_str::<Settings>(&text) {
        Ok(s) => (s.enabled, None),
        Err(_) => {
            let _ = crate::utils::fsx::quarantine(&path);
            (false, Some(format!(
                "Hostname lookups kept OFF: {} was damaged and was moved aside. Choose again in ACTIONS \u{2192} TOOLS.", SETTINGS_FILE)))
        }
    }
}

/// Save the choice (background write; the UI thread never waits on disk).
pub fn save_enabled(data_dir: &Path, enabled: bool) {
    if let Ok(json) = serde_json::to_vec_pretty(&Settings { enabled }) {
        crate::utils::fsx::write_atomic_later(&data_dir.join(SETTINGS_FILE), json);
    }
}

/// Background reverse-DNS resolver.
pub struct DnsResolver {
    tx: Sender<String>,           // IPs to resolve
    rx: Receiver<(String, String)>, // (ip, hostname) — hostname "" means no PTR
    requested: HashSet<String>,   // IPs already queued this session
    /// Shared with the worker: checked for every queued address.
    enabled: Arc<AtomicBool>,
    /// Lookups the worker actually made this session.
    sent: Arc<AtomicU64>,
    /// `sent` when lookups were last switched off (None while on).
    sent_at_off: Option<u64>,
}

impl DnsResolver {
    /// Bound the "already requested" set (it grew by every distinct public IP
    /// for the whole session). Clearing only means an IP may be looked up again.
    pub fn trim(&mut self, max: usize) {
        if self.requested.len() > max { self.requested.clear(); }
    }

    pub fn new(enabled: bool) -> Self { Self::with_lookup(enabled, reverse_lookup) }

    /// `new` with the lookup itself swappable (tests use a fake: no network).
    fn with_lookup(enabled: bool, lookup: fn(&str) -> String) -> Self {
        let (req_tx, req_rx) = std::sync::mpsc::channel::<String>();
        let (res_tx, res_rx) = std::sync::mpsc::channel::<(String, String)>();
        let flag = Arc::new(AtomicBool::new(enabled));
        let sent = Arc::new(AtomicU64::new(0));
        let (w_flag, w_sent) = (flag.clone(), sent.clone());

        std::thread::spawn(move || {
            #[cfg(windows)]
            winsock_init();
            while let Ok(ip) = req_rx.recv() {
                // Checked per address, so switching off also drops the queue.
                if !w_flag.load(Ordering::SeqCst) { continue; }
                w_sent.fetch_add(1, Ordering::SeqCst);
                let host = lookup(&ip);
                // Send even on failure (empty) so the caller caches the miss.
                if res_tx.send((ip, host)).is_err() {
                    break; // receiver dropped — app shutting down
                }
            }
        });

        Self { tx: req_tx, rx: res_rx, requested: HashSet::new(), enabled: flag, sent,
               sent_at_off: if enabled { None } else { Some(0) } }
    }

    /// Queue an IP for reverse lookup (no-op if already requested this
    /// session, or if lookups are off).
    pub fn request(&mut self, ip: &str) {
        if !self.is_enabled() || self.requested.contains(ip) {
            return;
        }
        self.requested.insert(ip.to_string());
        let _ = self.tx.send(ip.to_string());
    }

    pub fn is_enabled(&self) -> bool { self.enabled.load(Ordering::SeqCst) }

    /// Switch lookups on or off, effective at once. Addresses dropped while
    /// off are forgotten, so they're asked about if lookups come back on.
    pub fn set_enabled(&mut self, on: bool) {
        self.enabled.store(on, Ordering::SeqCst);
        if on {
            self.sent_at_off = None;
        } else {
            self.requested.clear();
            self.sent_at_off = Some(self.sent());
        }
    }

    /// Lookups actually made this session.
    pub fn sent(&self) -> u64 { self.sent.load(Ordering::SeqCst) }

    /// While off: lookups made since switching off. Only one already on its
    /// way at that moment can finish; anything else here would be a bug.
    pub fn sent_since_off(&self) -> Option<u64> {
        self.sent_at_off.map(|at| self.sent().saturating_sub(at))
    }

    /// Collect any completed lookups since the last call.
    pub fn drain(&mut self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        while let Ok(pair) = self.rx.try_recv() {
            out.push(pair);
        }
        out
    }
}

// ── Windows reverse-DNS via getnameinfo ─────────────────────────────

#[cfg(windows)]
#[repr(C)]
struct SockaddrIn {
    sin_family: u16,
    sin_port:   u16,
    sin_addr:   u32,
    sin_zero:   [u8; 8],
}

#[cfg(windows)]
#[link(name = "ws2_32")]
extern "system" {
    fn WSAStartup(version: u16, data: *mut u8) -> i32;
    fn getnameinfo(
        sa:        *const SockaddrIn,
        salen:     i32,
        host:      *mut u8,
        hostlen:   u32,
        serv:      *mut u8,
        servlen:   u32,
        flags:     i32,
    ) -> i32;
}

#[cfg(windows)]
const AF_INET: u16 = 2;
#[cfg(windows)]
const NI_NAMEREQD: i32 = 0x4; // fail if there is no PTR record

#[cfg(windows)]
fn winsock_init() {
    // WSADATA is ~400 bytes; over-allocate to be safe. Never cleaned up —
    // the worker thread lives for the whole process.
    let mut wsadata = [0u8; 512];
    unsafe {
        // MAKEWORD(2, 2)
        let _ = WSAStartup(0x0202, wsadata.as_mut_ptr());
    }
}

#[cfg(windows)]
fn reverse_lookup(ip: &str) -> String {
    use std::net::Ipv4Addr;

    // IPv4 only — IPv6 PTR lookups are rare and need a wider sockaddr.
    let addr: Ipv4Addr = match ip.parse() {
        Ok(a) => a,
        Err(_) => return String::new(),
    };

    let sa = SockaddrIn {
        sin_family: AF_INET,
        sin_port:   0,
        // octets in network order — same convention as firewall.rs
        sin_addr:   u32::from_ne_bytes(addr.octets()),
        sin_zero:   [0u8; 8],
    };

    let mut host_buf = [0u8; 256];
    let ret = unsafe {
        getnameinfo(
            &sa,
            std::mem::size_of::<SockaddrIn>() as i32,
            host_buf.as_mut_ptr(),
            host_buf.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD,
        )
    };
    if ret != 0 {
        return String::new(); // no PTR / lookup failed
    }

    let end = host_buf.iter().position(|&b| b == 0).unwrap_or(host_buf.len());
    let host = String::from_utf8_lossy(&host_buf[..end]).to_string();

    // Some resolvers echo the IP back when there's no real name.
    if host == ip { String::new() } else { host }
}

#[cfg(not(windows))]
fn reverse_lookup(_ip: &str) -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn wait_until(mut f: impl FnMut() -> bool, ms: u64) -> bool {
        let end = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < end {
            if f() { return true; }
            std::thread::sleep(Duration::from_millis(5));
        }
        f()
    }

    // A fake lookup (no network) that counts calls and holds the first one
    // until GATE opens, so a lookup can be "on its way" when lookups go off.
    static CALLS: AtomicU64 = AtomicU64::new(0);
    static GATE: AtomicBool = AtomicBool::new(false);
    fn gated(ip: &str) -> String {
        CALLS.fetch_add(1, Ordering::SeqCst);
        while !GATE.load(Ordering::SeqCst) { std::thread::sleep(Duration::from_millis(1)); }
        format!("host-{}", ip)
    }

    #[test]
    fn switched_off_nothing_is_looked_up_and_the_queue_is_dropped() {
        let mut r = DnsResolver::with_lookup(false, gated);
        // Off from the start: a request is never queued.
        r.request("1.1.1.1");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(CALLS.load(Ordering::SeqCst), 0);
        assert!(r.drain().is_empty());
        assert_eq!((r.sent(), r.sent_since_off()), (0, Some(0)));

        // On: the first lookup starts (held at the gate), two more wait in the queue.
        r.set_enabled(true);
        r.request("1.1.1.1");
        r.request("2.2.2.2");
        r.request("3.3.3.3");
        assert!(wait_until(|| CALLS.load(Ordering::SeqCst) == 1, 2000), "first lookup started");

        // Off while one is on its way: it may finish, the queued two never go out.
        r.set_enabled(false);
        GATE.store(true, Ordering::SeqCst);
        let mut got = Vec::new();
        assert!(wait_until(|| { got.extend(r.drain()); !got.is_empty() }, 2000));
        std::thread::sleep(Duration::from_millis(150));
        got.extend(r.drain());
        assert_eq!(got, vec![("1.1.1.1".to_string(), "host-1.1.1.1".to_string())]);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1, "queued lookups were dropped, not sent");
        assert_eq!(r.sent_since_off(), Some(0));
        r.request("4.4.4.4");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1, "nothing is queued while off");

        // Back on: an address dropped while off is asked about again.
        r.set_enabled(true);
        assert_eq!(r.sent_since_off(), None);
        r.request("2.2.2.2");
        let mut again = Vec::new();
        assert!(wait_until(|| { again.extend(r.drain()); !again.is_empty() }, 2000));
        assert_eq!(again[0].0, "2.2.2.2");
        assert_eq!((CALLS.load(Ordering::SeqCst), r.sent()), (2, 2));
    }

    #[test]
    fn the_choice_is_saved_and_a_damaged_file_keeps_lookups_off() {
        let dir = std::env::temp_dir().join(format!("ts_rdns_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_enabled(&dir), (true, None), "a fresh install starts on");

        save_enabled(&dir, false);
        assert!(crate::utils::fsx::flush_writes(Duration::from_secs(5)));
        assert_eq!(load_enabled(&dir), (false, None));
        save_enabled(&dir, true);
        assert!(crate::utils::fsx::flush_writes(Duration::from_secs(5)));
        assert_eq!(load_enabled(&dir), (true, None));

        std::fs::write(dir.join(SETTINGS_FILE), b"{ torn").unwrap();
        let (on, note) = load_enabled(&dir);
        assert!(!on, "an unreadable choice never turns lookups back on");
        assert!(note.unwrap().contains("kept OFF"));
        assert!(!dir.join(SETTINGS_FILE).exists(), "moved aside, not trusted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
