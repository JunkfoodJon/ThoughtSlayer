//! User-mode half of the WFP kernel driver link (`ts_wfp.sys`).
//!
//! Deliberate twin of [`crate::core::etw::EtwMonitor`]: a dedicated worker
//! thread runs the **blocking inverted-call pump** (`DeviceIoControl` with
//! `IOCTL_TS_GET_EVENT`, which the driver completes only when a connect needs a
//! verdict) and forwards parsed [`KernelEvent`]s over an `mpsc` channel the UI
//! thread drains once per frame. Like `EtwMonitor`, [`KernelLink::new`]
//! **degrades gracefully** (`is_available() == false`, `drain()` empty, every
//! command a no-op) when the driver isn't loaded — so the app runs its existing
//! poll+RST path completely unmodified until the `.sys` is present.
//!
//! The transport is abstracted behind [`Transport`] so the entire user-mode
//! side — the pump, the decode, the verdict logic — is exercised against an
//! in-process **mock** in unit tests, with **no WDK, no driver, and no admin**
//! (Phase A of `WFP_KERNEL_PLAN.md`). The real Windows `DeviceIoControl`
//! transport is a thin shell that only gets integration-tested once the driver
//! exists (Phase B).
//!
//! All decisions reuse the app's existing brains (classification / policy /
//! IOC); this module ferries events and verdicts, it does not itself decide
//! what is malicious — except through the pure [`decide_verdict`] policy, which
//! only composes signals the caller already computed.

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::core::ioctl::{
    self, KernelMode, TsConnectEvent, TsStats, TsVerdict, IOCTL_TS_GET_STATS,
    IOCTL_TS_SET_ALLOWLIST, IOCTL_TS_SET_BLOCKLIST, IOCTL_TS_SET_MODE, IOCTL_TS_SET_VERDICT,
};
use crate::core::models::{Classification, ConnectionKey};
use std::net::IpAddr;

// ── Parsed event handed to the app ──────────────────────────────────

/// A kernel connect-decision request, decoded into app-domain types.
#[derive(Debug, Clone)]
pub struct KernelEvent {
    pub req_id: u64,
    pub pid: u32,
    pub key: ConnectionKey,
    pub remote: IpAddr,
    pub proto: u8,
}

// ── Verdict policy (pure, fully testable) ───────────────────────────

/// The signals the caller has already computed about a connection, distilled to
/// what the verdict needs. Keeping this a plain struct (not a reference into the
/// app) is what makes [`decide_verdict`] a pure function.
#[derive(Debug, Clone, Copy)]
pub struct VerdictInput {
    pub classification: Classification,
    /// The per-process policy engine returned `action == "block"`.
    pub policy_block: bool,
    /// An IOC / threat-intel indicator matched (hash, domain, ASN, intel list).
    pub ioc_bad: bool,
}

/// The outcome of [`decide_verdict`]: what we actually tell the driver, what we
/// *would* have done, and why.
#[derive(Debug, Clone)]
pub struct KernelDecision {
    /// The action sent on the wire (permit unless we truly enforce a block).
    pub block_on_wire: bool,
    /// The action we'd apply if enforcing — the intelligence value even in
    /// Observe mode (this is what a signal/log records).
    pub intended_block: bool,
    pub reason: String,
}

/// Decide a connect verdict.
///
/// The rule is intentionally conservative — **only known-bad is ever blocked**;
/// unknown destinations are permitted (blocking unknowns is both noisy and
/// *exposing*, per the project's observation-vs-exposure stance). Whether the
/// intended block is actually applied depends on the mode: `Observe` never
/// blocks on the wire (stealth — the connection succeeds, nothing on the box
/// can tell a decision was made), `Enforce` applies it, `Bypass` is inert.
pub fn decide_verdict(mode: KernelMode, input: &VerdictInput) -> KernelDecision {
    let is_foe = input.classification == Classification::Foe;
    let intended_block = is_foe || input.policy_block || input.ioc_bad;

    let reason = if intended_block {
        let mut why = Vec::new();
        if is_foe {
            why.push("classified FOE");
        }
        if input.ioc_bad {
            why.push("IOC/intel match");
        }
        if input.policy_block {
            why.push("policy block");
        }
        format!("known-bad: {}", why.join(", "))
    } else {
        "not known-bad".to_string()
    };

    let block_on_wire = match mode {
        KernelMode::Observe => false,
        KernelMode::Bypass => false,
        KernelMode::Enforce => intended_block,
    };

    KernelDecision { block_on_wire, intended_block, reason }
}

// ── Transport abstraction ───────────────────────────────────────────

/// The raw device channel. Implemented by the real `DeviceIoControl` shell and
/// by the test mock. `Send + Sync` because the worker thread (recv) and the app
/// thread (send/query) share one instance behind an `Arc`.
pub(crate) trait Transport: Send + Sync {
    /// Block until the next connect event arrives, or return `None` when the
    /// link is shutting down (or permanently failed). One raw `TsConnectEvent`.
    fn recv_event(&self) -> Option<Vec<u8>>;
    /// Fire-and-forget an input-only IOCTL (verdict / list / mode).
    fn send(&self, code: u32, payload: &[u8]) -> bool;
    /// A query IOCTL that returns `out_len` bytes (stats).
    fn query(&self, code: u32, out_len: usize) -> Option<Vec<u8>>;
    /// Unblock a parked `recv_event` so the worker can exit (called from Drop).
    fn shutdown(&self);
}

// ── KernelLink ──────────────────────────────────────────────────────

pub struct KernelLink {
    transport: Arc<dyn Transport>,
    rx: Receiver<KernelEvent>,
    worker: Option<JoinHandle<()>>,
    available: bool,
}

impl KernelLink {
    /// Open the driver device and start the inverted-call pump. Falls back to an
    /// unavailable link (no worker, no-op commands) if the driver isn't loaded.
    #[cfg(windows)]
    pub fn new() -> Self {
        match device::DeviceTransport::open() {
            Some(t) => Self::from_transport(Arc::new(t), true),
            None => Self::unavailable(),
        }
    }

    #[cfg(not(windows))]
    pub fn new() -> Self {
        Self::unavailable()
    }

    fn unavailable() -> Self {
        let (_tx, rx) = mpsc::channel();
        Self { transport: Arc::new(NullTransport), rx, worker: None, available: false }
    }

    fn from_transport(transport: Arc<dyn Transport>, available: bool) -> Self {
        let (tx, rx) = mpsc::channel::<KernelEvent>();
        let pump = transport.clone();
        let worker = thread::Builder::new()
            .name("kernel-link".to_string())
            .spawn(move || pump_loop(pump, tx))
            .ok();
        Self { transport, rx, worker, available }
    }

    /// For tests / a future user-mode mock harness: drive `KernelLink` over an
    /// arbitrary transport with no real device.
    #[cfg(test)]
    pub(crate) fn with_transport(transport: Arc<dyn Transport>) -> Self {
        Self::from_transport(transport, true)
    }

    /// Whether the driver device opened (false ⇒ every method is a no-op).
    pub fn is_available(&self) -> bool {
        self.available
    }

    /// Drain all connect-decision requests received since the last call.
    pub fn drain(&self) -> Vec<KernelEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }

    /// Release a pended connect: permit or block, optionally remembered.
    pub fn submit_verdict(&self, req_id: u64, block: bool, remember: bool) -> bool {
        if !self.available {
            return false;
        }
        self.transport
            .send(IOCTL_TS_SET_VERDICT, &TsVerdict::new(req_id, block, remember).encode())
    }

    /// Replace the kernel's synced known-bad set (inline block, no round-trip).
    pub fn set_blocklist(&self, ips: &[IpAddr]) -> bool {
        self.send_list(IOCTL_TS_SET_BLOCKLIST, ips)
    }

    /// Replace the kernel's synced known-good set (inline permit).
    pub fn set_allowlist(&self, ips: &[IpAddr]) -> bool {
        self.send_list(IOCTL_TS_SET_ALLOWLIST, ips)
    }

    fn send_list(&self, code: u32, ips: &[IpAddr]) -> bool {
        if !self.available {
            return false;
        }
        self.transport.send(code, &ioctl::encode_ip_list(ips))
    }

    /// Set operating posture + watchdog timeout.
    pub fn set_mode(&self, mode: KernelMode, timeout_ms: u32) -> bool {
        if !self.available {
            return false;
        }
        self.transport.send(IOCTL_TS_SET_MODE, &ioctl::encode_mode(mode, timeout_ms))
    }

    /// Fetch the driver's counters, if available.
    pub fn stats(&self) -> Option<TsStats> {
        if !self.available {
            return None;
        }
        let raw = self.transport.query(IOCTL_TS_GET_STATS, TsStats::SIZE)?;
        TsStats::decode(&raw)
    }
}

impl Default for KernelLink {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for KernelLink {
    fn drop(&mut self) {
        self.transport.shutdown();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

/// The inverted-call pump body: block for an event, decode, forward. Exits when
/// the transport returns `None` (shutdown) or the receiver is gone.
fn pump_loop(transport: Arc<dyn Transport>, tx: Sender<KernelEvent>) {
    while let Some(bytes) = transport.recv_event() {
        if let Some(ev) = TsConnectEvent::decode(&bytes) {
            let ke = KernelEvent {
                req_id: ev.req_id,
                pid: ev.pid,
                key: ev.connection_key(),
                remote: ev.remote_ip(),
                proto: ev.proto,
            };
            if tx.send(ke).is_err() {
                break; // app dropped the link
            }
        }
    }
}

// ── Null transport (unavailable link) ───────────────────────────────

struct NullTransport;

impl Transport for NullTransport {
    fn recv_event(&self) -> Option<Vec<u8>> {
        None
    }
    fn send(&self, _code: u32, _payload: &[u8]) -> bool {
        false
    }
    fn query(&self, _code: u32, _out_len: usize) -> Option<Vec<u8>> {
        None
    }
    fn shutdown(&self) {}
}

// ── Real Windows DeviceIoControl transport ──────────────────────────

#[cfg(windows)]
mod device {
    use super::Transport;
    use crate::core::ioctl::IOCTL_TS_GET_EVENT;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    // HANDLE as `isize`, matching the rest of the codebase (app.rs /
    // process_resolver.rs declare CloseHandle with an `isize` handle); using
    // `*mut c_void` here would trip the clashing-extern-declarations lint.
    type Handle = isize;
    const INVALID_HANDLE_VALUE: Handle = -1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const DEVICE_PATH: &str = r"\\.\ThoughtSlayer";

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16, access: u32, share: u32, sec: *mut c_void,
            disposition: u32, flags: u32, template: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            h: Handle, code: u32, in_buf: *const c_void, in_len: u32,
            out_buf: *mut c_void, out_len: u32, returned: *mut u32, overlapped: *mut c_void,
        ) -> i32;
        fn CancelIoEx(h: Handle, overlapped: *mut c_void) -> i32;
        fn CloseHandle(h: Handle) -> i32;
    }

    /// Owns TWO device handles: one dedicated to the blocking inverted-call
    /// event pump, one for commands (verdicts, blocklist, queries).
    ///
    /// A single *synchronous* handle (opened without FILE_FLAG_OVERLAPPED) has
    /// its I/O serialized by the I/O manager: while the pump's GET_EVENT is
    /// parked in the driver, a SET_VERDICT from the UI thread on the same
    /// handle would block until the next connect event arrived — freezing the
    /// UI and holding every pended connect until the watchdog. Separate handles
    /// get independent file objects, so commands never queue behind the pump.
    /// The `isize` handles keep this auto-`Send`/`Sync`.
    pub(super) struct DeviceTransport {
        event_handle: Handle,
        handle: Handle,
        shutting_down: AtomicBool,
    }

    impl DeviceTransport {
        pub(super) fn open() -> Option<Self> {
            let wide: Vec<u16> = OsStr::new(DEVICE_PATH).encode_wide().chain(std::iter::once(0)).collect();
            // FILE_SHARE_READ | FILE_SHARE_WRITE so the second open succeeds.
            const SHARE_RW: u32 = 0x1 | 0x2;
            let open = || unsafe {
                CreateFileW(
                    wide.as_ptr(), GENERIC_READ | GENERIC_WRITE, SHARE_RW, std::ptr::null_mut(),
                    OPEN_EXISTING, 0, 0,
                )
            };
            let event_handle = open();
            if event_handle == INVALID_HANDLE_VALUE || event_handle == 0 {
                return None;
            }
            let handle = open();
            if handle == INVALID_HANDLE_VALUE || handle == 0 {
                unsafe { CloseHandle(event_handle); }
                return None;
            }
            Some(Self { event_handle, handle, shutting_down: AtomicBool::new(false) })
        }
    }

    impl Transport for DeviceTransport {
        fn recv_event(&self) -> Option<Vec<u8>> {
            use crate::core::ioctl::TsConnectEvent;
            let mut buf = vec![0u8; TsConnectEvent::SIZE];
            loop {
                if self.shutting_down.load(Ordering::Acquire) {
                    return None;
                }
                let mut returned: u32 = 0;
                let ok = unsafe {
                    DeviceIoControl(
                        self.event_handle, IOCTL_TS_GET_EVENT, std::ptr::null(), 0,
                        buf.as_mut_ptr() as *mut c_void, buf.len() as u32,
                        &mut returned, std::ptr::null_mut(),
                    )
                };
                if ok != 0 && returned as usize >= TsConnectEvent::MIN_LEN {
                    return Some(buf[..returned as usize].to_vec());
                }
                if self.shutting_down.load(Ordering::Acquire) {
                    return None; // cancelled by shutdown()
                }
                // Transient (driver momentarily has no event / not ready): back
                // off briefly rather than spin. A real inverted call blocks in
                // the syscall above, so this path is rare.
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }

        fn send(&self, code: u32, payload: &[u8]) -> bool {
            let mut returned: u32 = 0;
            let ok = unsafe {
                DeviceIoControl(
                    self.handle, code, payload.as_ptr() as *const c_void, payload.len() as u32,
                    std::ptr::null_mut(), 0, &mut returned, std::ptr::null_mut(),
                )
            };
            ok != 0
        }

        fn query(&self, code: u32, out_len: usize) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; out_len];
            let mut returned: u32 = 0;
            let ok = unsafe {
                DeviceIoControl(
                    self.handle, code, std::ptr::null(), 0,
                    buf.as_mut_ptr() as *mut c_void, buf.len() as u32,
                    &mut returned, std::ptr::null_mut(),
                )
            };
            if ok != 0 && returned as usize <= out_len {
                buf.truncate(returned as usize);
                Some(buf)
            } else {
                None
            }
        }

        fn shutdown(&self) {
            self.shutting_down.store(true, Ordering::Release);
            unsafe {
                CancelIoEx(self.event_handle, std::ptr::null_mut());
            }
        }
    }

    impl Drop for DeviceTransport {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.event_handle);
                CloseHandle(self.handle);
            }
        }
    }
}

// ── Tests (pure verdict logic + mock-transport pump) ────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::ioctl::{TsVerdict, IOCTL_TS_SET_MODE, IOCTL_TS_SET_VERDICT};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    // ── decide_verdict ─────────────────────────────────────────────

    fn input(c: Classification, policy_block: bool, ioc_bad: bool) -> VerdictInput {
        VerdictInput { classification: c, policy_block, ioc_bad }
    }

    #[test]
    fn observe_mode_never_blocks_on_wire_but_records_intent() {
        let d = decide_verdict(KernelMode::Observe, &input(Classification::Foe, false, false));
        assert!(!d.block_on_wire, "observe is stealth — never blocks");
        assert!(d.intended_block, "but it records that it WOULD block a foe");
        assert!(d.reason.contains("FOE"));
    }

    #[test]
    fn enforce_blocks_known_bad_only() {
        // Foe → block.
        assert!(decide_verdict(KernelMode::Enforce, &input(Classification::Foe, false, false)).block_on_wire);
        // IOC match → block.
        assert!(decide_verdict(KernelMode::Enforce, &input(Classification::Unknown, false, true)).block_on_wire);
        // Policy block → block.
        assert!(decide_verdict(KernelMode::Enforce, &input(Classification::Unknown, true, false)).block_on_wire);
        // Unknown with no bad signal → permit (blocking unknowns is exposing).
        assert!(!decide_verdict(KernelMode::Enforce, &input(Classification::Unknown, false, false)).block_on_wire);
        // Friend → permit.
        assert!(!decide_verdict(KernelMode::Enforce, &input(Classification::Friend, false, false)).block_on_wire);
    }

    #[test]
    fn bypass_permits_everything() {
        let d = decide_verdict(KernelMode::Bypass, &input(Classification::Foe, true, true));
        assert!(!d.block_on_wire, "bypass is a kill-switch — inert");
        assert!(d.intended_block);
    }

    // ── Mock transport + pump ──────────────────────────────────────

    struct MockTransport {
        events: Mutex<std::collections::VecDeque<Vec<u8>>>,
        sent: Mutex<Vec<(u32, Vec<u8>)>>,
        stats: Vec<u8>,
        down: AtomicBool,
    }

    impl MockTransport {
        fn new(events: Vec<Vec<u8>>, stats: Vec<u8>) -> Arc<Self> {
            Arc::new(Self {
                events: Mutex::new(events.into_iter().collect()),
                sent: Mutex::new(Vec::new()),
                stats,
                down: AtomicBool::new(false),
            })
        }
    }

    impl Transport for MockTransport {
        fn recv_event(&self) -> Option<Vec<u8>> {
            loop {
                if self.down.load(Ordering::Acquire) {
                    return None;
                }
                if let Some(ev) = self.events.lock().unwrap().pop_front() {
                    return Some(ev);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fn send(&self, code: u32, payload: &[u8]) -> bool {
            self.sent.lock().unwrap().push((code, payload.to_vec()));
            true
        }
        fn query(&self, _code: u32, _out_len: usize) -> Option<Vec<u8>> {
            Some(self.stats.clone())
        }
        fn shutdown(&self) {
            self.down.store(true, Ordering::Release);
        }
    }

    fn sample_event(req_id: u64, remote: [u8; 4], rport: u16) -> Vec<u8> {
        let mut local = [0u8; 16];
        local[0..4].copy_from_slice(&[10, 0, 0, 5]);
        let mut rem = [0u8; 16];
        rem[0..4].copy_from_slice(&remote);
        TsConnectEvent {
            req_id,
            pid: 1234,
            lport: 40000,
            rport,
            family: 4,
            proto: 6,
            flags: 0,
            local,
            remote: rem,
        }
        .encode()
    }

    #[test]
    fn pump_decodes_events_into_drain() {
        let stats = TsStats { classified: 3, ..Default::default() }.encode();
        let mock = MockTransport::new(
            vec![sample_event(1, [93, 184, 216, 34], 443), sample_event(2, [1, 1, 1, 1], 53)],
            stats,
        );
        let link = KernelLink::with_transport(mock);
        assert!(link.is_available());

        // Give the worker a moment to pump both queued events.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got = Vec::new();
        while got.len() < 2 && Instant::now() < deadline {
            got.extend(link.drain());
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(got.len(), 2, "both events should be pumped through");
        assert_eq!(got[0].req_id, 1);
        assert_eq!(got[0].key.remote_addr, "93.184.216.34");
        assert_eq!(got[0].key.remote_port, 443);
        assert_eq!(got[1].req_id, 2);

        // stats() flows through the query path.
        assert_eq!(link.stats().unwrap().classified, 3);
    }

    #[test]
    fn commands_encode_to_the_right_ioctls() {
        let mock = MockTransport::new(vec![], TsStats::default().encode());
        // Keep a clone to inspect what was sent.
        let inspect = mock.clone();
        let link = KernelLink::with_transport(mock);

        assert!(link.submit_verdict(42, true, true));
        assert!(link.set_mode(KernelMode::Enforce, 4000));
        assert!(link.set_blocklist(&["9.9.9.9".parse().unwrap()]));

        let sent = inspect.sent.lock().unwrap();
        let codes: Vec<u32> = sent.iter().map(|(c, _)| *c).collect();
        assert!(codes.contains(&IOCTL_TS_SET_VERDICT));
        assert!(codes.contains(&IOCTL_TS_SET_MODE));

        // The verdict payload round-trips to the expected block+remember.
        let (_, vpayload) = sent.iter().find(|(c, _)| *c == IOCTL_TS_SET_VERDICT).unwrap();
        let v = TsVerdict::decode(vpayload).unwrap();
        assert_eq!(v.req_id, 42);
        assert_eq!(v.action, ioctl::ACTION_BLOCK);
        assert_eq!(v.flags, ioctl::VERDICT_FLAG_REMEMBER);
    }

    #[test]
    fn unavailable_link_is_inert() {
        // A NullTransport-backed link (what `new()` yields with no driver).
        let link = KernelLink::unavailable();
        assert!(!link.is_available());
        assert!(link.drain().is_empty());
        assert!(!link.submit_verdict(1, true, false));
        assert!(!link.set_blocklist(&["1.2.3.4".parse().unwrap()]));
        assert!(link.stats().is_none());
    }
}
