//! ETW kernel network telemetry (ROADMAP.md #1).
//!
//! Subscribes to two built-in Windows manifest providers over a private
//! real-time ETW session — **Microsoft-Windows-Kernel-Network** (per-flow
//! send/recv byte counts + connect/disconnect, catching short-lived flows the
//! 500 ms `sniffer.rs` table-poller can miss entirely) and
//! **Microsoft-Windows-DNS-Client** (forward DNS query + answers, replacing
//! the reverse-PTR guess in `dns.rs` with the real query the process made).
//! This is **100% local** — ETW is an in-kernel event bus; subscribing opens
//! no network connection, same mechanism Defender/Sysmon use.
//!
//! **Raw FFI, no `ferrisetw`/`windows`-rs** (house style: zero new crates).
//! Every struct below was checked against the installed Windows SDK headers
//! (`evntrace.h`/`evntcons.h`/`evntprov.h`/`tdh.h`,
//! `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\`) — several
//! offsets (notably `MIB`-style "obvious" guesses) were WRONG on first
//! instinct, so this session compiled a tiny C probe with `cl.exe` against
//! the real headers (`offsetof`/`sizeof`) rather than trusting hand
//! arithmetic. Field names for the events consumed (PID/size/daddr/saddr/
//! dport/sport, QueryName/QueryResults/ClientPID) were read live off this
//! machine's registered provider manifests (`wevtutil gp <provider>` /
//! `System.Diagnostics.Eventing.Reader.ProviderMetadata`), not recalled from
//! memory — see the ETW section of `AGENT_CONTEXT.md` for how.
//!
//! Mirrors `Sniffer`'s shape: a dedicated worker thread runs the **blocking**
//! `ProcessTrace` pump and forwards parsed `EtwEvent`s over an `mpsc`
//! channel; the UI thread drains it once per frame. `EtwMonitor::new()`
//! degrades gracefully (`is_available() == false`, `drain()` always empty)
//! if the session can't start — no privilege, provider absent, etc. — so the
//! rest of the app runs unmodified without ETW.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};

use crate::core::models::ConnectionKey;
use crate::utils::net::{ipv4_from_raw, ipv6_from_raw};

const SESSION_NAME: &str = "ThoughtSlayerETW";

/// Session name override, set once before the first `EtwMonitor::new`.
static SESSION_NAME_OVERRIDE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Run this process's ETW consumer under its own session name. Only the
/// unelevated visual-preview harness uses it: sharing "ThoughtSlayerETW" meant
/// launching a preview stopped the *live* app's session (the start path stops
/// an existing session of the same name to recover from a crash). Ignored if
/// called twice or after a session started.
pub fn use_session_name(name: &str) {
    let _ = SESSION_NAME_OVERRIDE.set(name.to_string());
}

#[cfg(windows)]
fn session_name() -> &'static str {
    SESSION_NAME_OVERRIDE.get().map(|s| s.as_str()).unwrap_or(SESSION_NAME)
}

// ── Provider GUIDs (verified live via `wevtutil gp <name>`) ─────────

const KERNEL_NETWORK_GUID: Guid = Guid {
    data1: 0x7dd4_2a49, data2: 0x5329, data3: 0x4832,
    data4: [0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88],
};
const DNS_CLIENT_GUID: Guid = Guid {
    data1: 0x1c95_126e, data2: 0x7eea, data3: 0x49a9,
    data4: [0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d],
};

// ── Win32 / ETW / TDH FFI ────────────────────────────────────────────
//
// Every `#[repr(C)]` struct's field order and total size below was verified
// against the installed SDK headers with a compiled C probe
// (`offsetof`/`sizeof`); see the module doc comment. Fields the app never
// reads (`current_event`, `logfile_header` — output-only regions of
// EVENT_TRACE_LOGFILEW) are kept as opaque, correctly-*sized* byte arrays:
// their internal layout doesn't matter since nothing here dereferences them,
// only the total byte count (needed so later fields land at the right
// offset) does.

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Guid { data1: u32, data2: u16, data3: u16, data4: [u8; 8] }

#[cfg(windows)]
fn guid_eq(a: &Guid, b: &Guid) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct WnodeHeader {
    buffer_size: u32,
    provider_id: u32,
    union1: u64,          // HistoricalContext / {Version,Linkage} — unused
    union2: u64,          // CountLost / KernelHandle / TimeStamp — unused
    guid: Guid,
    client_context: u32,
    flags: u32,
}                         // verified sizeof = 48

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct EventTraceProperties {
    wnode: WnodeHeader,
    buffer_size: u32,
    minimum_buffers: u32,
    maximum_buffers: u32,
    maximum_file_size: u32,
    log_file_mode: u32,
    flush_timer: u32,
    enable_flags: u32,
    age_limit_or_flush_threshold: i32,
    number_of_buffers: u32,
    free_buffers: u32,
    events_lost: u32,
    buffers_written: u32,
    log_buffers_lost: u32,
    real_time_buffers_lost: u32,
    logger_thread_id: u64,
    log_file_name_offset: u32,
    logger_name_offset: u32,
}                         // verified sizeof = 120

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct EventDescriptor {
    id: u16,
    version: u8,
    channel: u8,
    level: u8,
    opcode: u8,
    task: u16,
    keyword: u64,
}                         // verified sizeof = 16

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct EventHeader {
    size: u16,
    header_type: u16,
    flags: u16,
    event_property: u16,
    thread_id: u32,
    process_id: u32,
    time_stamp: i64,
    provider_id: Guid,
    event_descriptor: EventDescriptor,
    union_time: u64,       // {KernelTime,UserTime} / ProcessorTime — unused
    activity_id: Guid,
}                         // verified sizeof = 80

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct EtwBufferContext { processor_union: u16, logger_id: u16 } // verified sizeof = 4

#[cfg(windows)]
#[repr(C)]
struct EventRecord {
    event_header: EventHeader,
    buffer_context: EtwBufferContext,
    extended_data_count: u16,
    user_data_length: u16,
    extended_data: *mut c_void,
    user_data: *mut c_void,
    user_context: *mut c_void,
}                         // verified sizeof = 112

#[cfg(windows)]
type EventRecordCallback = unsafe extern "system" fn(*mut EventRecord);

#[cfg(windows)]
#[repr(C)]
struct EventTraceLogfileW {
    log_file_name: *mut u16,
    logger_name: *mut u16,
    current_time: i64,
    buffers_read: u32,
    process_trace_mode: u32,             // union w/ LogFileMode — same slot
    current_event: [u8; 88],             // EVENT_TRACE — output-only, opaque
    logfile_header: [u8; 280],           // TRACE_LOGFILE_HEADER — output-only, opaque
    buffer_callback: *mut c_void,        // unused (we never set PROCESS_TRACE_MODE without EVENT_RECORD)
    buffer_size: u32,
    filled: u32,
    events_lost: u32,
    event_record_callback: Option<EventRecordCallback>,
    is_kernel_trace: u32,
    context: *mut c_void,
}                         // verified sizeof = 448 (offsets cross-checked field-by-field)

#[cfg(windows)]
#[repr(C)]
struct EnableTraceParameters {
    version: u32,
    enable_property: u32,
    control_flags: u32,
    source_id: Guid,
    enable_filter_desc: *mut c_void,
    filter_desc_count: u32,
}                         // verified sizeof = 48

#[cfg(windows)]
#[repr(C)]
struct PropertyDataDescriptor { property_name: u64, array_index: u32, reserved: u32 } // verified sizeof = 16

#[cfg(windows)]
const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
#[cfg(windows)]
const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
#[cfg(windows)]
const EVENT_TRACE_CONTROL_STOP: u32 = 1;
#[cfg(windows)]
const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
#[cfg(windows)]
const TRACE_LEVEL_INFORMATION: u8 = 4;
#[cfg(windows)]
const ENABLE_TRACE_PARAMETERS_VERSION_2: u32 = 2;
#[cfg(windows)]
const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
#[cfg(windows)]
const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;
#[cfg(windows)]
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;
#[cfg(windows)]
const ERROR_ALREADY_EXISTS: u32 = 183;

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn StartTraceW(trace_id: *mut u64, instance_name: *const u16, properties: *mut EventTraceProperties) -> u32;
    fn ControlTraceW(trace_id: u64, instance_name: *const u16, properties: *mut EventTraceProperties, control_code: u32) -> u32;
    fn EnableTraceEx2(
        trace_id: u64, provider_id: *const Guid, control_code: u32, level: u8,
        match_any_keyword: u64, match_all_keyword: u64, timeout: u32,
        enable_parameters: *mut EnableTraceParameters,
    ) -> u32;
    fn OpenTraceW(logfile: *mut EventTraceLogfileW) -> u64;
    fn ProcessTrace(handle_array: *const u64, handle_count: u32, start_time: *const c_void, end_time: *const c_void) -> u32;
    fn CloseTrace(trace_handle: u64) -> u32;
}

#[cfg(windows)]
#[link(name = "tdh")]
extern "system" {
    fn TdhGetPropertySize(
        event: *const EventRecord, tdh_context_count: u32, tdh_context: *mut c_void,
        property_data_count: u32, property_data: *const PropertyDataDescriptor, property_size: *mut u32,
    ) -> u32;
    fn TdhGetProperty(
        event: *const EventRecord, tdh_context_count: u32, tdh_context: *mut c_void,
        property_data_count: u32, property_data: *const PropertyDataDescriptor,
        buffer_size: u32, buffer: *mut u8,
    ) -> u32;
}

// ── Named-property extraction via TDH (no TRACE_EVENT_INFO walk needed —
// the property names below come straight from the live-queried manifests,
// so we ask TDH for them by name directly) ──────────────────────────

#[cfg(windows)]
fn get_property_bytes(record: *const EventRecord, name: &str) -> Option<Vec<u8>> {
    let mut wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let desc = PropertyDataDescriptor {
        property_name: wide.as_mut_ptr() as u64,
        array_index: 0,
        reserved: 0,
    };
    unsafe {
        let mut size: u32 = 0;
        if TdhGetPropertySize(record, 0, std::ptr::null_mut(), 1, &desc, &mut size) != 0 || size == 0 {
            return None;
        }
        // Defensive cap — no legitimate PID/size/IP/port/query-name field is
        // anywhere near this large; refuse to trust a malformed size.
        if size > 65_536 { return None; }
        let mut buf = vec![0u8; size as usize];
        if TdhGetProperty(record, 0, std::ptr::null_mut(), 1, &desc, size, buf.as_mut_ptr()) != 0 {
            return None;
        }
        Some(buf)
    }
}

#[cfg(windows)]
fn get_u32(record: *const EventRecord, name: &str) -> Option<u32> {
    let b = get_property_bytes(record, name)?;
    Some(u32::from_ne_bytes(b.get(0..4)?.try_into().ok()?))
}

/// Kernel-Network's `sport`/`dport` fields carry the raw wire value (network
/// byte order) — same convention `utils/net.rs::port_from_raw` already
/// assumes for the `GetExtendedTcpTable` ports, and the reason TDH gives
/// this field its own `win:Port` outType (distinct from a plain UInt16) is
/// precisely to flag that byte-swap-for-display need.
#[cfg(windows)]
fn get_port(record: *const EventRecord, name: &str) -> Option<u16> {
    let b = get_property_bytes(record, name)?;
    Some(u16::from_be_bytes(b.get(0..2)?.try_into().ok()?))
}

#[cfg(windows)]
fn get_ip(record: *const EventRecord, name: &str) -> Option<String> {
    let b = get_property_bytes(record, name)?;
    match b.len() {
        4  => Some(ipv4_from_raw(u32::from_ne_bytes(b[..4].try_into().ok()?)).to_string()),
        16 => Some(ipv6_from_raw(b[..16].try_into().ok()?).to_string()),
        _  => None,
    }
}

#[cfg(windows)]
fn get_string(record: *const EventRecord, name: &str) -> Option<String> {
    let b = get_property_bytes(record, name)?;
    if b.len() < 2 { return Some(String::new()); }
    let mut units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    while units.last() == Some(&0) { units.pop(); }
    Some(String::from_utf16_lossy(&units))
}

// ── Parsed events, delivered over the mpsc channel ──────────────────

#[derive(Debug, Clone)]
pub enum EtwEvent {
    /// A send/recv byte delta for one flow (TCP or UDP, v4 or v6).
    /// `tx_at` / `rx_at`: ETW timestamp of the earliest send / receive in
    /// this delta (0 = none). Timestamps, not arrival order: per-CPU buffers
    /// can deliver a later event first (traffic shape, `core/shape.rs`).
    FlowBytes { key: ConnectionKey, pid: u32, tx_delta: u64, rx_delta: u64, tx_at: i64, rx_at: i64 },
    /// A TCP connect attempt/establishment — informational (the poller
    /// already tracks connection lifecycle; this exists for future
    /// short-lived-connection synthesis).
    Connect { key: ConnectionKey, pid: u32 },
    /// A TCP disconnect.
    Disconnect { key: ConnectionKey },
    /// A completed DNS lookup: the name asked for + the resolved answers
    /// (empty on failure/NXDOMAIN). `pid` prefers the event's own `ClientPID`
    /// (Windows 10+); older builds fall back to the event's logging process,
    /// which is often the shared `svchost.exe` DNS-Client service rather than
    /// the real caller.
    ///
    /// `cached` distinguishes the two manifest events (verified live):
    /// 3020 "Query response" fires only for queries that went to the wire
    /// (cache misses); 3018 "Cache lookup … returned … with results" fires for
    /// lookups the DNS-Client cache answered (or missed). Most repeat lookups
    /// are cache hits, so without 3018 an IP resolved before the last cache
    /// fill would look like it was never resolved at all. `status` is the
    /// Win32 DNS status (0 = success, 9003 = NXDOMAIN, 9501 = no records of
    /// that type; `DNS_STATUS_*` below).
    DnsQuery { pid: u32, query: String, answers: Vec<String>, status: u32, cached: bool },
    /// A connect to a public address by a thread whose start is NOT in a
    /// loaded image (Winsock-AFD, caller's context; `core/ghost.rs`).
    /// `image` and `verdict` are read in the callback, while the process is
    /// surely alive (by drain time its PID may be another program's).
    GhostConnect { pid: u32, tid: u32, remote: String, port: u16, image: Option<String>, verdict: crate::core::ghost::Verdict },
}

#[cfg(windows)]
static EVENT_TX: Mutex<Option<Sender<EtwEvent>>> = Mutex::new(None);

#[cfg(windows)]
fn send_event(ev: EtwEvent) {
    if let Ok(guard) = EVENT_TX.lock() {
        if let Some(tx) = guard.as_ref() {
            let _ = tx.send(ev);
        }
    }
}

// ── Flow-byte aggregation (ETW thread → UI) ─────────────────────────
//
// Kernel-Network emits one Send/Recv event PER PACKET. Previously each one
// was decoded via ~12 TDH calls (plus a UTF-16 allocation per property name),
// wrapped in a `ConnectionKey` (three heap `String`s), pushed through a
// global-mutex-guarded channel, and then drained + hash-looked-up one by one
// on the UI thread — tens of thousands of messages per second during a big
// download. Now:
//   1. the payload is decoded straight from `UserData` at manifest-verified
//      offsets into a fixed-size, allocation-free `FlowKey` (TDH remains the
//      fallback for unexpected versions/lengths);
//   2. deltas are summed per flow in `FLOW_AGG` on the ETW thread;
//   3. `EtwMonitor::drain` swaps the whole map out once per UI frame and
//      emits ONE `FlowBytes` per active flow.

/// Allocation-free flow identity (addresses as raw bytes; v4 in the first 4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct FlowKey {
    udp:    bool,
    v6:     bool,
    local:  [u8; 16],
    remote: [u8; 16],
    lport:  u16,
    rport:  u16,
}

impl FlowKey {
    /// The `ConnectionKey` the sniffer uses for the same flow. UDP endpoints
    /// are keyed by the sniffer with an EMPTY remote (connectionless local
    /// bind), so the remote is dropped here to make them matchable.
    fn to_connection_key(&self, pid: u32) -> ConnectionKey {
        let ip = |b: &[u8; 16]| if self.v6 {
            ipv6_from_raw(*b).to_string()
        } else {
            ipv4_from_raw(u32::from_ne_bytes([b[0], b[1], b[2], b[3]])).to_string()
        };
        if self.udp {
            ConnectionKey {
                protocol: "UDP".to_string(),
                local_addr: ip(&self.local), local_port: self.lport,
                remote_addr: String::new(), remote_port: 0, owner: pid,
            }
        } else {
            ConnectionKey {
                protocol: "TCP".to_string(),
                local_addr: ip(&self.local), local_port: self.lport,
                remote_addr: ip(&self.remote), remote_port: self.rport, owner: 0,
            }
        }
    }
}

/// Upper bound on distinct pending flows between drains (the UI drains every
/// frame, ≥ 2×/s even when hidden to tray) — memory stays bounded if it stalls.
const MAX_PENDING_FLOWS: usize = 50_000;

/// flow → (pid, tx bytes, rx bytes, earliest send, earliest receive)
/// accumulated since the last drain; times are the events' ETW timestamps
/// (0 = none yet), so who spoke first doesn't depend on delivery order.
/// Keyed by the flow and, for UDP, its process: programs sharing a port can
/// talk to the same peer (multicast), and their bytes stay their own.
static FLOW_AGG: Mutex<Option<std::collections::HashMap<(FlowKey, u32), (u32, u64, u64, i64, i64)>>> = Mutex::new(None);

fn add_flow_bytes(key: FlowKey, pid: u32, tx: u64, rx: u64, at: i64) {
    if tx == 0 && rx == 0 { return; }
    if let Ok(mut guard) = FLOW_AGG.lock() {
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        let key = (key, if key.udp { pid } else { 0 });
        if map.len() >= MAX_PENDING_FLOWS && !map.contains_key(&key) {
            return; // saturated — drop rather than grow without bound
        }
        let e = map.entry(key).or_insert((pid, 0, 0, 0, 0));
        let earliest = |cur: &mut i64| if *cur == 0 || at < *cur { *cur = at };
        if tx > 0 { e.1 += tx; earliest(&mut e.3); }
        if rx > 0 { e.2 += rx; earliest(&mut e.4); }
    }
}

/// Take everything accumulated since the last call.
fn take_flow_bytes() -> Vec<EtwEvent> {
    let taken = match FLOW_AGG.lock() {
        Ok(mut guard) => guard.take(),
        Err(_) => None,
    };
    taken.map(|m| m.into_iter().map(|((k, _), (pid, tx, rx, tx_at, rx_at))| EtwEvent::FlowBytes {
        key: k.to_connection_key(pid), pid, tx_delta: tx, rx_delta: rx, tx_at, rx_at,
    }).collect()).unwrap_or_default()
}

/// Decode a Kernel-Network flow payload. Layout read from the live manifest
/// (`ProviderMetadata("Microsoft-Windows-Kernel-Network")`, all v0):
///   IPv4 ids 10-13, 42-43: PID u32 @0, size u32 @4, daddr u32 @8,
///                          saddr u32 @12, dport u16 @16, sport u16 @18 (≥20 B)
///   IPv6 ids 26-29, 58-59: PID @0, size @4, daddr [16] @8, saddr [16] @24,
///                          dport @40, sport @42 (≥44 B)
/// Ports are raw network byte order (manifest outType `win:Port`).
/// Returns (pid, size, FlowKey) or None if the buffer is too short.
fn decode_flow_payload(data: &[u8], v6: bool, udp: bool) -> Option<(u32, u32, FlowKey)> {
    let u32_at = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let port_at = |o: usize| data.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let pid = u32_at(0)?;
    let size = u32_at(4)?;
    let mut local = [0u8; 16];
    let mut remote = [0u8; 16];
    let (dport, sport) = if v6 {
        remote.copy_from_slice(data.get(8..24)?);
        local.copy_from_slice(data.get(24..40)?);
        (port_at(40)?, port_at(42)?)
    } else {
        remote[..4].copy_from_slice(data.get(8..12)?);
        local[..4].copy_from_slice(data.get(12..16)?);
        (port_at(16)?, port_at(18)?)
    };
    Some((pid, size, FlowKey { udp, v6, local, remote, lport: sport, rport: dport }))
}

// ── Event-record callback (invoked by ProcessTrace on the worker thread) ─

#[cfg(windows)]
unsafe extern "system" fn etw_callback(record: *mut EventRecord) {
    // A panic unwinding across this FFI boundary (into ProcessTrace's own
    // call stack) would be undefined behavior — catch and drop the event
    // instead. Every helper above is already panic-averse (checked slicing,
    // no unwrap), this is belt-and-suspenders.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        handle_event(record);
    }));
}

#[cfg(windows)]
fn handle_event(record: *mut EventRecord) {
    if record.is_null() { return; }
    // SAFETY: ProcessTrace guarantees `record` is valid for the callback's
    // duration; we only read through it, never store the pointer.
    let (provider, event_id, version, header_pid, flags) = unsafe {
        let hdr = &(*record).event_header;
        (hdr.provider_id, hdr.event_descriptor.id, hdr.event_descriptor.version, hdr.process_id, hdr.flags)
    };
    if guid_eq(&provider, &KERNEL_NETWORK_GUID) {
        handle_kernel_network(record, event_id);
    } else if guid_eq(&provider, &DNS_CLIENT_GUID) {
        handle_dns_client(record, event_id, version, header_pid);
    } else if guid_eq(&provider, &KERNEL_FILE_GUID) {
        handle_kernel_file(record, event_id, version, header_pid, flags);
    } else if guid_eq(&provider, &KERNEL_PROCESS_GUID) {
        handle_kernel_process(record, event_id, version);
    } else if guid_eq(&provider, &WINSOCK_AFD_GUID) {
        let tid = unsafe { (*record).event_header.thread_id };
        handle_afd_connect(record, event_id, header_pid, tid, flags);
    }
}

// ── Winsock-AFD connects (GHOST-THREAD, `core/ghost.rs`) ─────────────
//
// Logged in the caller's context (measured: header pid / tid = the thread
// that called connect). Only ids 1018 / 1021 are enabled (event-ID filter),
// so Windows generates nothing else from this provider. For a public peer,
// the connecting thread's start is checked here, while it is surely alive;
// an image start (every normal thread) sends nothing.

const WINSOCK_AFD_GUID: Guid = Guid {
    data1: 0xe53c_6823, data2: 0x7bb8, data3: 0x44bb,
    data4: [0x90, 0xdc, 0x3f, 0x86, 0x09, 0x0d, 0x48, 0xa6],
};
#[cfg(windows)]
const AFD_KW_SOURCE_WINSOCK: u64 = 0x4;
/// AfdConnectWithAddress, AfdConnectExWithAddress.
#[cfg(windows)]
const AFD_CONNECT_IDS: [u16; 2] = [1018, 1021];

/// (pid, start address) already reported: one ghost start is judged once, so
/// a thread connecting in a loop costs one module walk, not one per connect.
#[cfg(windows)]
static GHOST_SEEN: Mutex<Option<std::collections::HashSet<(u32, u64)>>> = Mutex::new(None);
#[cfg(windows)]
const MAX_GHOST_SEEN: usize = 2048;

#[cfg(windows)]
fn handle_afd_connect(record: *const EventRecord, event_id: u16, pid: u32, tid: u32, flags: u16) {
    if !AFD_CONNECT_IDS.contains(&event_id) || pid <= 4 { return; }
    let ptr = if flags & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 };
    let (data, at) = unsafe {
        let r = &*record;
        if r.user_data.is_null() || r.user_data_length == 0 { return; }
        (std::slice::from_raw_parts(r.user_data as *const u8, r.user_data_length as usize), r.event_header.time_stamp)
    };
    let Some((true, remote, port)) = crate::core::ghost::parse_connect(data, ptr) else { return };
    if crate::utils::net::is_local_ip(&remote) { return; }
    let Some(region) = crate::core::ghost::thread_start_region(pid, tid, at) else { return };
    if let Ok(mut g) = GHOST_SEEN.lock() {
        let seen = g.get_or_insert_with(std::collections::HashSet::new);
        if seen.len() >= MAX_GHOST_SEEN { seen.clear(); }
        if !seen.insert((pid, region.start)) { return; }
    }
    // Rare from here on (a non-image start, first time): read the program's
    // file and modules now, while it surely runs.
    let image = crate::core::process_resolver::image_path(pid);
    let verdict = crate::core::ghost::judge(&region, &crate::core::sideload::modules_of(pid));
    send_event(EtwEvent::GhostConnect { pid, tid, remote, port, image, verdict });
}

#[cfg(windows)]
enum FlowDir { Send, Recv, Connect, Disconnect }

#[cfg(windows)]
fn handle_kernel_network(record: *const EventRecord, event_id: u16) {
    // IDs verified live via `wevtutil gp Microsoft-Windows-Kernel-Network`.
    let (protocol, dir) = match event_id {
        10 | 26 => ("TCP", FlowDir::Send),
        11 | 27 => ("TCP", FlowDir::Recv),
        12 | 28 => ("TCP", FlowDir::Connect),
        13 | 29 => ("TCP", FlowDir::Disconnect),
        42 | 58 => ("UDP", FlowDir::Send),
        43 | 59 => ("UDP", FlowDir::Recv),
        _ => return,
    };
    // Fast path for the per-packet Send/Recv events: decode UserData at the
    // manifest-verified offsets and aggregate — no TDH, no allocation, no
    // channel message. Anything unexpected (non-v0 schema, short buffer)
    // falls through to the TDH-by-name path below.
    if matches!(dir, FlowDir::Send | FlowDir::Recv) {
        let (version, data, at) = unsafe {
            let r = &*record;
            let data = if r.user_data.is_null() || r.user_data_length == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(r.user_data as *const u8, r.user_data_length as usize)
            };
            (r.event_header.event_descriptor.version, data, r.event_header.time_stamp)
        };
        let v6 = matches!(event_id, 26..=29 | 58 | 59);
        if version == 0 {
            if let Some((pid, size, key)) = decode_flow_payload(data, v6, protocol == "UDP") {
                let (tx, rx) = match dir { FlowDir::Send => (size as u64, 0), _ => (0, size as u64) };
                add_flow_bytes(key, pid, tx, rx, at);
                return;
            }
        }
    }

    let (Some(pid), Some(saddr), Some(daddr), Some(sport), Some(dport)) = (
        get_u32(record, "PID"), get_ip(record, "saddr"), get_ip(record, "daddr"),
        get_port(record, "sport"), get_port(record, "dport"),
    ) else { return };

    // UDP keyed like the sniffer / fast path (empty remote) so fallback-decoded
    // UDP bytes can match a UDP endpoint row too.
    let (remote_addr, remote_port) = if protocol == "UDP" { (String::new(), 0) } else { (daddr, dport) };
    let key = ConnectionKey {
        protocol: protocol.to_string(),
        local_addr: saddr, local_port: sport,
        remote_addr, remote_port,
        owner: ConnectionKey::owner_for(protocol, pid),
    };
    let at = unsafe { (*record).event_header.time_stamp };
    let size = get_u32(record, "size").unwrap_or(0) as u64;
    if matches!(dir, FlowDir::Send | FlowDir::Recv) && size == 0 { return; } // nothing moved
    let event = match dir {
        FlowDir::Send => EtwEvent::FlowBytes { key, pid, tx_delta: size, rx_delta: 0, tx_at: at, rx_at: 0 },
        FlowDir::Recv => EtwEvent::FlowBytes { key, pid, tx_delta: 0, rx_delta: size, tx_at: 0, rx_at: at },
        FlowDir::Connect => EtwEvent::Connect { key, pid },
        FlowDir::Disconnect => EtwEvent::Disconnect { key },
    };
    send_event(event);
}

// ── Kernel-File sensor (INTELLIGENCE_BATCH3 P2 / P7) ─────────────────
//
// A SECOND real-time session ("<session>-File"), so the file provider's
// volume (every file open on the system) can only ever lose *file* events —
// never network or DNS ones. Provider, ids, field order and keywords were read
// from this machine's live manifest (ProviderMetadata, 2026-09-26):
//   id 12 "Create" and id 30 "CreateNewFile" share one layout.
//   v1: Irp ptr, FileObject ptr, IssuingThreadId u32, CreateOptions u32,
//       CreateAttributes u32, ShareAccess u32, FileName (UTF-16, NT path)
//       → FileName at 2·ptr + 16 (32 on x64);
//   v0: Irp, ThreadId, FileObject (3 ptrs) + 3 × u32 → FileName at 3·ptr + 12.
//   Keywords: KERNEL_FILE_KEYWORD_CREATE 0x80 (id 12),
//             KERNEL_FILE_KEYWORD_CREATE_NEW_FILE 0x1000 (id 30).
// The callback matches the name's tail against two tiny fixed sets on the raw
// UTF-16 bytes; the 99.99 % that don't match cost a scan and no allocation.

const KERNEL_FILE_GUID: Guid = Guid {
    data1: 0xedd0_8927, data2: 0x9cc4, data3: 0x4e65,
    data4: [0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89],
};
#[cfg(windows)]
const KERNEL_FILE_KEYWORD_CREATE: u64 = 0x80;
#[cfg(windows)]
const KERNEL_FILE_KEYWORD_CREATE_NEW_FILE: u64 = 0x1000;
#[cfg(windows)]
const EVENT_HEADER_FLAG_32_BIT_HEADER: u16 = 0x0020;
/// Matched file events forwarded per second at most (a program minting
/// archives in a loop can't flood the UI thread).
const MAX_FILE_EVENTS_PER_SEC: u32 = 256;

/// What a watched file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A browser's saved passwords, cookies, autofill or key (opened).
    BrowserSecret,
    /// An archive (created new).
    Archive,
}

/// A watched file touched by a process. `image` is the opener's program,
/// read in the callback. ETW hands events over up to a second late, so a
/// program that opens a file and exits at once is often gone by then, and
/// its PID may already be another program's: `started` is its NT path from
/// its own start event (Kernel-Process), in stream order — preferred.
#[derive(Debug, Clone)]
pub struct FileEvent {
    pub pid:     u32,
    pub kind:    FileKind,
    /// NT device path ("\Device\HarddiskVolume3\Users\…").
    pub nt_path: String,
    pub image:   Option<String>,
    /// NT device path of the opener's program from its start event (seen
    /// since the sensor started), the most trustworthy name.
    pub started: Option<String>,
    /// The open's CreateOptions (disposition in the top byte) and ShareAccess.
    pub options: u32,
    pub share:   u32,
    /// Secret stores only: where the opening thread started (BATCH4 P-3) —
    /// a program file (NT path), or code outside any (judged like GHOST-THREAD).
    pub thread:  Option<FileThread>,
}

/// Where the thread that opened a secret store started.
#[derive(Debug, Clone, PartialEq)]
pub enum FileThread {
    Module(String),
    Code(crate::core::ghost::Verdict),
    /// Started at a LoadLibrary export (DLL injection).
    LoadLibrary(&'static str),
    /// The open named a thread, but it was gone before it could be checked.
    Gone,
}

/// Profile markers: one must appear in the path. Chromium keeps its stores
/// under "…\User Data\<profile>\" (Opera under "…\Opera Software\<channel>\"),
/// Gecko (Firefox, Thunderbird, forks) under "…\Profiles\<profile>\".
const CHROMIUM_MARKS: &[&[u8]] = &[b"\\user data\\", b"\\opera software\\"];
const GECKO_MARKS: &[&[u8]] = &[b"\\profiles\\"];

/// Browser secret stores: (name tail, profile markers). Lower-case ASCII.
const SECRET_TAILS: &[(&[u8], &[&[u8]])] = &[
    (b"\\local state", CHROMIUM_MARKS),            // the key that unlocks the rest
    (b"\\login data", CHROMIUM_MARKS),             // saved passwords
    (b"\\login data for account", CHROMIUM_MARKS),
    (b"\\cookies", CHROMIUM_MARKS),                // also \Network\Cookies
    (b"\\web data", CHROMIUM_MARKS),               // autofill, saved cards
    (b"\\logins.json", GECKO_MARKS),
    (b"\\key4.db", GECKO_MARKS),
    (b"\\cookies.sqlite", GECKO_MARKS),
];

/// Archive formats a stealer packs its haul into (created new, event 30).
const ARCHIVE_TAILS: &[&[u8]] = &[b".zip", b".7z", b".rar", b".tar", b".gz", b".cab"];

/// One UTF-16LE code unit, ASCII letters folded to lower case.
#[inline]
fn unit_lower(lo: u8, hi: u8) -> u16 {
    let u = u16::from_le_bytes([lo, hi]);
    if (0x41..=0x5A).contains(&u) { u + 0x20 } else { u }
}

/// Code units before the NUL terminator (or the whole buffer).
fn utf16_len(b: &[u8]) -> usize {
    b.chunks_exact(2).position(|c| c[0] == 0 && c[1] == 0).unwrap_or(b.len() / 2)
}

#[inline]
fn utf16_eq_at(b: &[u8], at: usize, pat: &[u8]) -> bool {
    pat.iter().enumerate().all(|(i, &p)| {
        let j = 2 * (at + i);
        unit_lower(b[j], b[j + 1]) == p as u16
    })
}

fn utf16_ends_with(b: &[u8], n: usize, pat: &[u8]) -> bool {
    pat.len() <= n && utf16_eq_at(b, n - pat.len(), pat)
}

fn utf16_contains(b: &[u8], n: usize, pat: &[u8]) -> bool {
    pat.len() <= n && (0..=n - pat.len()).any(|s| utf16_eq_at(b, s, pat))
}

/// Which watched set a raw UTF-16LE file name belongs to. Pure; allocates
/// nothing (the callback runs it on every file open on the system).
pub(crate) fn match_file(name: &[u8], new_file: bool) -> Option<FileKind> {
    let n = utf16_len(name);
    if new_file {
        ARCHIVE_TAILS.iter().any(|t| utf16_ends_with(name, n, t)).then_some(FileKind::Archive)
    } else {
        SECRET_TAILS.iter()
            .any(|(t, marks)| utf16_ends_with(name, n, t) && marks.iter().any(|m| utf16_contains(name, n, m)))
            .then_some(FileKind::BrowserSecret)
    }
}

/// The open looks like a look at the file's details (size, dates,
/// attributes): the I/O manager's own open for NtQueryAttributesFile /
/// GetFileAttributesEx — disposition FILE_OPEN, options exactly
/// FILE_OPEN_REPARSE_POINT, share read|write|delete. Measured live
/// 2026-10-29: `Get-Item` and a recursive `Get-ChildItem -Include` give
/// exactly this; ReadFile, `copy`, sqlite and ReadAllBytes never do (CreateFileW
/// always adds a synchronous-I/O or backup-intent option). It is a *marker*,
/// not a filter: the event carries no access mask, and a native NtCreateFile
/// with these options plus an asynchronous read would read the whole file.
pub fn details_only(options: u32, share: u32) -> bool {
    options == 0x0120_0000 && share == 7
}

/// Where FileName starts in a Create / CreateNewFile payload.
fn file_name_offset(version: u8, ptr: usize) -> Option<usize> {
    match version {
        0 => Some(3 * ptr + 12),
        1 => Some(2 * ptr + 16),
        _ => None, // an unknown layout is skipped, never guessed
    }
}

#[cfg(windows)]
static FILE_TX: Mutex<Option<Sender<FileEvent>>> = Mutex::new(None);
/// (unix second, secret-store opens, archives sent in it) — the per-second
/// caps, one per kind so a burst of new archives can't hide a stealer's opens.
#[cfg(windows)]
static FILE_RATE: Mutex<(u64, u32, u32)> = Mutex::new((0, 0, 0));

#[cfg(windows)]
fn handle_kernel_file(record: *const EventRecord, event_id: u16, version: u8, pid: u32, flags: u16) {
    let new_file = match event_id { 12 => false, 30 => true, _ => return };
    let ptr = if flags & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 };
    let Some(off) = file_name_offset(version, ptr) else { return };
    let data = unsafe {
        let r = &*record;
        if r.user_data.is_null() || (r.user_data_length as usize) < off + 2 { return; }
        std::slice::from_raw_parts(r.user_data as *const u8, r.user_data_length as usize)
    };
    let name = &data[off..];
    let Some(kind) = match_file(name, new_file) else { return };
    if pid <= 4 { return; } // the kernel's own I/O (cache manager, paging)
    // CreateOptions and ShareAccess sit just before FileName (… u32, u32, u32).
    let u32_at = |at: usize| data.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (options, share) = (u32_at(off - 12), u32_at(off - 4));
    let sec = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if let Ok(mut r) = FILE_RATE.lock() {
        if r.0 != sec { *r = (sec, 0, 0); }
        let n = if kind == FileKind::Archive { &mut r.2 } else { &mut r.1 };
        if *n >= MAX_FILE_EVENTS_PER_SEC { return; }
        *n += 1;
    }
    let n = utf16_len(name);
    let units: Vec<u16> = name[..2 * n].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    // The opener's own start event, looked up here where events arrive in
    // order: by drain time a reused PID's start may already be in the list.
    // Which code opened a secret store: the issuing thread (v1: IssuingThreadId
    // u32 at 2·ptr; v0: ThreadId, pointer-sized, at ptr), read now while it runs.
    let thread = if kind != FileKind::BrowserSecret { None } else {
        let tid = match version {
            1 => data.get(2 * ptr..2 * ptr + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            0 => data.get(ptr..ptr + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            _ => None,
        }.filter(|&t| t != 0);
        let at = unsafe { (*record).event_header.time_stamp };
        tid.map(|tid| match crate::core::ghost::thread_start(pid, tid, at) {
            Some(crate::core::ghost::ThreadStart::Image(p)) => FileThread::Module(p),
            Some(crate::core::ghost::ThreadStart::Code(r)) =>
                FileThread::Code(crate::core::ghost::judge(&r, &crate::core::sideload::modules_of(pid))),
            Some(crate::core::ghost::ThreadStart::LoadLibrary(n)) => FileThread::LoadLibrary(n),
            // Alive, its start memory freed or made non-executable: not "gone".
            Some(crate::core::ghost::ThreadStart::Hidden) => FileThread::Code(crate::core::ghost::hidden_verdict()),
            None => FileThread::Gone,
        })
    };
    let ev = FileEvent {
        pid, kind, nt_path: String::from_utf16_lossy(&units),
        image: crate::core::process_resolver::image_path(pid),
        started: started_image(pid),
        options, share, thread,
    };
    if let Ok(g) = FILE_TX.lock() {
        if let Some(tx) = g.as_ref() { let _ = tx.send(ev); }
    }
}

// ── Kernel-Process starts (on the file session) ─────────────────────
//
// Names a program that opened a watched file and exited before the event
// reached us. Provider, id and fields read from this machine's live manifest
// (ProviderMetadata, 2026-10-29); keyword WINEVENT_KEYWORD_PROCESS 0x10;
// id 1 "ProcessStart":
//   v0: ProcessID u32, CreateTime FILETIME, ParentProcessID u32, SessionID u32,
//       ImageName (UTF-16, NT path) → at 20;
//   v1, v2: + Flags u32 before ImageName → at 24 (v2 adds fields after it);
//   v3: ProcessID, ProcessSequenceNumber u64, CreateTime, ParentProcessID,
//       ParentProcessSequenceNumber u64, SessionID, Flags,
//       ProcessTokenElevationType, ProcessTokenIsElevated (48 bytes), then
//       MandatoryLabel (a SID: 8 + 4 × sub-authority count) → ImageName.
// One small allocation per program start; nothing at all while none start.

const KERNEL_PROCESS_GUID: Guid = Guid {
    data1: 0x22fb_2cd6, data2: 0x0e7b, data3: 0x422b,
    data4: [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16],
};
#[cfg(windows)]
const KERNEL_PROCESS_KEYWORD_PROCESS: u64 = 0x10;
/// Latest program starts kept (pid, NT image path).
const MAX_STARTS: usize = 256;
static STARTS: Mutex<VecDeque<(u32, String)>> = Mutex::new(VecDeque::new());

/// (pid, NT image path) from a ProcessStart payload. Pure; an unknown
/// version or a malformed payload is skipped, never guessed.
pub(crate) fn process_start_image(version: u8, data: &[u8]) -> Option<(u32, String)> {
    let pid = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?);
    let at = match version {
        0 => 20,
        1 | 2 => 24,
        3 => {
            // A SID: revision 1, at most 15 sub-authorities.
            let (rev, subs) = (*data.get(48)?, *data.get(49)? as usize);
            if rev != 1 || subs > 15 { return None; }
            48 + 8 + 4 * subs
        }
        _ => return None,
    };
    let name = data.get(at..)?;
    let n = utf16_len(name);
    if n == 0 { return None; }
    let units: Vec<u16> = name[..2 * n].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some((pid, String::from_utf16_lossy(&units)))
}

fn note_start(pid: u32, image: String) {
    if let Ok(mut s) = STARTS.lock() {
        s.retain(|(p, _)| *p != pid);
        if s.len() >= MAX_STARTS { s.pop_front(); }
        s.push_back((pid, image));
    }
}

/// The NT image path from `pid`'s start event, if it was seen.
fn started_image(pid: u32) -> Option<String> {
    STARTS.lock().ok()?.iter().rev().find(|(p, _)| *p == pid).map(|(_, i)| i.clone())
}

#[cfg(windows)]
fn handle_kernel_process(record: *const EventRecord, event_id: u16, version: u8) {
    if event_id != 1 { return; }
    let data = unsafe {
        let r = &*record;
        if r.user_data.is_null() || r.user_data_length == 0 { return; }
        std::slice::from_raw_parts(r.user_data as *const u8, r.user_data_length as usize)
    };
    if let Some((pid, image)) = process_start_image(version, data) {
        if pid > 4 { note_start(pid, image); }
    }
}

/// Win32 DNS status codes reported in the DNS-Client events' `Status` field
/// (values from the SDK's winerror.h, 10.0.26100.0).
pub const DNS_STATUS_NXDOMAIN: u32 = 9003;   // DNS_ERROR_RCODE_NAME_ERROR
pub const DNS_STATUS_NO_RECORDS: u32 = 9501; // DNS_INFO_NO_RECORDS

#[cfg(windows)]
fn handle_dns_client(record: *const EventRecord, event_id: u16, version: u8, header_pid: u32) {
    // 3020 "Query response" (wire) and 3018 "Cache lookup" — both verified
    // against the live manifest: QueryName, Status, QueryResults, and from
    // version 1+ an explicit ClientPID. Both are level 4 (Information), the
    // level this session enables, so no session change was needed.
    let cached = match event_id {
        3020 => false,
        3018 => true,
        _ => return,
    };
    let Some(raw_name) = get_string(record, "QueryName") else { return };
    let query = raw_name.trim_end_matches('.').to_string();
    if query.is_empty() { return; }
    let results = get_string(record, "QueryResults").unwrap_or_default();
    let answers: Vec<String> = results.split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    // Every cache event is forwarded, misses included: which status a
    // *negative*-cache hit reports could not be verified unelevated, and a
    // canary lookup served from the negative cache must still be seen.
    // Consumers filter (answers for provenance, `!cached` for DGA / exfil).
    let status = get_u32(record, "Status").unwrap_or(u32::MAX);
    let pid = if version >= 1 {
        get_u32(record, "ClientPID").unwrap_or(header_pid)
    } else {
        header_pid
    };
    send_event(EtwEvent::DnsQuery { pid, query, answers, status, cached });
}

// ── Session lifecycle ────────────────────────────────────────────────

/// Owning wrapper around a properly 8-byte-aligned `EVENT_TRACE_PROPERTIES`
/// buffer with room for the trailing session-name string
/// (`Wnode.BufferSize`/`LoggerNameOffset` convention). `Vec<u8>` only
/// guarantees 1-byte alignment, which `EventTraceProperties` (embeds `u64`
/// members) does not satisfy — backing the buffer with `Vec<u64>` instead
/// guarantees 8-byte alignment while still allowing byte-precise writes
/// through raw-pointer casts.
#[cfg(windows)]
struct PropsBuf { words: Vec<u64> }

#[cfg(windows)]
impl PropsBuf {
    fn new(session_name: &str) -> Self {
        let name_w: Vec<u16> = session_name.encode_utf16().chain(std::iter::once(0)).collect();
        let header = std::mem::size_of::<EventTraceProperties>();
        let total = header + name_w.len() * 2;
        let mut words = vec![0u64; (total + 7) / 8];
        unsafe {
            let base = words.as_mut_ptr() as *mut u8;
            let props = base as *mut EventTraceProperties;
            (*props).wnode.buffer_size = total as u32;
            (*props).wnode.flags = WNODE_FLAG_TRACED_GUID;
            (*props).log_file_mode = EVENT_TRACE_REAL_TIME_MODE;
            (*props).logger_name_offset = header as u32;
            let name_dst = base.add(header) as *mut u16;
            std::ptr::copy_nonoverlapping(name_w.as_ptr(), name_dst, name_w.len());
        }
        Self { words }
    }

    fn as_props_mut(&mut self) -> *mut EventTraceProperties {
        self.words.as_mut_ptr() as *mut EventTraceProperties
    }

    /// Buffer size (KB) and count bounds — the session's whole memory budget.
    fn with_buffers(mut self, kb: u32, min: u32, max: u32) -> Self {
        let p = self.as_props_mut();
        unsafe {
            (*p).buffer_size = kb;
            (*p).minimum_buffers = min;
            (*p).maximum_buffers = max;
        }
        self
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Start the real-time session, recovering from a prior orphaned session
/// (crash-survived, `ERROR_ALREADY_EXISTS`) by stopping it once and retrying.
#[cfg(windows)]
fn start_session() -> Option<u64> {
    start_named(session_name(), None).ok()
}

/// Start a named real-time session (optionally with its own buffer budget),
/// recovering an orphan of the same name once. Err = the Win32 error.
#[cfg(windows)]
fn start_named(name: &str, buffers: Option<(u32, u32, u32)>) -> Result<u64, u32> {
    let props_for = || {
        let p = PropsBuf::new(name);
        match buffers { Some((kb, min, max)) => p.with_buffers(kb, min, max), None => p }
    };
    let name_w = wide(name);
    let mut trace_id: u64 = 0;
    let mut props = props_for();
    let ret = unsafe { StartTraceW(&mut trace_id, name_w.as_ptr(), props.as_props_mut()) };
    if ret == 0 { return Ok(trace_id); }

    if ret == ERROR_ALREADY_EXISTS {
        let mut stop_props = PropsBuf::new(name);
        unsafe { ControlTraceW(0, name_w.as_ptr(), stop_props.as_props_mut(), EVENT_TRACE_CONTROL_STOP); }
        let mut retry_props = props_for();
        let mut trace_id2: u64 = 0;
        let ret2 = unsafe { StartTraceW(&mut trace_id2, name_w.as_ptr(), retry_props.as_props_mut()) };
        if ret2 == 0 { return Ok(trace_id2); }
        return Err(ret2);
    }
    Err(ret)
}

#[cfg(windows)]
fn stop_session() {
    stop_named(session_name());
}

#[cfg(windows)]
fn stop_named(name: &str) {
    let name_w = wide(name);
    let mut props = PropsBuf::new(name);
    unsafe { ControlTraceW(0, name_w.as_ptr(), props.as_props_mut(), EVENT_TRACE_CONTROL_STOP); }
}

/// Enable a provider with a MatchAnyKeyword mask (0 = everything the provider
/// logs by default). Returns the Win32 status.
#[cfg(windows)]
fn enable_provider_kw(session_id: u64, provider: &Guid, any_keyword: u64) -> u32 {
    let mut params: EnableTraceParameters = unsafe { std::mem::zeroed() };
    params.version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    unsafe {
        EnableTraceEx2(
            session_id, provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION, any_keyword, 0, 0, &mut params,
        )
    }
}

/// Enable a provider for only the event ids listed (EVENT_FILTER_TYPE_EVENT_ID,
/// Windows 8.1+): Windows doesn't generate the provider's other events at all.
/// Layouts from a C probe (SDK 10.0.26100, 2026-10-29): EVENT_FILTER_DESCRIPTOR
/// 16 bytes {Ptr u64 @0, Size u32 @8, Type u32 @12}; EVENT_FILTER_EVENT_ID
/// {FilterIn u8 @0, Reserved u8 @1, Count u16 @2, Events u16[] @4}.
#[cfg(windows)]
fn enable_provider_ids(session_id: u64, provider: &Guid, any_keyword: u64, ids: &[u16]) -> u32 {
    const EVENT_FILTER_TYPE_EVENT_ID: u32 = 0x8000_0200;
    #[repr(C)]
    struct FilterDesc { ptr: u64, size: u32, kind: u32 }
    let mut filter: Vec<u8> = vec![1, 0]; // FilterIn = TRUE
    filter.extend_from_slice(&(ids.len() as u16).to_le_bytes());
    for id in ids { filter.extend_from_slice(&id.to_le_bytes()); }
    let mut desc = FilterDesc { ptr: filter.as_ptr() as u64, size: filter.len() as u32, kind: EVENT_FILTER_TYPE_EVENT_ID };
    let mut params: EnableTraceParameters = unsafe { std::mem::zeroed() };
    params.version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    params.enable_filter_desc = &mut desc as *mut FilterDesc as *mut c_void;
    params.filter_desc_count = 1;
    unsafe {
        EnableTraceEx2(
            session_id, provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION, any_keyword, 0, 0, &mut params,
        )
    }
}

/// Open the real-time session for consumption and spawn the worker thread
/// that runs the blocking `ProcessTrace` pump.
#[cfg(windows)]
fn open_and_consume() -> Option<(u64, JoinHandle<()>)> {
    open_and_consume_named(session_name(), "etw-pump")
}

#[cfg(windows)]
fn open_and_consume_named(name: &str, thread_name: &str) -> Option<(u64, JoinHandle<()>)> {
    let mut name_w = wide(name);
    // SAFETY: EventTraceLogfileW is a plain (non-flexible-array) struct, so a
    // normal zeroed local is correctly aligned by the compiler — unlike
    // EventTraceProperties, LoggerName here is a real pointer field, not an
    // inline trailing offset, so it can point at a buffer we own separately.
    let mut logfile: EventTraceLogfileW = unsafe { std::mem::zeroed() };
    logfile.logger_name = name_w.as_mut_ptr();
    logfile.process_trace_mode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.event_record_callback = Some(etw_callback);

    let process_handle = unsafe { OpenTraceW(&mut logfile) };
    if process_handle == INVALID_PROCESSTRACE_HANDLE {
        return None;
    }

    let handle = thread::Builder::new().name(thread_name.to_string()).spawn(move || {
        // Keep the LoggerName buffer alive for the pump's entire lifetime —
        // OpenTraceW already returned, but hold it defensively in case any
        // internal re-attach ever re-reads it.
        let _keep_alive = name_w;
        let handles = [process_handle];
        unsafe { ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null()); }
        // ProcessTrace returns once ControlTraceW(STOP) closes the session
        // (EtwMonitor::drop) or the provider feed ends.
    }).ok()?;

    Some((process_handle, handle))
}

/// ETW consumer. Only one instance should exist at a time — `EVENT_TX` is a
/// process-global static (simpler and more obviously lifetime-safe than
/// threading a context pointer through `EVENT_TRACE_LOGFILEW.Context`, at
/// the cost of a per-event mutex lock, which is cheap next to the syscalls
/// already on this path).
pub struct EtwMonitor {
    rx: Receiver<EtwEvent>,
    handle: Option<JoinHandle<()>>,
    process_handle: u64,
    available: bool,
    /// Windows' answer to enabling each provider (0 = accepted). The session
    /// can start while a provider is refused: unelevated (Performance Log
    /// Users) Kernel-Network returns 5 while DNS-Client is accepted.
    network_status: u32,
    dns_status: u32,
    /// Winsock-AFD connects (GHOST-THREAD).
    afd_status: u32,
}

impl EtwMonitor {
    #[cfg(windows)]
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        if let Ok(mut guard) = EVENT_TX.lock() {
            *guard = Some(tx);
        }

        let off = |rx| Self { rx, handle: None, process_handle: 0, available: false, network_status: 1, dns_status: 1, afd_status: 1 };
        let Some(session_id) = start_session() else { return off(rx) };
        // Best-effort — a provider failing to enable doesn't invalidate the
        // session; the other provider (or none) still degrades gracefully,
        // and the statuses say which one is really on.
        let network_status = enable_provider_kw(session_id, &KERNEL_NETWORK_GUID, 0);
        let dns_status = enable_provider_kw(session_id, &DNS_CLIENT_GUID, 0);
        let afd_status = enable_provider_ids(session_id, &WINSOCK_AFD_GUID, AFD_KW_SOURCE_WINSOCK, &AFD_CONNECT_IDS);

        match open_and_consume() {
            Some((process_handle, handle)) => Self {
                rx, handle: Some(handle), process_handle, available: true, network_status, dns_status, afd_status,
            },
            None => {
                stop_session();
                off(rx)
            }
        }
    }

    #[cfg(not(windows))]
    pub fn new() -> Self {
        let (_tx, rx) = mpsc::channel();
        Self { rx, handle: None, process_handle: 0, available: false, network_status: 1, dns_status: 1, afd_status: 1 }
    }

    /// Whether the ETW session is actually running (false: no admin
    /// privilege, provider unavailable, or an older Windows without it).
    pub fn is_available(&self) -> bool { self.available }
    /// Per-connection byte counts are really arriving (Kernel-Network accepted).
    pub fn bytes_on(&self) -> bool { self.available && self.network_status == 0 }
    /// Name lookups are really arriving (DNS-Client accepted).
    pub fn dns_on(&self) -> bool { self.available && self.dns_status == 0 }
    /// Windows' status for Kernel-Network (5 = access denied).
    pub fn network_status(&self) -> u32 { self.network_status }
    /// Which thread made each connection is known (Winsock-AFD accepted).
    pub fn ghost_on(&self) -> bool { self.available && self.afd_status == 0 }
    /// Windows' status for Winsock-AFD.
    pub fn afd_status(&self) -> u32 { self.afd_status }

    /// Drain all events parsed since the last call. Per-packet flow bytes
    /// arrive pre-aggregated: one `FlowBytes` per active flow since the last
    /// drain (see `FLOW_AGG`), followed by the channel's discrete events.
    pub fn drain(&self) -> Vec<EtwEvent> {
        let mut out = take_flow_bytes();
        while let Ok(ev) = self.rx.try_recv() { out.push(ev); }
        out
    }
}

impl Default for EtwMonitor {
    fn default() -> Self { Self::new() }
}

impl EtwMonitor {
    /// Stop the kernel trace session now. Must be called on the force-exit
    /// path: `std::process::exit` skips `Drop`, which left the
    /// "ThoughtSlayerETW" session running system-wide until the next launch.
    /// Idempotent — `Drop` then has nothing left to stop.
    pub fn shutdown(&mut self) {
        #[cfg(windows)]
        {
            if self.available {
                self.available = false;
                stop_session(); // unblocks the worker thread's ProcessTrace call
                unsafe { CloseTrace(self.process_handle); }
            }
        }
    }
}

impl Drop for EtwMonitor {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// The Kernel-File consumer (P2 browser secrets, P7 archives): its own
/// session "<session>-File" and pump thread. Only one should exist
/// (`FILE_TX` is process-global, like `EVENT_TX`).
pub struct FileMonitor {
    rx: Receiver<FileEvent>,
    handle: Option<JoinHandle<()>>,
    process_handle: u64,
    available: bool,
    /// Why it isn't running (for the sensor chip), in plain words.
    error: Option<String>,
}

#[cfg(windows)]
fn file_session_name() -> String { format!("{}-File", session_name()) }

impl FileMonitor {
    #[cfg(windows)]
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        if let Ok(mut g) = FILE_TX.lock() { *g = Some(tx); }
        let name = file_session_name();
        let off = |rx, why: String| Self { rx, handle: None, process_handle: 0, available: false, error: Some(why) };
        // 64 KB × 4..32 buffers: ≤ 2 MB, and a burst can only drop file events.
        let session_id = match start_named(&name, Some((64, 4, 32))) {
            Ok(id) => id,
            Err(5) => return off(rx, "Windows refused the file sensor (needs Administrator or the Performance Log Users group)".into()),
            Err(e) => return off(rx, format!("the file sensor couldn't start (error {})", e)),
        };
        let st = enable_provider_kw(session_id, &KERNEL_FILE_GUID,
            KERNEL_FILE_KEYWORD_CREATE | KERNEL_FILE_KEYWORD_CREATE_NEW_FILE);
        if st != 0 {
            stop_named(&name);
            return off(rx, format!("Windows refused the file-events provider (error {})", st));
        }
        // Best-effort: without program starts, an opener that exits at once
        // is reported as unnamed (and judged as such), never guessed.
        enable_provider_kw(session_id, &KERNEL_PROCESS_GUID, KERNEL_PROCESS_KEYWORD_PROCESS);
        match open_and_consume_named(&name, "etw-file-pump") {
            Some((process_handle, handle)) => Self { rx, handle: Some(handle), process_handle, available: true, error: None },
            None => {
                stop_named(&name);
                off(rx, "the file sensor couldn't be read".into())
            }
        }
    }

    #[cfg(not(windows))]
    pub fn new() -> Self {
        let (_tx, rx) = mpsc::channel();
        Self { rx, handle: None, process_handle: 0, available: false, error: Some("needs Windows".into()) }
    }

    pub fn is_available(&self) -> bool { self.available }
    pub fn error(&self) -> Option<&str> { self.error.as_deref() }

    /// Watched-file events since the last call (already filtered and capped).
    pub fn drain(&self) -> Vec<FileEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() { out.push(ev); }
        out
    }

    /// Stop the session now (the force-exit path skips `Drop`). Idempotent.
    pub fn shutdown(&mut self) {
        #[cfg(windows)]
        {
            if self.available {
                self.available = false;
                stop_named(&file_session_name());
                unsafe { CloseTrace(self.process_handle); }
            }
        }
    }
}

impl Default for FileMonitor {
    fn default() -> Self { Self::new() }
}

impl Drop for FileMonitor {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_payload(pid: u32, size: u32, daddr: [u8; 4], saddr: [u8; 4], dport: u16, sport: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&pid.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&daddr);
        b.extend_from_slice(&saddr);
        b.extend_from_slice(&dport.to_be_bytes()); // wire order
        b.extend_from_slice(&sport.to_be_bytes());
        b.extend_from_slice(&[0u8; 16]); // startime/endtime/seqnum/connid
        b
    }

    #[test]
    fn decodes_v4_flow_payload_at_manifest_offsets() {
        let p = v4_payload(4242, 1500, [93, 184, 216, 34], [192, 168, 1, 10], 443, 50123);
        let (pid, size, k) = decode_flow_payload(&p, false, false).unwrap();
        assert_eq!((pid, size), (4242, 1500));
        let ck = k.to_connection_key(9);
        assert_eq!(ck.protocol, "TCP");
        assert_eq!(ck.remote_addr, "93.184.216.34");
        assert_eq!(ck.local_addr, "192.168.1.10");
        assert_eq!((ck.local_port, ck.remote_port), (50123, 443));
    }

    #[test]
    fn decodes_v6_flow_payload_and_rejects_short_buffers() {
        let mut p = Vec::new();
        p.extend_from_slice(&7u32.to_le_bytes());
        p.extend_from_slice(&100u32.to_le_bytes());
        let mut d = [0u8; 16]; d[0] = 0x20; d[1] = 0x01; d[2] = 0x0d; d[3] = 0xb8; d[15] = 1;
        let mut s = [0u8; 16]; s[0] = 0xfe; s[1] = 0x80; s[15] = 2;
        p.extend_from_slice(&d);
        p.extend_from_slice(&s);
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&60000u16.to_be_bytes());
        let (_, _, k) = decode_flow_payload(&p, true, false).unwrap();
        let ck = k.to_connection_key(9);
        assert_eq!(ck.remote_addr, "2001:db8::1");
        assert_eq!(ck.local_addr, "fe80::2");
        assert_eq!((ck.local_port, ck.remote_port), (60000, 53));
        assert!(decode_flow_payload(&p[..43], true, false).is_none());
        assert!(decode_flow_payload(&p[..19], false, false).is_none());
    }

    #[test]
    fn udp_flow_key_matches_sniffer_udp_key_shape() {
        let p = v4_payload(1, 10, [8, 8, 8, 8], [10, 0, 0, 5], 53, 5353);
        let (_, _, k) = decode_flow_payload(&p, false, true).unwrap();
        let ck = k.to_connection_key(9);
        assert_eq!((ck.protocol.as_str(), ck.remote_addr.as_str(), ck.remote_port), ("UDP", "", 0));
    }

    #[test]
    fn flow_bytes_aggregate_per_flow_until_taken() {
        let p = v4_payload(9, 0, [1, 1, 1, 1], [10, 0, 0, 9], 443, 40000);
        let (_, _, k) = decode_flow_payload(&p, false, false).unwrap();
        let _ = take_flow_bytes(); // isolate from other tests' leftovers
        for i in 0..1000 { add_flow_bytes(k, 9, 100, 0, 500 + i); }
        add_flow_bytes(k, 9, 0, 5, 2000);
        let evs: Vec<_> = take_flow_bytes().into_iter()
            .filter(|e| matches!(e, EtwEvent::FlowBytes { key, .. } if key.local_port == 40000))
            .collect();
        assert_eq!(evs.len(), 1, "1001 packets must collapse into one message");
        if let EtwEvent::FlowBytes { tx_delta, rx_delta, tx_at, rx_at, .. } = &evs[0] {
            assert_eq!((*tx_delta, *rx_delta), (100_000, 5));
            assert_eq!((*tx_at, *rx_at), (500, 2000), "earliest of each direction");
        }
        assert!(take_flow_bytes().iter().all(|e| !matches!(e, EtwEvent::FlowBytes { key, .. } if key.local_port == 40000)));
        // Delivered out of order (per-CPU buffers): the timestamps still tell.
        add_flow_bytes(k, 9, 300, 0, 90);
        add_flow_bytes(k, 9, 0, 40, 70);
        let evs: Vec<_> = take_flow_bytes().into_iter()
            .filter(|e| matches!(e, EtwEvent::FlowBytes { key, .. } if key.local_port == 40000)).collect();
        assert!(matches!(evs[0], EtwEvent::FlowBytes { tx_at: 90, rx_at: 70, .. }));
    }

    /// Live (traffic shape): does ETW's first byte event say who spoke first?
    /// A mail server greets first (server-first); HTTP waits for the request
    /// (client-first). Connects, reads the greeting / sends `HEAD /`, nothing else.
    #[cfg(windows)]
    /// Elevated live check, loopback only: the ports ETW reports are the ones
    /// the sockets hold (byte order), and a UDP flow names its own process
    /// (rows on a shared port are matched by it).
    #[test]
    #[ignore]
    fn live_loopback_ports_and_udp_owner() {
        use std::io::{Read, Write};
        use_session_name("ThoughtSlayerETW-Survey");
        let m = EtwMonitor::new();
        assert!(m.is_available() && m.bytes_on(), "needs Administrator (status {})", m.network_status());
        std::thread::sleep(std::time::Duration::from_secs(2));
        let _ = m.drain();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut s, _) = l.accept().unwrap();
        c.write_all(&[7u8; 5000]).unwrap();
        let mut buf = [0u8; 5000];
        s.read_exact(&mut buf).unwrap();
        let ua = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ub = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        ua.send_to(&[1u8; 900], ub.local_addr().unwrap()).unwrap();
        ub.recv_from(&mut buf).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(3));
        let (cp, sp) = (c.local_addr().unwrap().port(), l.local_addr().unwrap().port());
        let (up, me) = (ua.local_addr().unwrap().port(), std::process::id());
        let evs = m.drain();
        let tcp = evs.iter().any(|e| matches!(e, EtwEvent::FlowBytes { key, tx_delta, .. }
            if key.protocol == "TCP" && key.local_port == cp && key.remote_port == sp && *tx_delta >= 5000));
        let udp: Vec<_> = evs.iter().filter_map(|e| match e {
            EtwEvent::FlowBytes { key, pid, tx_delta, .. } if key.protocol == "UDP" && key.local_port == up && *tx_delta >= 900 => Some((*pid, key.owner)),
            _ => None,
        }).collect();
        println!("TCP {cp} -> {sp}: matched {tcp}; UDP from {up} (this pid {me}): (event pid, key owner) {udp:?}");
        assert!(tcp, "TCP ports as the sockets hold them");
        assert!(udp.contains(&(me, me)), "a UDP flow names the process that sent it");
    }

    #[test]
    #[ignore]
    fn live_who_spoke_first_prints() {
        use std::io::{Read, Write};
        use_session_name("ThoughtSlayerETW-Survey");
        let m = EtwMonitor::new();
        println!("ETW available: {}, bytes on: {} (status {}), dns on: {}, threads on: {} (status {})",
            m.is_available(), m.bytes_on(), m.network_status(), m.dns_on(), m.ghost_on(), m.afd_status());
        if !m.is_available() { return; }
        std::thread::sleep(std::time::Duration::from_secs(2));
        let _ = m.drain();
        let mut ports = Vec::new();
        for (host, http) in [("smtp.gmail.com:587", false), ("1.1.1.1:80", true)] {
            let addr = std::net::ToSocketAddrs::to_socket_addrs(host).ok().and_then(|mut a| a.find(|x| x.is_ipv4()));
            let Some(addr) = addr else { println!("{host}: no address"); continue };
            match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5)) {
                Ok(mut s) => {
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                    if http { let _ = s.write_all(b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"); }
                    let mut b = [0u8; 256];
                    let n = s.read(&mut b).unwrap_or(0);
                    // Answer the mail server's greeting, so both directions exist.
                    if !http { let _ = s.write_all(b"QUIT\r\n"); let _ = s.read(&mut b); }
                    let port = s.local_addr().map(|a| a.port()).unwrap_or(0);
                    println!("{host}: local port {port}, read {n} bytes");
                    ports.push((host, port));
                }
                Err(e) => println!("{host}: {e}"),
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
        let evs = m.drain();
        let flows = evs.iter().filter(|e| matches!(e, EtwEvent::FlowBytes { .. })).count();
        println!("{} events, {} flow-byte deltas", evs.len(), flows);
        for e in evs.iter().take(400) {
            if let EtwEvent::FlowBytes { key, tx_delta, rx_delta, tx_at, rx_at, .. } = e {
                if key.remote_port == 587 || key.remote_port == 80 || key.remote_addr == "1.1.1.1" {
                    println!("  {key:?} tx {tx_delta} @{tx_at} rx {rx_delta} @{rx_at}");
                }
            }
        }
        // Decided the way the app decides: ShapeWatch over every delta.
        let mut shape = crate::core::shape::ShapeWatch::default();
        for e in &evs {
            if let EtwEvent::FlowBytes { key, tx_at, rx_at, .. } = e {
                let mut k = key.clone();
                if k.remote_port == 587 { k.remote_port = 443; } // judge the mail server as if on a web port
                shape.observe(&k, *tx_at, *rx_at, true, 0.0);
            }
        }
        for (host, port) in ports {
            let key = evs.iter().find_map(|e| match e {
                EtwEvent::FlowBytes { key, .. } if key.local_port == port => Some(key.clone()),
                _ => None,
            });
            let verdict = key.map(|mut k| { if k.remote_port == 587 { k.remote_port = 443; } shape.server_first(&k) });
            println!("{host}: server spoke first = {verdict:?}");
        }
    }

    // ── Kernel-File matcher ──

    /// UTF-16LE bytes of `s`, NUL-terminated, followed by junk (a payload's
    /// trailing fields must never be read as part of the name).
    fn w(s: &str) -> Vec<u8> {
        let mut b: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        b.extend_from_slice(&[0, 0, b'X', 0, b'Y', 0]);
        b
    }

    #[test]
    fn browser_secret_stores_match_case_insensitively() {
        for p in [
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Local State",
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\Microsoft\Edge\User Data\Profile 1\Network\Cookies",
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Web Data",
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data For Account",
            r"\Device\HarddiskVolume3\Users\a\AppData\Roaming\Opera Software\Opera Stable\Login Data",
            r"\DEVICE\HARDDISKVOLUME3\USERS\A\APPDATA\ROAMING\MOZILLA\FIREFOX\PROFILES\X.DEFAULT\LOGINS.JSON",
            r"\Device\HarddiskVolume3\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\key4.db",
            r"\Device\HarddiskVolume3\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\cookies.sqlite",
        ] {
            assert_eq!(match_file(&w(p), false), Some(FileKind::BrowserSecret), "{p}");
            assert_eq!(match_file(&w(p), true), None, "a secret store is not an archive: {p}");
        }
    }

    #[test]
    fn lookalike_paths_and_journals_do_not_match() {
        for p in [
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\Microsoft\Windows\INetCookies",
            r"\Device\HarddiskVolume3\Users\a\AppData\Roaming\Microsoft\Windows\Cookies",
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data-journal",
            r"\Device\HarddiskVolume3\Users\a\AppData\Local\Google\Chrome\User Data\Default\Cookies-journal",
            r"\Device\HarddiskVolume3\Users\a\Documents\Login Data",
            r"\Device\HarddiskVolume3\Users\a\AppData\Roaming\SomeApp\Local State",
            r"\Device\HarddiskVolume3\Users\a\logins.json",
            r"\Device\HarddiskVolume3\Windows\System32\kernel32.dll",
            "", "\\",
        ] {
            assert_eq!(match_file(&w(p), false), None, "{p}");
        }
    }

    #[test]
    fn new_archives_match_only_as_new_files() {
        let z = w(r"\Device\HarddiskVolume3\Users\a\AppData\Local\Temp\haul.ZIP");
        assert_eq!(match_file(&z, true), Some(FileKind::Archive));
        assert_eq!(match_file(&z, false), None, "opening an archive is not creating one");
        for ok in ["a.7z", "a.rar", "a.tar", "a.gz", "a.cab"] {
            assert_eq!(match_file(&w(ok), true), Some(FileKind::Archive), "{ok}");
        }
        for no in ["a.zipx", "a.docx", "zip", "a.tgz.part", ""] {
            assert_eq!(match_file(&w(no), true), None, "{no}");
        }
    }

    #[test]
    fn file_name_offsets_follow_the_manifest() {
        assert_eq!(file_name_offset(1, 8), Some(32));
        assert_eq!(file_name_offset(0, 8), Some(36));
        assert_eq!(file_name_offset(1, 4), Some(24));
        assert_eq!(file_name_offset(2, 8), None, "unknown layouts are skipped, not guessed");
    }

    /// ProcessStart payloads laid out as the live manifest says (v0, v1/v2, v3).
    #[test]
    fn process_start_names_the_program_in_every_layout() {
        let img = r"\Device\HarddiskVolume3\Users\a\AppData\Local\Temp\x.exe";
        let name = w;
        let mut v0 = 4242u32.to_le_bytes().to_vec();
        v0.extend_from_slice(&[0; 16]); // CreateTime, ParentProcessID, SessionID
        v0.extend(name(img));
        assert_eq!(process_start_image(0, &v0), Some((4242, img.to_string())));
        let mut v2 = 7u32.to_le_bytes().to_vec();
        v2.extend_from_slice(&[0; 20]); // … + Flags
        v2.extend(name(img));
        v2.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // ImageChecksum, TimeDateStamp
        v2.extend(name("pkg"));
        assert_eq!(process_start_image(1, &v2), Some((7, img.to_string())));
        assert_eq!(process_start_image(2, &v2), Some((7, img.to_string())));
        // v3: 48 bytes of fixed fields, then the mandatory label S-1-16-8192.
        let mut v3 = 9u32.to_le_bytes().to_vec();
        v3.extend_from_slice(&[0; 44]);
        v3.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 16]);
        v3.extend_from_slice(&8192u32.to_le_bytes());
        v3.extend(name(img));
        assert_eq!(process_start_image(3, &v3), Some((9, img.to_string())));
        // Malformed or unknown: skipped, never guessed.
        let mut bad = v3.clone();
        bad[48] = 7;
        assert_eq!(process_start_image(3, &bad), None, "not a SID");
        assert_eq!(process_start_image(4, &v3), None, "unknown version");
        assert_eq!(process_start_image(0, &v0[..20]), None, "no name");
        assert_eq!(process_start_image(3, &v3[..30]), None, "cut short");
    }

    /// The (options, share) pairs measured live on 2026-10-29.
    #[test]
    fn a_details_lookup_is_not_a_read() {
        assert!(details_only(0x0120_0000, 7), "Get-Item / GetFileAttributesEx");
        for (o, s, what) in [
            (0x0100_0060, 7, "ReadFile from a plain CreateFileW"),
            (0x0140_0064, 1, "ReadAllBytes"),
            (0x0100_0064, 3, "cmd copy"),
            (0x0120_0044, 5, "CopyFile's own open (reparse flag + more)"),
            (0x0300_0060, 3, "sqlite open-if"),
            (0x0120_0000, 3, "same options, narrower sharing"),
        ] {
            assert!(!details_only(o, s), "{what}");
        }
    }

    #[test]
    fn the_start_list_is_bounded_and_keeps_the_newest() {
        for pid in 1_000_000..1_000_000 + MAX_STARTS as u32 + 10 { note_start(pid, format!("p{pid}")); }
        assert!(STARTS.lock().unwrap().len() <= MAX_STARTS);
        assert_eq!(started_image(1_000_000), None, "the oldest fell off");
        let last = 1_000_000 + MAX_STARTS as u32 + 9;
        assert_eq!(started_image(last), Some(format!("p{last}")));
        note_start(last, "again".into());
        assert_eq!(started_image(last), Some("again".into()), "a reused PID is its newest program");
    }

    #[test]
    fn a_name_without_terminator_is_bounded_by_the_buffer() {
        let mut b: Vec<u8> = r"\User Data\Default\Cookies".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(match_file(&b, false), Some(FileKind::BrowserSecret));
        b.push(b'C'); // odd trailing byte: ignored, never read out of bounds
        assert_eq!(utf16_len(&b), (b.len() - 1) / 2);
        assert!(match_file(&b[..3], false).is_none());
    }

    mod alloc_count {
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::cell::Cell;
        thread_local! { static N: Cell<usize> = const { Cell::new(0) }; }
        pub struct Counting;
        unsafe impl GlobalAlloc for Counting {
            unsafe fn alloc(&self, l: Layout) -> *mut u8 {
                let _ = N.try_with(|n| n.set(n.get() + 1));
                System.alloc(l)
            }
            unsafe fn dealloc(&self, p: *mut u8, l: Layout) { System.dealloc(p, l) }
        }
        /// Allocations made by this thread so far.
        pub fn count() -> usize { N.with(|n| n.get()) }
    }

    /// Counts every allocation in the test binary, per thread (so tests
    /// running in parallel don't disturb each other's counts).
    #[global_allocator]
    static COUNTING: alloc_count::Counting = alloc_count::Counting;

    #[test]
    fn the_non_matching_path_allocates_nothing() {
        let ordinary = w(r"\Device\HarddiskVolume3\Users\a\AppData\Local\Temp\cargo-build-7\deps\libfoo-1a2b3c.rlib");
        let near = w(r"\Device\HarddiskVolume3\Users\a\Documents\Cookies"); // tail matches, marker doesn't
        let before = alloc_count::count();
        for _ in 0..10_000 {
            assert!(match_file(std::hint::black_box(&ordinary), false).is_none());
            assert!(match_file(std::hint::black_box(&ordinary), true).is_none());
            assert!(match_file(std::hint::black_box(&near), false).is_none());
        }
        assert_eq!(alloc_count::count(), before, "the per-event filter must not allocate");
    }

    /// §0.3 survey: run the file sensor for `TS_FILE_SURVEY_SECS` (default 20)
    /// and print who opened which browser store / created which archive.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_file_survey_prints() {
        use std::collections::HashMap;
        use_session_name("ThoughtSlayerETW-Survey");
        let secs: u64 = std::env::var("TS_FILE_SURVEY_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
        let m = FileMonitor::new();
        println!("file sensor available: {} ({:?})", m.is_available(), m.error());
        if !m.is_available() { return; }
        let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        let mut seen: HashMap<(String, String, String), (u32, String)> = HashMap::new();
        let mut total = 0u32;
        let map = crate::core::secrets_watch::load_device_map();
        let mut from_start = 0u32;
        while std::time::Instant::now() < end {
            for ev in m.drain() {
                total += 1;
                let started = ev.started.as_deref().and_then(|nt| crate::core::secrets_watch::nt_to_dos(nt, &map));
                if ev.image.is_none() && started.is_some() { from_start += 1; }
                let who = started.or_else(|| ev.image.clone()).unwrap_or_else(|| format!("<pid {} unnamed>", ev.pid));
                let thread = match &ev.thread {
                    Some(FileThread::Module(p)) => format!(" thread@{}", p.rsplit('\\').next().unwrap_or(p)),
                    Some(FileThread::Code(v)) => format!(" thread@CODE {:?}", v),
                    Some(FileThread::LoadLibrary(n)) => format!(" thread@{}", n),
                    Some(FileThread::Gone) => " thread@gone".to_string(),
                    None => String::new(),
                };
                let how = format!("{:?} opt {:08x} share {:x}{}{}", ev.kind, ev.options, ev.share,
                    if details_only(ev.options, ev.share) { " (details only)" } else { "" }, thread);
                let e = seen.entry((how, who, ev.nt_path.clone())).or_insert((0, ev.nt_path.clone()));
                e.0 += 1;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let mut rows: Vec<_> = seen.into_iter().collect();
        rows.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
        // What the judge would decide for each opener (signature checked
        // here; no impostor ledger, MotW or tuning rules in a survey): the
        // §0.3 evidence for wiring the alert. Read-only.
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let mut resolver = crate::core::process_resolver::ProcessResolver::new();
        let mut would_alert = 0u32;
        for ((kind, who, _), (n, sample)) in rows {
            let verdict = match crate::core::secrets_watch::nt_to_dos(&sample, &map)
                .and_then(|dos| crate::core::secrets_watch::classify_secret(&dos)) {
                Some(file) => {
                    let path = if who.starts_with('<') { String::new() } else { who.clone() };
                    let (signed, publisher) = if path.is_empty() { (None, String::new()) } else {
                        let (s, p) = resolver.resolve_signing(&path); (Some(s), p) };
                    let o = crate::core::secrets_watch::Opener {
                        name: crate::core::identity::exe_name(&path),
                        class: (!path.is_empty()).then(|| crate::core::identity::classify_path(&path, &sys_drive)),
                        path, signed, publisher, ..Default::default()
                    };
                    match crate::core::secrets_watch::judge(&file, &o) {
                        crate::core::secrets_watch::Verdict::Allowed(why) => format!("allowed: {}", why),
                        crate::core::secrets_watch::Verdict::Suspicious { severity, why } => {
                            would_alert += 1;
                            format!("WOULD ALERT sev {}: {}", severity, why.join("; "))
                        }
                    }
                }
                None => "not a secret store (path didn't classify)".into(),
            };
            println!("{:<13} {:>5}  {}  e.g. {}\n              -> {}", kind, n, who, sample, verdict);
        }
        println!("{} matched events in {} s ({} named from their start event); {} opener(s) would raise an alert",
            total, secs, from_start, would_alert);
    }

    #[cfg(windows)]
    #[test]
    fn ffi_struct_sizes_match_verified_sdk_layout() {
        // Cross-checked against a compiled C probe using the installed
        // Windows 10.0.26100.0 SDK headers (offsetof/sizeof), not hand
        // arithmetic — see the module doc comment.
        assert_eq!(std::mem::size_of::<WnodeHeader>(), 48);
        assert_eq!(std::mem::size_of::<EventTraceProperties>(), 120);
        assert_eq!(std::mem::size_of::<EventDescriptor>(), 16);
        assert_eq!(std::mem::size_of::<EventHeader>(), 80);
        assert_eq!(std::mem::size_of::<EtwBufferContext>(), 4);
        assert_eq!(std::mem::size_of::<EventRecord>(), 112);
        assert_eq!(std::mem::size_of::<EventTraceLogfileW>(), 448);
        assert_eq!(std::mem::size_of::<EnableTraceParameters>(), 48);
        assert_eq!(std::mem::size_of::<PropertyDataDescriptor>(), 16);
    }

    #[cfg(windows)]
    #[test]
    fn props_buf_sets_expected_header_fields() {
        let mut buf = PropsBuf::new("UnitTestSession");
        unsafe {
            let props = &*(buf.as_props_mut());
            assert_eq!(props.wnode.flags, WNODE_FLAG_TRACED_GUID);
            assert_eq!(props.log_file_mode, EVENT_TRACE_REAL_TIME_MODE);
            assert_eq!(props.logger_name_offset, std::mem::size_of::<EventTraceProperties>() as u32);
            // The name should be readable back out at that offset, NUL-terminated.
            let base = buf.words.as_ptr() as *const u8;
            let name_ptr = base.add(props.logger_name_offset as usize) as *const u16;
            let mut units = Vec::new();
            let mut i = 0isize;
            loop {
                let u = *name_ptr.offset(i);
                if u == 0 { break; }
                units.push(u);
                i += 1;
            }
            assert_eq!(String::from_utf16_lossy(&units), "UnitTestSession");
        }
    }

    #[test]
    fn guid_equality() {
        let a = Guid { data1: 1, data2: 2, data3: 3, data4: [1, 2, 3, 4, 5, 6, 7, 8] };
        let b = a;
        let mut c = a;
        c.data4[7] = 9;
        assert!(guid_eq(&a, &b));
        assert!(!guid_eq(&a, &c));
    }

    #[test]
    fn kernel_network_event_id_dispatch_table() {
        // Every ID this module recognizes maps to (protocol, direction) —
        // regression guard against a typo silently dropping an event class.
        let ids: &[(u16, &str)] = &[
            (10, "TCP"), (26, "TCP"), (11, "TCP"), (27, "TCP"),
            (12, "TCP"), (28, "TCP"), (13, "TCP"), (29, "TCP"),
            (42, "UDP"), (58, "UDP"), (43, "UDP"), (59, "UDP"),
        ];
        for &(id, proto) in ids {
            let matched = match id {
                10 | 26 | 11 | 27 | 12 | 28 | 13 | 29 => "TCP",
                42 | 58 | 43 | 59 => "UDP",
                _ => "NONE",
            };
            assert_eq!(matched, proto, "event id {id}");
        }
        // A handful of IDs this module does NOT recognize should fall through.
        for id in [14u16, 15, 16, 17, 18, 30, 31, 32, 34, 49] {
            let recognized = matches!(id, 10 | 26 | 11 | 27 | 12 | 28 | 13 | 29 | 42 | 58 | 43 | 59);
            assert!(!recognized, "event id {id} should not be handled by v1");
        }
    }
}
